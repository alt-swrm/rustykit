//! Google Drive (§9.8): files in the hidden `appDataFolder`, with only the
//! `drive.appdata` scope, so the app never sees the user's own Drive.
//!
//! Drive allows duplicate names and has no atomic "create folder if missing",
//! so there are no Drive folders: every file is named by its full logical path
//! and carries its ancestors as `appProperties` (`a1`, `a2`, …), which makes
//! listing a directory one indexed query. Directories are implied. When a path
//! exists more than once, the earliest created copy is the file.
//!
//! Sign-in: on Android Play Services hands out access tokens ([`Auth::Token`]);
//! on desktop the loopback OAuth flow here gets a refresh token
//! ([`Auth::Refresh`]) for the desktop client compiled in from
//! `RC_GOOGLE_CLIENT_ID` / `RC_GOOGLE_CLIENT_SECRET`.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use percent_encoding::{NON_ALPHANUMERIC, AsciiSet, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::http::{Method, Request, Response};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Body};
use zeroize::Zeroizing;

use super::remote::{RemoteEntry, RemoteError, RemoteStore};

const API: &str = "https://www.googleapis.com/drive/v3";
const UPLOAD: &str = "https://www.googleapis.com/upload/drive/v3/files";
const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
pub const SCOPE: &str = "https://www.googleapis.com/auth/drive.appdata";

/// Bigger uploads go through a resumable session.
const SIMPLE_LIMIT: usize = 5 << 20;
/// Largest response body read (snapshots).
const MAX_BODY: u64 = 1 << 30;
/// Tries for rate limits and server errors.
const TRIES: u32 = 4;
/// An `appProperties` key plus value may be at most this long (bytes).
const PROPERTY_LIMIT: usize = 124;
const FILE_FIELDS: &str = "id,name,size,createdTime";
/// Files up to this size are kept after reading, until the next prefetch.
const READ_CACHE_LIMIT: usize = 64 << 10;

/// Unreserved characters stay, everything else in a query value is escaped.
const QUERY: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, QUERY).to_string()
}

fn agent() -> Agent {
    Agent::config_builder()
        .tls_config(TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::WebPki).build())
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(super::user_agent())
        .build()
        .new_agent()
}

fn map_error(e: ureq::Error) -> RemoteError {
    match e {
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed | ureq::Error::Timeout(_) | ureq::Error::Io(_) => {
            RemoteError::Offline
        }
        // Google's certificates are valid; a failure here means something in between.
        ureq::Error::Rustls(_) => RemoteError::CertificateUntrusted,
        other => RemoteError::Protocol(other.to_string()),
    }
}

fn read_body(body: &mut Body) -> Result<Vec<u8>, RemoteError> {
    body.with_config().limit(MAX_BODY).read_to_vec().map_err(map_error)
}

fn json<T: for<'de> Deserialize<'de>>(resp: &mut Response<Body>) -> Result<T, RemoteError> {
    let body = read_body(resp.body_mut())?;
    serde_json::from_slice(&body).map_err(|e| RemoteError::Protocol(e.to_string()))
}

/// A desktop OAuth client.
pub use crate::profile::GoogleClient as Client;

/// The desktop OAuth client the app's profile carries, if any.
pub fn desktop_client() -> Option<Client> {
    crate::profile::get().google_client
}

pub enum Auth {
    /// An access token from Play Services (Android). When it expires, calls
    /// fail with [`RemoteError::TokenExpired`] and the app fetches another.
    Token(Zeroizing<String>),
    /// A refresh token (desktop); access tokens are fetched when needed.
    Refresh { client: Client, refresh_token: Zeroizing<String> },
}

struct AuthState {
    auth: Auth,
    access: Option<(Zeroizing<String>, Instant)>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFile {
    id: String,
    name: String,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    created_time: String,
}

/// The copies of one path, the real one first.
fn by_age(mut files: Vec<DriveFile>) -> Vec<DriveFile> {
    // RFC 3339 times from Drive all have the same shape, so text order is time order.
    files.sort_by(|a, b| a.created_time.cmp(&b.created_time).then_with(|| a.id.cmp(&b.id)));
    files
}

struct Tree {
    root: String,
    /// Every copy of each path, the real one first.
    files: BTreeMap<String, Vec<DriveFile>>,
}

impl Tree {
    fn covers(&self, path: &str) -> bool {
        path.strip_prefix(&self.root).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

fn clean(path: &str) -> String {
    segments(path).join("/")
}

/// `a/b/c` → `{a1: a, a2: a/b}`: what a file is found by when listing its
/// ancestors.
fn ancestor_properties(path: &str) -> Result<BTreeMap<String, String>, RemoteError> {
    let segs = segments(path);
    let mut props = BTreeMap::new();
    for k in 1..segs.len() {
        let (key, value) = (format!("a{k}"), segs[..k].join("/"));
        if key.len() + value.len() > PROPERTY_LIMIT {
            return Err(RemoteError::Protocol(format!("path too long for Drive: {path}")));
        }
        props.insert(key, value);
    }
    Ok(props)
}

/// A string literal inside a Drive query.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn list_query(dir: &str) -> String {
    let depth = segments(dir).len();
    if depth == 0 {
        "trashed = false".into()
    } else {
        format!("appProperties has {{ key='a{depth}' and value={} }} and trashed = false", quote(dir))
    }
}

/// Children of `dir` among `files` (everything below it): direct files, and
/// the first segment of deeper ones as directories.
fn children(dir: &str, files: &[DriveFile]) -> Vec<RemoteEntry> {
    let prefix = if dir.is_empty() { String::new() } else { format!("{dir}/") };
    let mut out: BTreeMap<String, RemoteEntry> = BTreeMap::new();
    for f in files {
        let Some(rest) = f.name.strip_prefix(&prefix) else { continue };
        match rest.split_once('/') {
            Some((sub, _)) => {
                out.entry(sub.to_string()).or_insert(RemoteEntry { name: sub.to_string(), size: 0, is_dir: true });
            }
            None if !rest.is_empty() => {
                let size = f.size.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0);
                // Files come oldest first, so a duplicate doesn't replace the real one.
                out.entry(rest.to_string()).or_insert(RemoteEntry { name: rest.to_string(), size, is_dir: false });
            }
            None => {}
        }
    }
    out.into_values().collect()
}

/// Why Google refused a request (`error.errors[0].reason`).
fn error_reason(body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct E {
        error: Inner,
    }
    #[derive(Deserialize)]
    struct Inner {
        #[serde(default)]
        errors: Vec<Reason>,
    }
    #[derive(Deserialize)]
    struct Reason {
        reason: String,
    }
    serde_json::from_slice::<E>(body)
        .ok()
        .and_then(|e| e.error.errors.into_iter().next())
        .map(|r| r.reason)
        .unwrap_or_default()
}

fn multipart(boundary: &str, metadata: &serde_json::Value, data: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n\
         --{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::fill(&mut b[..]);
    B64URL.encode(b)
}

pub struct GDrive {
    agent: Agent,
    auth: Mutex<AuthState>,
    /// Path → id of its real copy, so most calls skip the lookup.
    ids: Mutex<HashMap<String, String>>,
    /// Every file below a folder, loaded once by [`RemoteStore::prefetch`]:
    /// listings and lookups there need no request. Kept up to date by our
    /// own writes; another device's writes show up in the next cycle.
    tree: Mutex<Option<Tree>>,
    /// Small files read since the last prefetch (a cycle reads some twice).
    read_cache: Mutex<HashMap<String, Vec<u8>>>,
    /// How long `put_new` waits before checking who created the file first.
    settle: Duration,
    /// Requests sent (tests check how chatty a sync cycle is).
    pub requests: std::sync::atomic::AtomicUsize,
}

impl GDrive {
    pub fn new(auth: Auth) -> Self {
        Self {
            agent: agent(),
            auth: Mutex::new(AuthState { auth, access: None }),
            ids: Mutex::new(HashMap::new()),
            tree: Mutex::new(None),
            read_cache: Mutex::new(HashMap::new()),
            settle: Duration::from_secs(2),
            requests: Default::default(),
        }
    }

    /// The access token to send; `stale` = the last one was refused.
    fn token(&self, stale: bool) -> Result<Zeroizing<String>, RemoteError> {
        let mut st = self.auth.lock().unwrap();
        match &st.auth {
            Auth::Token(_) if stale => Err(RemoteError::TokenExpired),
            Auth::Token(t) => Ok(t.clone()),
            Auth::Refresh { client, refresh_token } => {
                if !stale
                    && let Some((t, until)) = &st.access
                    && Instant::now() < *until
                {
                    return Ok(t.clone());
                }
                let (t, expires_in) = refresh(&self.agent, *client, refresh_token)?;
                // A minute early, so a token never expires mid-request.
                let until = Instant::now() + Duration::from_secs(expires_in.saturating_sub(60));
                st.access = Some((t.clone(), until));
                Ok(t)
            }
        }
    }

    /// Sends an authorized request, refreshing the token once on 401 and
    /// retrying rate limits and server errors with backoff. Other statuses
    /// are returned for the caller to judge.
    fn send(&self, build: impl Fn() -> Result<Request<Vec<u8>>, RemoteError>) -> Result<Response<Body>, RemoteError> {
        let mut stale = false;
        let mut tries = 0;
        loop {
            tries += 1;
            let token = self.token(stale)?;
            let mut req = build()?;
            req.headers_mut().insert(
                "Authorization",
                format!("Bearer {}", *token).parse().map_err(|_| RemoteError::Protocol("bad token".into()))?,
            );
            self.requests.fetch_add(1, Ordering::Relaxed);
            let mut resp = self.agent.run(req).map_err(map_error)?;
            let status = resp.status().as_u16();
            let retry = match status {
                401 if !stale => {
                    stale = true;
                    continue;
                }
                401 => {
                    return Err(match self.auth.lock().unwrap().auth {
                        Auth::Token(_) => RemoteError::TokenExpired,
                        Auth::Refresh { .. } => RemoteError::Unauthorized,
                    });
                }
                403 => {
                    let body = read_body(resp.body_mut())?;
                    match error_reason(&body).as_str() {
                        "rateLimitExceeded" | "userRateLimitExceeded" => true,
                        "storageQuotaExceeded" => return Err(RemoteError::InsufficientStorage),
                        _ => return Err(RemoteError::Unauthorized),
                    }
                }
                429 | 500..=599 => true,
                _ => false,
            };
            if !retry {
                return Ok(resp);
            }
            if tries >= TRIES {
                return Err(RemoteError::Server(status));
            }
            std::thread::sleep(Duration::from_millis(500 << tries));
        }
    }

    fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, RemoteError> {
        let mut resp = self.send(|| request(Method::GET, url, None, Vec::new()))?;
        match resp.status().as_u16() {
            200 => json(&mut resp),
            code => Err(status_error(code)),
        }
    }

    /// The signed-in account's email address.
    pub fn account_email(&self) -> Result<String, RemoteError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct About {
            user: User,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct User {
            email_address: String,
        }
        let about: About = self.get_json(&format!("{API}/about?fields={}", enc("user(emailAddress)")))?;
        Ok(about.user.email_address)
    }

    /// All files matching a query, every page.
    fn query(&self, q: &str) -> Result<Vec<DriveFile>, RemoteError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Page {
            #[serde(default)]
            files: Vec<DriveFile>,
            next_page_token: Option<String>,
        }
        let mut files = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut url = format!(
                "{API}/files?spaces=appDataFolder&pageSize=1000&fields={}&q={}",
                enc(&format!("nextPageToken,files({FILE_FIELDS})")),
                enc(q)
            );
            if let Some(t) = &page_token {
                url.push_str(&format!("&pageToken={}", enc(t)));
            }
            let page: Page = self.get_json(&url)?;
            files.extend(page.files);
            match page.next_page_token {
                Some(t) => page_token = Some(t),
                None => return Ok(by_age(files)),
            }
        }
    }

    /// Every copy of `path`, the real one first.
    fn copies(&self, path: &str) -> Result<Vec<DriveFile>, RemoteError> {
        self.query(&format!("name = {} and trashed = false", quote(path)))
    }

    /// The id of `path`'s real copy.
    fn lookup(&self, path: &str) -> Result<Option<String>, RemoteError> {
        if let Some(id) = self.ids.lock().unwrap().get(path) {
            return Ok(Some(id.clone()));
        }
        if let Some(tree) = self.tree.lock().unwrap().as_ref()
            && tree.covers(path)
        {
            return Ok(tree.files.get(path).map(|c| c[0].id.clone()));
        }
        let id = self.copies(path)?.into_iter().next().map(|f| f.id);
        if let Some(id) = &id {
            self.ids.lock().unwrap().insert(path.to_string(), id.clone());
        }
        Ok(id)
    }

    fn forget(&self, path: &str) {
        self.read_cache.lock().unwrap().remove(path);
        self.ids.lock().unwrap().remove(path);
        if let Some(tree) = self.tree.lock().unwrap().as_mut() {
            tree.files.remove(path);
        }
    }

    /// Records a file we wrote as the real copy of its path.
    fn remember(&self, path: &str, f: DriveFile) {
        self.ids.lock().unwrap().insert(path.to_string(), f.id.clone());
        if let Some(tree) = self.tree.lock().unwrap().as_mut()
            && tree.covers(path)
        {
            tree.files.insert(path.to_string(), vec![f]);
        }
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<DriveFile, RemoteError> {
        let metadata = serde_json::json!({
            "name": path,
            "parents": ["appDataFolder"],
            "appProperties": ancestor_properties(path)?,
        });
        if data.len() > SIMPLE_LIMIT {
            return self.resumable(Method::POST, &format!("{UPLOAD}?uploadType=resumable&fields={FILE_FIELDS}"),
                &metadata, data);
        }
        let boundary = format!("rk-{}", random_token(18));
        let body = multipart(&boundary, &metadata, data);
        let url = format!("{UPLOAD}?uploadType=multipart&fields={FILE_FIELDS}");
        let mut resp = self.send(|| {
            request(Method::POST, &url, Some(&format!("multipart/related; boundary={boundary}")), body.clone())
        })?;
        match resp.status().as_u16() {
            200 => json(&mut resp),
            code => Err(status_error(code)),
        }
    }

    /// Replaces a file's content (a new revision; readers see old or new).
    fn update(&self, id: &str, data: &[u8]) -> Result<(), RemoteError> {
        let mut resp = if data.len() > SIMPLE_LIMIT {
            self.resumable(Method::PATCH, &format!("{UPLOAD}/{id}?uploadType=resumable&fields={FILE_FIELDS}"),
                &serde_json::json!({}), data)?;
            return Ok(());
        } else {
            let url = format!("{UPLOAD}/{id}?uploadType=media&fields=id");
            self.send(|| request(Method::PATCH, &url, Some("application/octet-stream"), data.to_vec()))?
        };
        match resp.status().as_u16() {
            200 => {
                read_body(resp.body_mut())?;
                Ok(())
            }
            code => Err(status_error(code)),
        }
    }

    /// Opens an upload session and sends the content in one request.
    fn resumable(&self, method: Method, url: &str, metadata: &serde_json::Value, data: &[u8])
        -> Result<DriveFile, RemoteError> {
        let meta = metadata.to_string().into_bytes();
        let resp = self.send(|| {
            let mut req = request(method.clone(), url, Some("application/json; charset=UTF-8"), meta.clone())?;
            let h = req.headers_mut();
            h.insert("X-Upload-Content-Type", "application/octet-stream".parse().unwrap());
            h.insert("X-Upload-Content-Length", data.len().to_string().parse().unwrap());
            Ok(req)
        })?;
        if resp.status().as_u16() != 200 {
            return Err(status_error(resp.status().as_u16()));
        }
        let session = resp
            .headers()
            .get("Location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| RemoteError::Protocol("upload session without a location".into()))?
            .to_string();
        // Not retried here: a failed transfer fails the put, and the next sync
        // cycle starts over.
        let req = request(Method::PUT, &session, Some("application/octet-stream"), data.to_vec())?;
        let mut resp = self.agent.run(req).map_err(map_error)?;
        match resp.status().as_u16() {
            200 | 201 => json(&mut resp),
            code => Err(status_error(code)),
        }
    }

    fn delete_id(&self, id: &str) -> Result<(), RemoteError> {
        let url = format!("{API}/files/{id}");
        let resp = self.send(|| request(Method::DELETE, &url, None, Vec::new()))?;
        match resp.status().as_u16() {
            200 | 204 | 404 => Ok(()),
            code => Err(status_error(code)),
        }
    }

    /// Deletes every file below `dir` (tests, and leaving a group for good).
    pub fn delete_tree(&self, dir: &str) -> Result<(), RemoteError> {
        let dir = clean(dir);
        for f in self.query(&list_query(&dir))? {
            self.delete_id(&f.id)?;
        }
        self.ids.lock().unwrap().retain(|path, _| !path.starts_with(&format!("{dir}/")));
        if let Some(tree) = self.tree.lock().unwrap().as_mut() {
            tree.files.retain(|path, _| !path.starts_with(&format!("{dir}/")));
        }
        Ok(())
    }
}

fn request(method: Method, url: &str, content_type: Option<&str>, body: Vec<u8>)
    -> Result<Request<Vec<u8>>, RemoteError> {
    let mut b = Request::builder().method(method).uri(url);
    if let Some(ct) = content_type {
        b = b.header("Content-Type", ct);
    }
    b.body(body).map_err(|e| RemoteError::Protocol(e.to_string()))
}

fn status_error(code: u16) -> RemoteError {
    match code {
        401 | 403 => RemoteError::Unauthorized,
        404 => RemoteError::NotFound,
        _ => RemoteError::Server(code),
    }
}

impl RemoteStore for GDrive {
    /// A directory that doesn't exist is empty: directories are implied.
    fn list(&self, dir: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        let dir = clean(dir);
        if let Some(tree) = self.tree.lock().unwrap().as_ref()
            && tree.covers(&dir)
        {
            let files: Vec<DriveFile> = tree.files.values().map(|c| c[0].clone()).collect();
            return Ok(children(&dir, &files));
        }
        let files = self.query(&list_query(&dir))?;
        {
            // Remember the real copy of every file seen; the next get needs no lookup.
            let mut ids = self.ids.lock().unwrap();
            for f in &files {
                ids.entry(f.name.clone()).or_insert_with(|| f.id.clone());
            }
        }
        Ok(children(&dir, &files))
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let path = clean(path);
        if let Some(data) = self.read_cache.lock().unwrap().get(&path) {
            return Ok(data.clone());
        }
        // A cached id can be stale (deleted elsewhere): look it up once more.
        for _ in 0..2 {
            let Some(id) = self.lookup(&path)? else { return Err(RemoteError::NotFound) };
            let url = format!("{API}/files/{id}?alt=media");
            let mut resp = self.send(|| request(Method::GET, &url, None, Vec::new()))?;
            match resp.status().as_u16() {
                200 => {
                    let data = read_body(resp.body_mut())?;
                    if self.tree.lock().unwrap().is_some() && data.len() <= READ_CACHE_LIMIT {
                        self.read_cache.lock().unwrap().insert(path, data.clone());
                    }
                    return Ok(data);
                }
                404 => self.forget(&path),
                code => return Err(status_error(code)),
            }
        }
        Err(RemoteError::NotFound)
    }

    /// Updates the real copy in place, or creates the file. A retry after a
    /// lost answer finds the file and updates it instead of duplicating it.
    fn put(&self, path: &str, data: &[u8]) -> Result<(), RemoteError> {
        let path = clean(path);
        self.read_cache.lock().unwrap().remove(&path);
        if let Some(id) = self.lookup(&path)? {
            match self.update(&id, data) {
                Err(RemoteError::NotFound) => self.forget(&path),
                Err(e) => return Err(e),
                Ok(()) => {
                    if let Some(tree) = self.tree.lock().unwrap().as_mut()
                        && let Some(c) = tree.files.get_mut(&path)
                    {
                        c[0].size = Some(data.len().to_string());
                    }
                    return Ok(());
                }
            }
        }
        let f = self.create(&path, data)?;
        self.remember(&path, f);
        Ok(())
    }

    /// Drive has no create-only upload: create, let concurrent creators land,
    /// and keep ours only if it is the earliest copy.
    fn put_new(&self, path: &str, data: &[u8]) -> Result<bool, RemoteError> {
        let path = clean(path);
        if self.lookup(&path)?.is_some() {
            return Ok(false);
        }
        let mine = self.create(&path, data)?;
        std::thread::sleep(self.settle);
        let mut copies = self.copies(&path)?;
        if !copies.iter().any(|f| f.id == mine.id) {
            copies = by_age(copies.into_iter().chain([mine.clone()]).collect());
        }
        let first = copies[0].id.clone();
        self.remember(&path, copies[0].clone());
        if first == mine.id {
            return Ok(true);
        }
        self.delete_id(&mine.id)?;
        Ok(false)
    }

    /// Removes every copy.
    fn delete(&self, path: &str) -> Result<(), RemoteError> {
        let path = clean(path);
        let known = self
            .tree
            .lock()
            .unwrap()
            .as_ref()
            .filter(|t| t.covers(&path))
            .map(|t| t.files.get(&path).cloned().unwrap_or_default());
        let copies = match known {
            Some(copies) => copies,
            None => self.copies(&path)?,
        };
        for f in copies {
            self.delete_id(&f.id)?;
        }
        self.forget(&path);
        Ok(())
    }

    fn ensure_dir(&self, _dir: &str) -> Result<(), RemoteError> {
        Ok(())
    }

    /// One query for the whole group instead of one per listing and lookup;
    /// each request costs Drive a few hundred milliseconds.
    fn prefetch(&self, dir: &str) -> Result<(), RemoteError> {
        let root = clean(dir);
        *self.tree.lock().unwrap() = None;
        self.read_cache.lock().unwrap().clear();
        let mut files: BTreeMap<String, Vec<DriveFile>> = BTreeMap::new();
        // Oldest first, so the real copy leads.
        for f in self.query(&list_query(&root))? {
            files.entry(f.name.clone()).or_default().push(f);
        }
        *self.tree.lock().unwrap() = Some(Tree { root, files });
        Ok(())
    }

    fn atomic_create(&self) -> bool {
        false
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
    #[serde(default)]
    refresh_token: Option<String>,
}

fn token_request(agent: &Agent, form: &[(&str, &str)]) -> Result<TokenResponse, RemoteError> {
    let mut resp = agent.post(TOKEN_URL).send_form(form.iter().copied()).map_err(map_error)?;
    match resp.status().as_u16() {
        200 => json(&mut resp),
        // invalid_grant: revoked, expired or a wrong code.
        400 | 401 => Err(RemoteError::Unauthorized),
        code => Err(RemoteError::Server(code)),
    }
}

/// A new access token and its lifetime in seconds.
fn refresh(agent: &Agent, client: Client, refresh_token: &str) -> Result<(Zeroizing<String>, u64), RemoteError> {
    let t = token_request(agent, &[
        ("client_id", client.id),
        ("client_secret", client.secret),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ])?;
    Ok((Zeroizing::new(t.access_token), t.expires_in))
}

/// Withdraws the app's access (a refresh or access token; on Disconnect).
pub fn revoke(token: &str) -> Result<(), RemoteError> {
    let resp = agent().post(REVOKE_URL).send_form([("token", token)]).map_err(map_error)?;
    match resp.status().as_u16() {
        // 400: already invalid.
        200 | 400 => Ok(()),
        code => Err(RemoteError::Server(code)),
    }
}

fn pkce_challenge(verifier: &str) -> String {
    B64URL.encode(Sha256::digest(verifier.as_bytes()))
}

/// A started desktop sign-in: open `auth_url` in the browser, then
/// [`login_finish`] waits for Google to send the browser back to us.
pub struct LoginFlow {
    pub auth_url: String,
    listener: TcpListener,
    redirect_uri: String,
    verifier: Zeroizing<String>,
    state: String,
}

/// `login_hint` preselects an account (joining a group of a known account).
pub fn login_start(client: Client, login_hint: Option<&str>) -> Result<LoginFlow, RemoteError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| RemoteError::Offline)?;
    let port = listener.local_addr().map_err(|_| RemoteError::Offline)?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}");
    let verifier = Zeroizing::new(random_token(48));
    let state = random_token(18);
    let mut auth_url = format!(
        "{AUTH_URL}?client_id={}&redirect_uri={}&response_type=code&scope={}&code_challenge={}\
         &code_challenge_method=S256&state={}&access_type=offline&prompt=consent",
        enc(client.id),
        enc(&redirect_uri),
        enc(SCOPE),
        pkce_challenge(&verifier),
        state
    );
    if let Some(hint) = login_hint {
        auth_url.push_str(&format!("&login_hint={}", enc(hint)));
    }
    Ok(LoginFlow { auth_url, listener, redirect_uri, verifier, state })
}

/// What the browser was sent back with.
#[derive(Debug, PartialEq, Eq)]
enum Redirect {
    Code(String),
    Denied,
    /// Another request (favicon, a stray connection): keep waiting.
    Other,
}

/// Reads `GET /?state=…&code=… HTTP/1.1`.
fn parse_redirect(request_line: &str, state: &str) -> Redirect {
    let Some(target) = request_line.strip_prefix("GET ").and_then(|r| r.split(' ').next()) else {
        return Redirect::Other;
    };
    let Some(query) = target.strip_prefix("/?") else { return Redirect::Other };
    let params: HashMap<String, String> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), percent_decode_str(&v.replace('+', " ")).decode_utf8_lossy().into_owned()))
        .collect();
    if params.get("state").map(String::as_str) != Some(state) {
        return Redirect::Other;
    }
    match (params.get("code"), params.get("error")) {
        (Some(code), _) => Redirect::Code(code.clone()),
        (None, Some(_)) => Redirect::Denied,
        _ => Redirect::Other,
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The tokens a finished desktop sign-in got.
pub struct Tokens {
    pub refresh_token: Zeroizing<String>,
    pub access_token: Zeroizing<String>,
}

/// Waits (up to `timeout`, or until `cancel` is set) for the browser to come
/// back, shows `done_text` in the tab, and trades the code for tokens. The
/// user declining is [`RemoteError::Unauthorized`]; time-out or cancel
/// [`RemoteError::Cancelled`].
pub fn login_finish(client: Client, flow: LoginFlow, timeout: Duration, cancel: &AtomicBool, done_text: &str)
    -> Result<Tokens, RemoteError> {
    flow.listener.set_nonblocking(true).map_err(|_| RemoteError::Offline)?;
    let deadline = Instant::now() + timeout;
    let code = loop {
        if cancel.load(Ordering::Relaxed) || Instant::now() > deadline {
            return Err(RemoteError::Cancelled);
        }
        let mut stream = match flow.listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(_) => return Err(RemoteError::Offline),
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut line = String::new();
        let _ = BufReader::new(&stream).read_line(&mut line);
        let result = parse_redirect(line.trim_end(), &flow.state);
        let (status, body) = match result {
            Redirect::Other => ("404 Not Found", String::new()),
            _ => (
                "200 OK",
                format!(
                    "<!doctype html><meta charset=utf-8><title>{name}</title>\
                     <body style=\"font-family:sans-serif;text-align:center;margin-top:20vh\">\
                     <h2>{name}</h2><p>{}</p>",
                    html_escape(done_text),
                    name = html_escape(crate::profile::get().name),
                ),
            ),
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        match result {
            Redirect::Code(code) => break Zeroizing::new(code),
            Redirect::Denied => return Err(RemoteError::Unauthorized),
            Redirect::Other => {}
        }
    };
    let t = token_request(&agent(), &[
        ("client_id", client.id),
        ("client_secret", client.secret),
        ("code", &code),
        ("code_verifier", &flow.verifier),
        ("grant_type", "authorization_code"),
        ("redirect_uri", &flow.redirect_uri),
    ])?;
    let refresh_token = t.refresh_token.ok_or_else(|| RemoteError::Protocol("no refresh token".into()))?;
    Ok(Tokens { refresh_token: Zeroizing::new(refresh_token), access_token: Zeroizing::new(t.access_token) })
}

/// Test helpers, also for the apps' tests (feature `testing`).
#[cfg(any(test, feature = "testing"))]
#[allow(unused_imports, dead_code)]
pub mod tests {
    use super::*;
    use crate::sync::remote::tests::{Dirs, conformance};

    fn file(id: &str, name: &str, created: &str) -> DriveFile {
        DriveFile { id: id.into(), name: name.into(), size: Some("3".into()), created_time: created.into() }
    }

    #[test]
    fn paths_map_to_names_and_ancestors() {
        assert_eq!(clean("/s/batches//d/0001.rcb/"), "s/batches/d/0001.rcb");
        let props = ancestor_properties("s/batches/d/0001.rcb").unwrap();
        assert_eq!(props.into_iter().collect::<Vec<_>>(), [
            ("a1".into(), "s".into()),
            ("a2".into(), "s/batches".into()),
            ("a3".into(), "s/batches/d".into()),
        ]);
        assert!(ancestor_properties("meta.json").unwrap().is_empty());
        let long = format!("{}/f", "x".repeat(130));
        assert!(matches!(ancestor_properties(&long), Err(RemoteError::Protocol(_))));
        // The longest real path (a test prefix, a key file) fits.
        let key = format!("t-0123456789abcdef/{}/keys/e000002/{}/{}.rck", "a".repeat(32), "b".repeat(32), "c".repeat(32));
        ancestor_properties(&key).unwrap();
    }

    #[test]
    fn queries_quote_strings() {
        assert_eq!(quote(r"it's a\b"), r"'it\'s a\\b'");
        assert_eq!(list_query(""), "trashed = false");
        assert_eq!(list_query("s/batches"), "appProperties has { key='a2' and value='s/batches' } and trashed = false");
    }

    #[test]
    fn listing_implies_directories_and_keeps_the_oldest_copy() {
        let files = by_age(vec![
            file("2", "s/meta.json", "2026-01-02T00:00:00.000Z"),
            file("1", "s/meta.json", "2026-01-01T00:00:00.000Z"),
            file("3", "s/batches/d1/1.rcb", "2026-01-01T00:00:00.000Z"),
            file("4", "s/batches/d2/1.rcb", "2026-01-01T00:00:00.000Z"),
            file("5", "s/batches/d2/2.rcb", "2026-01-01T00:00:00.000Z"),
            file("6", "other/x", "2026-01-01T00:00:00.000Z"),
        ]);
        assert_eq!(files[0].id, "1");
        let names = |dir| children(dir, &files).into_iter().map(|e| (e.name, e.is_dir)).collect::<Vec<_>>();
        assert_eq!(names("s"), [("batches".into(), true), ("meta.json".into(), false)]);
        assert_eq!(names("s/batches"), [("d1".into(), true), ("d2".into(), true)]);
        assert_eq!(names("s/batches/d2"), [("1.rcb".into(), false), ("2.rcb".into(), false)]);
        assert_eq!(names(""), [("other".into(), true), ("s".into(), true)]);
        assert!(names("missing").is_empty());
    }

    #[test]
    fn google_errors() {
        let quota = br#"{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"storageQuotaExceeded"}]}}"#;
        assert_eq!(error_reason(quota), "storageQuotaExceeded");
        assert_eq!(error_reason(b"<html>"), "");
        assert_eq!(status_error(404), RemoteError::NotFound);
        assert_eq!(status_error(502), RemoteError::Server(502));
    }

    #[test]
    fn multipart_body() {
        let body = multipart("B", &serde_json::json!({"name": "x"}), b"\x00\x01");
        let text = String::from_utf8_lossy(&body);
        assert!(text.starts_with("--B\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{\"name\":\"x\"}\r\n--B\r\n"));
        assert!(body.ends_with(b"\x00\x01\r\n--B--\r\n"));
    }

    #[test]
    fn pkce_and_redirects() {
        // RFC 7636, appendix B.
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(parse_redirect("GET /?state=s1&code=4%2F0Ab&scope=x HTTP/1.1", "s1"), Redirect::Code("4/0Ab".into()));
        assert_eq!(parse_redirect("GET /?error=access_denied&state=s1 HTTP/1.1", "s1"), Redirect::Denied);
        assert_eq!(parse_redirect("GET /?state=forged&code=c HTTP/1.1", "s1"), Redirect::Other);
        assert_eq!(parse_redirect("GET /favicon.ico HTTP/1.1", "s1"), Redirect::Other);
    }

    #[test]
    fn login_page_round_trip() {
        let client = Client { id: "id.apps.googleusercontent.com", secret: "s" };
        let flow = login_start(client, Some("a@example.com")).unwrap();
        assert!(flow.auth_url.contains("scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.appdata"));
        assert!(flow.auth_url.contains("login_hint=a%40example.com"));
        assert!(flow.auth_url.contains(&format!("redirect_uri={}", enc(&flow.redirect_uri))));
        // A denied consent comes back to the local port and ends the wait.
        let (addr, state) = (flow.listener.local_addr().unwrap(), flow.state.clone());
        let browser = std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            write!(s, "GET /?error=access_denied&state={state} HTTP/1.1\r\n\r\n").unwrap();
            let mut page = String::new();
            std::io::Read::read_to_string(&mut s, &mut page).unwrap();
            page
        });
        let r = login_finish(client, flow, Duration::from_secs(10), &AtomicBool::new(false), "Done <ok>");
        assert!(matches!(r, Err(RemoteError::Unauthorized)));
        assert!(browser.join().unwrap().contains("Done &lt;ok&gt;"));

        let flow = login_start(client, None).unwrap();
        let cancel = AtomicBool::new(true);
        assert!(matches!(login_finish(client, flow, Duration::from_secs(10), &cancel, ""), Err(RemoteError::Cancelled)));
    }

    /// A store on the test Google account, or `None` (test skipped) without
    /// `RC_GDRIVE_TEST_REFRESH_TOKEN` (`cargo run --example gdrive_login`).
    /// Each call gets its own prefix.
    pub fn drive() -> Option<(GDrive, String)> {
        let token = std::env::var("RC_GDRIVE_TEST_REFRESH_TOKEN").ok().filter(|t| !t.is_empty())?;
        let client = desktop_client()?;
        let store = GDrive::new(Auth::Refresh { client, refresh_token: Zeroizing::new(token) });
        let mut id = [0u8; 8];
        rand::fill(&mut id[..]);
        let prefix = format!("t-{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>());
        Some((store, prefix))
    }

    #[test]
    fn drive_store_behaves_like_the_memory_store() {
        let Some((store, prefix)) = drive() else {
            eprintln!("skipped: RC_GDRIVE_TEST_REFRESH_TOKEN not set (cargo run --example gdrive_login)");
            return;
        };
        assert!(store.account_email().unwrap().contains('@'));
        conformance(&store, &prefix, Dirs::Implied);
        // Over the simple-upload limit: a resumable session, for create and update.
        let big: Vec<u8> = (0..(SIMPLE_LIMIT + 1000) as u32).map(|i| (i % 251) as u8).collect();
        let path = format!("{prefix}/snapshots/big.rcs");
        store.put(&path, &big).unwrap();
        assert_eq!(store.get(&path).unwrap(), big);
        let bigger: Vec<u8> = big.iter().rev().copied().chain([7; 10]).collect();
        store.put(&path, &bigger).unwrap();
        assert_eq!(store.get(&path).unwrap(), bigger);
        assert_eq!(store.copies(&path).unwrap().len(), 1);
        store.delete_tree(&prefix).unwrap();
        assert!(store.list(&prefix).unwrap().is_empty());
    }

    #[test]
    fn drive_duplicates_resolve_to_the_oldest_copy() {
        let Some((mut store, prefix)) = drive() else { return };
        store.settle = Duration::from_millis(500);
        let path = format!("{prefix}/keys/e000002.rcr");
        // Another device created the record first; our cache doesn't know it.
        let first = store.create(&path, b"theirs").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let second = store.create(&path, b"ours").unwrap();
        assert!(first.created_time <= second.created_time);
        assert_eq!(store.get(&path).unwrap(), b"theirs");
        store.put(&path, b"theirs, updated").unwrap();
        assert_eq!(store.get(&path).unwrap(), b"theirs, updated");
        assert_eq!(store.list(&format!("{prefix}/keys")).unwrap().len(), 1);
        store.delete(&path).unwrap();
        assert!(store.copies(&path).unwrap().is_empty());

        // put_new on a device that hasn't seen the other copy yet.
        let fresh = GDrive::new(Auth::Refresh {
            client: desktop_client().unwrap(),
            refresh_token: Zeroizing::new(std::env::var("RC_GDRIVE_TEST_REFRESH_TOKEN").unwrap()),
        });
        let rival = format!("{prefix}/keys/e000003.rcr");
        store.create(&rival, b"theirs").unwrap();
        assert!(!fresh.put_new(&rival, b"ours").unwrap());
        assert_eq!(store.copies(&rival).unwrap().len(), 1);
        assert_eq!(fresh.get(&rival).unwrap(), b"theirs");
        store.delete_tree(&prefix).unwrap();
    }

    #[test]
    fn drive_access_tokens_expire_into_token_expired() {
        let Some(_) = drive() else { return };
        let store = GDrive::new(Auth::Token(Zeroizing::new("ya29.not-a-token".into())));
        assert_eq!(store.account_email(), Err(RemoteError::TokenExpired));
        let revoked = GDrive::new(Auth::Refresh {
            client: desktop_client().unwrap(),
            refresh_token: Zeroizing::new("1//not-a-token".into()),
        });
        assert_eq!(revoked.account_email(), Err(RemoteError::Unauthorized));
    }
}

