//! Nextcloud over WebDAV (§9.8): files under `<server>/remote.php/dav/files/<user>/`,
//! authenticated with a per-device app password from Login Flow v2.
//!
//! TLS uses rustls with the built-in Mozilla roots. Expired or untrusted
//! certificates are always refused; there is deliberately no way around that.
//! Plain `http://` is accepted only in debug builds (local test servers).

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Deserialize;
use ureq::http::{Method, Request};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Body};
use zeroize::Zeroizing;

use super::remote::{RemoteEntry, RemoteError, RemoteStore};
use super::user_agent;

/// Characters escaped in a path segment.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ').add(b'"').add(b'#').add(b'%').add(b'/').add(b'<').add(b'>').add(b'?')
    .add(b'[').add(b'\\').add(b']').add(b'^').add(b'`').add(b'{').add(b'|').add(b'}');

/// Largest response body read (snapshots).
const MAX_BODY: u64 = 1 << 30;

const PROPFIND_BODY: &str = r#"<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/></d:prop></d:propfind>"#;

fn agent(user_agent: &str) -> Agent {
    Agent::config_builder()
        .tls_config(TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::WebPki).build())
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(user_agent)
        .build()
        .new_agent()
}

/// `https://host/sub/` → `https://host/sub`. A bare host gets `https://`.
pub fn normalize_server_url(url: &str) -> Result<String, RemoteError> {
    let url = url.trim().trim_end_matches('/');
    let url = if url.contains("://") { url.to_string() } else { format!("https://{url}") };
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || (cfg!(debug_assertions) && lower.starts_with("http://")) {
        Ok(url)
    } else if lower.starts_with("http://") {
        Err(RemoteError::Insecure)
    } else {
        Err(RemoteError::Protocol("unsupported URL scheme".into()))
    }
}

pub(crate) fn map_error(e: ureq::Error) -> RemoteError {
    let tls = |e: &rustls::Error| match e {
        rustls::Error::InvalidCertificate(
            rustls::CertificateError::Expired
            | rustls::CertificateError::ExpiredContext { .. }
            | rustls::CertificateError::NotValidYet
            | rustls::CertificateError::NotValidYetContext { .. },
        ) => Some(RemoteError::CertificateExpired),
        rustls::Error::InvalidCertificate(_) => Some(RemoteError::CertificateUntrusted),
        _ => None,
    };
    match &e {
        ureq::Error::Rustls(r) => tls(r).unwrap_or(RemoteError::Offline),
        ureq::Error::Io(io) => io
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            .and_then(tls)
            .unwrap_or(RemoteError::Offline),
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed | ureq::Error::Timeout(_) => RemoteError::Offline,
        other => RemoteError::Protocol(other.to_string()),
    }
}

fn status_error(code: u16) -> RemoteError {
    match code {
        401 | 403 => RemoteError::Unauthorized,
        404 => RemoteError::NotFound,
        507 => RemoteError::InsufficientStorage,
        _ => RemoteError::Server(code),
    }
}

fn read_body(body: &mut Body) -> Result<Vec<u8>, RemoteError> {
    body.with_config().limit(MAX_BODY).read_to_vec().map_err(map_error)
}

pub struct WebDav {
    agent: Agent,
    /// `<server>/remote.php/dav/files/<user>`, no trailing slash.
    root: String,
    auth: Zeroizing<String>,
    /// Directories known to exist, so `ensure_dir` costs nothing after the first time.
    dirs: Mutex<HashSet<String>>,
}

impl WebDav {
    /// `user_id` is the account's user id (part of the WebDAV path), which
    /// can differ from the login name; see [`fetch_user_id`].
    pub fn new(server_url: &str, user_id: &str, login: &str, app_password: &str) -> Result<Self, RemoteError> {
        let server = normalize_server_url(server_url)?;
        let auth = Zeroizing::new(format!("{login}:{app_password}"));
        Ok(Self {
            agent: agent(&user_agent()),
            root: format!("{server}/remote.php/dav/files/{}", utf8_percent_encode(user_id, SEGMENT)),
            auth: Zeroizing::new(format!("Basic {}", B64.encode(auth.as_bytes()))),
            dirs: Mutex::new(HashSet::new()),
        })
    }

    fn url(&self, path: &str) -> String {
        let mut u = self.root.clone();
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            u.push('/');
            u.extend(utf8_percent_encode(seg, SEGMENT));
        }
        u
    }

    fn send(&self, method: &str, path: &str, depth: Option<&str>, body: Vec<u8>)
        -> Result<ureq::http::Response<Body>, RemoteError> {
        self.send_with(method, path, depth, &[], body)
    }

    fn send_with(&self, method: &str, path: &str, depth: Option<&str>, headers: &[(&str, &str)], body: Vec<u8>)
        -> Result<ureq::http::Response<Body>, RemoteError> {
        let mut req = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).expect("valid method"))
            .uri(self.url(path))
            .header("Authorization", self.auth.as_str());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(d) = depth {
            req = req.header("Depth", d).header("Content-Type", "application/xml; charset=utf-8");
        }
        let req = req.body(body).map_err(|e| RemoteError::Protocol(e.to_string()))?;
        self.agent.run(req).map_err(map_error)
    }

    /// Checks that the login works and the files root is reachable.
    pub fn check(&self) -> Result<(), RemoteError> {
        let resp = self.send("PROPFIND", "", Some("0"), PROPFIND_BODY.into())?;
        match resp.status().as_u16() {
            207 => Ok(()),
            code => Err(status_error(code)),
        }
    }
}

impl RemoteStore for WebDav {
    fn list(&self, dir: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        let mut resp = self.send("PROPFIND", dir, Some("1"), PROPFIND_BODY.into())?;
        match resp.status().as_u16() {
            207 => {}
            code => return Err(status_error(code)),
        }
        let xml = read_body(resp.body_mut())?;
        let own = percent_decode_str(&self.url(dir)).decode_utf8_lossy().trim_end_matches('/').to_string();
        let entries = parse_multistatus(&String::from_utf8_lossy(&xml))?;
        Ok(entries
            .into_iter()
            .filter(|(href, _)| !own.ends_with(href.trim_end_matches('/')))
            .filter_map(|(href, entry)| {
                let name = href.trim_end_matches('/').rsplit('/').next()?.to_string();
                Some(RemoteEntry { name, ..entry })
            })
            .collect())
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let mut resp = self.send("GET", path, None, Vec::new())?;
        match resp.status().as_u16() {
            200 => read_body(resp.body_mut()),
            code => Err(status_error(code)),
        }
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<(), RemoteError> {
        // Nextcloud writes uploads to a part file and renames it, so readers
        // never see a half-written file.
        let resp = self.send("PUT", path, None, data.to_vec())?;
        match resp.status().as_u16() {
            200..=204 => Ok(()),
            code => Err(status_error(code)),
        }
    }

    fn put_new(&self, path: &str, data: &[u8]) -> Result<bool, RemoteError> {
        let resp = self.send_with("PUT", path, None, &[("If-None-Match", "*")], data.to_vec())?;
        match resp.status().as_u16() {
            200..=204 => Ok(true),
            412 => Ok(false),
            code => Err(status_error(code)),
        }
    }

    fn delete(&self, path: &str) -> Result<(), RemoteError> {
        let resp = self.send("DELETE", path, None, Vec::new())?;
        match resp.status().as_u16() {
            200..=204 | 404 => Ok(()),
            code => Err(status_error(code)),
        }
    }

    fn ensure_dir(&self, dir: &str) -> Result<(), RemoteError> {
        let dir = dir.trim_matches('/');
        if dir.is_empty() || self.dirs.lock().unwrap().contains(dir) {
            return Ok(());
        }
        let resp = self.send("MKCOL", dir, None, Vec::new())?;
        match resp.status().as_u16() {
            // 405: it already exists.
            201 | 405 => {}
            // 409: a parent is missing; create it first.
            409 => {
                let (parent, _) = dir.rsplit_once('/').ok_or(RemoteError::Server(409))?;
                self.ensure_dir(parent)?;
                let resp = self.send("MKCOL", dir, None, Vec::new())?;
                if !matches!(resp.status().as_u16(), 201 | 405) {
                    return Err(status_error(resp.status().as_u16()));
                }
            }
            code => return Err(status_error(code)),
        }
        self.dirs.lock().unwrap().insert(dir.to_string());
        Ok(())
    }
}

/// `(decoded href, entry)` for each `<response>` of a PROPFIND answer.
fn parse_multistatus(xml: &str) -> Result<Vec<(String, RemoteEntry)>, RemoteError> {
    let bad = |e: &dyn std::fmt::Display| RemoteError::Protocol(format!("bad PROPFIND response: {e}"));
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut out = Vec::new();
    let (mut href, mut size, mut is_dir) = (String::new(), 0u64, false);
    let mut field: Option<&'static str> = None;
    let mut text = String::new();
    loop {
        match reader.read_event().map_err(|e| bad(&e))? {
            Event::Start(e) => match e.local_name().as_ref() {
                "response" => (href, size, is_dir) = (String::new(), 0, false),
                "href" => (field, text) = (Some("href"), String::new()),
                "getcontentlength" => (field, text) = (Some("size"), String::new()),
                "collection" => is_dir = true,
                _ => {}
            },
            Event::Empty(e) if e.local_name().as_ref() == "collection" => is_dir = true,
            Event::Text(t) if field.is_some() => text.push_str(t.as_ref()),
            Event::GeneralRef(r) if field.is_some() => match r.as_ref() {
                "amp" => text.push('&'),
                "lt" => text.push('<'),
                "gt" => text.push('>'),
                "quot" => text.push('"'),
                "apos" => text.push('\''),
                _ => {
                    if let Ok(Some(c)) = r.resolve_char_ref() {
                        text.push(c);
                    }
                }
            },
            Event::End(e) => match e.local_name().as_ref() {
                "href" => {
                    href = percent_decode_str(&text).decode_utf8_lossy().into_owned();
                    field = None;
                }
                "getcontentlength" => {
                    size = text.trim().parse().unwrap_or(0);
                    field = None;
                }
                "response" => {
                    out.push((href.clone(), RemoteEntry { name: String::new(), size, is_dir }));
                }
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(out)
}

/// The account's user id, which the WebDAV path needs (the login name may be
/// an email address).
pub fn fetch_user_id(server_url: &str, login: &str, app_password: &str) -> Result<String, RemoteError> {
    #[derive(Deserialize)]
    struct Ocs {
        ocs: OcsData,
    }
    #[derive(Deserialize)]
    struct OcsData {
        data: UserData,
    }
    #[derive(Deserialize)]
    struct UserData {
        id: String,
    }
    let server = normalize_server_url(server_url)?;
    let auth = Zeroizing::new(B64.encode(format!("{login}:{app_password}")));
    let req = Request::get(format!("{server}/ocs/v2.php/cloud/user?format=json"))
        .header("Authorization", format!("Basic {}", *auth))
        .header("OCS-APIRequest", "true")
        .body(())
        .map_err(|e| RemoteError::Protocol(e.to_string()))?;
    let mut resp = agent(crate::profile::get().name).run(req).map_err(map_error)?;
    match resp.status().as_u16() {
        200 => {}
        code => return Err(status_error(code)),
    }
    let body = read_body(resp.body_mut())?;
    let parsed: Ocs = serde_json::from_slice(&body).map_err(|e| RemoteError::Protocol(e.to_string()))?;
    Ok(parsed.ocs.data.id)
}

/// Revokes the app password used to sign in (on Disconnect). A regular
/// account password is refused by the server and stays valid.
pub fn revoke_app_password(server_url: &str, login: &str, app_password: &str) -> Result<(), RemoteError> {
    let server = normalize_server_url(server_url)?;
    let auth = Zeroizing::new(B64.encode(format!("{login}:{app_password}")));
    let req = Request::delete(format!("{server}/ocs/v2.php/core/apppassword"))
        .header("Authorization", format!("Basic {}", *auth))
        .header("OCS-APIRequest", "true")
        .body(())
        .map_err(|e| RemoteError::Protocol(e.to_string()))?;
    let resp = agent(crate::profile::get().name).run(req).map_err(map_error)?;
    match resp.status().as_u16() {
        200 => Ok(()),
        code => Err(status_error(code)),
    }
}

/// Nextcloud Login Flow v2: the user signs in in the browser at `login_url`
/// and approves this app; meanwhile the app polls for the new app password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginFlow {
    pub login_url: String,
    pub poll_endpoint: String,
    pub poll_token: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub server_url: String,
    pub login: String,
    pub app_password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").field("server_url", &self.server_url).field("login", &self.login).finish()
    }
}

/// Starts a login. `client_name` becomes the app password's name in
/// Nextcloud → Security (e.g. "RustyCoin (Pixel 7)").
pub fn login_flow_start(server_url: &str, client_name: &str) -> Result<LoginFlow, RemoteError> {
    #[derive(Deserialize)]
    struct Start {
        poll: Poll,
        login: String,
    }
    #[derive(Deserialize)]
    struct Poll {
        token: String,
        endpoint: String,
    }
    let server = normalize_server_url(server_url)?;
    let mut resp = agent(client_name)
        .post(format!("{server}/index.php/login/v2"))
        .send_empty()
        .map_err(map_error)?;
    match resp.status().as_u16() {
        200 => {}
        404 => return Err(RemoteError::NotFound), // not a Nextcloud server
        code => return Err(status_error(code)),
    }
    let body = read_body(resp.body_mut())?;
    let s: Start = serde_json::from_slice(&body).map_err(|e| RemoteError::Protocol(e.to_string()))?;
    Ok(LoginFlow { login_url: s.login, poll_endpoint: s.poll.endpoint, poll_token: s.poll.token })
}

/// `None` while the user hasn't finished signing in.
pub fn login_flow_poll(flow: &LoginFlow) -> Result<Option<Credentials>, RemoteError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Done {
        server: String,
        login_name: String,
        app_password: String,
    }
    normalize_server_url(&flow.poll_endpoint)?;
    let mut resp = agent(crate::profile::get().name)
        .post(&flow.poll_endpoint)
        .send_form([("token", flow.poll_token.as_str())])
        .map_err(map_error)?;
    match resp.status().as_u16() {
        200 => {}
        404 => return Ok(None),
        code => return Err(status_error(code)),
    }
    let body = Zeroizing::new(read_body(resp.body_mut())?);
    let d: Done = serde_json::from_slice(&body).map_err(|e| RemoteError::Protocol(e.to_string()))?;
    Ok(Some(Credentials { server_url: d.server, login: d.login_name, app_password: d.app_password }))
}

/// Test helpers, also for the apps' tests (feature `testing`).
#[cfg(any(test, feature = "testing"))]
#[allow(unused_imports, dead_code)]
pub mod tests {
    use super::*;
    use crate::sync::remote::tests::{Dirs, conformance};

    #[test]
    fn server_urls() {
        assert_eq!(normalize_server_url(" cloud.example.org/ ").unwrap(), "https://cloud.example.org");
        assert_eq!(normalize_server_url("https://x.org/nc/").unwrap(), "https://x.org/nc");
        assert_eq!(normalize_server_url("ftp://x.org"), Err(RemoteError::Protocol("unsupported URL scheme".into())));
        // Debug builds (tests) allow plain HTTP for a local server.
        assert!(normalize_server_url("http://localhost:8080").is_ok());
    }

    #[test]
    fn parses_propfind_answers() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
 <d:response><d:href>/remote.php/dav/files/anna/Rusty%20Coin/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
 <d:response><d:href>/remote.php/dav/files/anna/Rusty%20Coin/batches/</d:href>
  <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
 <d:response><d:href>/remote.php/dav/files/anna/Rusty%20Coin/meta.json</d:href>
  <d:propstat><d:prop><d:resourcetype/><d:getcontentlength>123</d:getcontentlength></d:prop></d:propstat></d:response>
 <d:response><d:href>/remote.php/dav/files/anna/Rusty%20Coin/a&amp;b</d:href>
  <d:propstat><d:prop><d:resourcetype/><d:getcontentlength>1</d:getcontentlength></d:prop></d:propstat></d:response>
</d:multistatus>"#;
        let e = parse_multistatus(xml).unwrap();
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].0, "/remote.php/dav/files/anna/Rusty Coin/");
        assert!(e[1].1.is_dir);
        assert_eq!((e[2].1.size, e[2].1.is_dir), (123, false));
        assert_eq!(e[3].0, "/remote.php/dav/files/anna/Rusty Coin/a&b");
    }

    /// A store on the Nextcloud from `tool/nextcloud.sh`, or `None` (test
    /// skipped) when `RC_NEXTCLOUD_URL` isn't set. Each call gets its own folder.
    pub fn nextcloud() -> Option<(WebDav, String)> {
        let url = std::env::var("RC_NEXTCLOUD_URL").ok()?;
        let user = std::env::var("RC_NEXTCLOUD_USER").unwrap_or_else(|_| "rustycoin".into());
        let password = std::env::var("RC_NEXTCLOUD_PASSWORD").unwrap_or_else(|_| "rustycoin-test-pass".into());
        let store = WebDav::new(&url, &user, &user, &password).unwrap();
        let folder = format!("rc-test-{}", uuid::Uuid::now_v7());
        Some((store, folder))
    }

    #[test]
    fn nextcloud_store_behaves_like_the_memory_store() {
        let Some((store, folder)) = nextcloud() else {
            eprintln!("skipped: RC_NEXTCLOUD_URL not set (see tool/nextcloud.sh)");
            return;
        };
        store.check().unwrap();
        conformance(&store, &folder, Dirs::Real);
        store.delete(&folder).unwrap();
    }

    #[test]
    fn nextcloud_rejects_wrong_passwords_and_supports_login_flow() {
        let Some(_) = nextcloud() else { return };
        let url = std::env::var("RC_NEXTCLOUD_URL").unwrap();
        let user = std::env::var("RC_NEXTCLOUD_USER").unwrap_or_else(|_| "rustycoin".into());
        let wrong = WebDav::new(&url, &user, &user, "not-the-password").unwrap();
        assert_eq!(wrong.check(), Err(RemoteError::Unauthorized));
        let password = std::env::var("RC_NEXTCLOUD_PASSWORD").unwrap_or_else(|_| "rustycoin-test-pass".into());
        assert_eq!(fetch_user_id(&url, &user, &password).unwrap(), user);

        let flow = login_flow_start(&url, "RustyCoin (test)").unwrap();
        assert!(flow.login_url.contains("/login/v2/flow/"), "{}", flow.login_url);
        assert_eq!(login_flow_poll(&flow).unwrap(), None); // nobody signed in yet
        let offline = login_flow_start("http://127.0.0.1:9", "x");
        assert_eq!(offline, Err(RemoteError::Offline));
    }

    /// Needs internet access: badssl.com serves deliberately broken certificates.
    #[test]
    #[ignore]
    fn broken_certificates_are_refused() {
        let check = |host: &str| WebDav::new(&format!("https://{host}"), "u", "u", "p").unwrap().check();
        assert_eq!(check("expired.badssl.com"), Err(RemoteError::CertificateExpired));
        assert_eq!(check("self-signed.badssl.com"), Err(RemoteError::CertificateUntrusted));
        assert_eq!(check("untrusted-root.badssl.com"), Err(RemoteError::CertificateUntrusted));
        assert_eq!(check("wrong.host.badssl.com"), Err(RemoteError::CertificateUntrusted));
    }
}
