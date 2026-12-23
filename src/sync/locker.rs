//! RustyLocker, the self-hosted store (§9.8): files under `<server>/api/v1/files/`,
//! authenticated with a per-device token that [`sign_in`] trades for the username and
//! password once. The server knows nothing about apps; each keeps its files below its own
//! top-level folder.
//!
//! Besides the file operations it has a change feed: [`Locker::changes`] waits until another
//! device writes below one of the user's folders, so an open app can sync right away.
//!
//! TLS rules are the same as for WebDAV: rustls with the Mozilla roots, no way around a bad
//! certificate, and plain `http://` only in debug builds.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde::Deserialize;
use ureq::http::{Method, Request};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Body};
use zeroize::Zeroizing;

use super::remote::{RemoteEntry, RemoteError, RemoteStore};
use super::user_agent;
use super::webdav::normalize_server_url;

/// Characters escaped in a path segment.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ').add(b'"').add(b'#').add(b'%').add(b'/').add(b'<').add(b'>').add(b'?')
    .add(b'[').add(b'\\').add(b']').add(b'^').add(b'`').add(b'{').add(b'|').add(b'}')
    .add(b'&').add(b'+');

/// Largest response body read (snapshots).
const MAX_BODY: u64 = 1 << 30;

/// The longest wait [`Locker::changes`] asks for; below the usual 60 s proxy timeouts.
pub const MAX_CHANGES_WAIT: Duration = Duration::from_secs(50);

fn agent(user_agent: &str) -> Agent {
    Agent::config_builder()
        .tls_config(TlsConfig::builder().provider(TlsProvider::Rustls).root_certs(RootCerts::WebPki).build())
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(user_agent)
        .build()
        .new_agent()
}

fn map_error(e: ureq::Error) -> RemoteError {
    super::webdav::map_error(e)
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

fn parse<T: for<'de> Deserialize<'de>>(body: &mut Body) -> Result<T, RemoteError> {
    let bytes = read_body(body)?;
    serde_json::from_slice(&bytes).map_err(|e| RemoteError::Protocol(format!("bad response: {e}")))
}

/// Trades a username and password for a device token. `device_name` is only shown in the
/// server's device list, e.g. "RustyBucket on Pixel 8". Wrong credentials are
/// [`RemoteError::Unauthorized`].
pub fn sign_in(server_url: &str, username: &str, password: &str, device_name: &str) -> Result<Zeroizing<String>, RemoteError> {
    #[derive(Deserialize)]
    struct Token {
        token: String,
    }
    let server = normalize_server_url(server_url)?;
    let body = Zeroizing::new(
        serde_json::json!({ "username": username, "password": password, "device_name": device_name }).to_string(),
    );
    let req = Request::post(format!("{server}/api/v1/sign-in"))
        .header("Content-Type", "application/json")
        .body(body.as_bytes().to_vec())
        .map_err(|e| RemoteError::Protocol(e.to_string()))?;
    let mut resp = agent(&user_agent()).run(req).map_err(map_error)?;
    match resp.status().as_u16() {
        201 => Ok(Zeroizing::new(parse::<Token>(resp.body_mut())?.token)),
        // A server that isn't RustyLocker at all.
        404 | 405 => Err(RemoteError::Protocol("not a RustyLocker server".into())),
        code => Err(status_error(code)),
    }
}

/// What the server says about the account behind a token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Account {
    pub username: String,
    pub device_id: i64,
    pub used_bytes: u64,
    pub quota_bytes: Option<u64>,
}

/// Answer of [`Locker::changes`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Changes {
    /// Pass as `since` next time.
    pub cursor: i64,
    /// Top-level folders other devices changed since `since`.
    pub folders: Vec<String>,
}

pub struct Locker {
    agent: Agent,
    /// `<server>/api/v1`, no trailing slash.
    base: String,
    auth: Zeroizing<String>,
    /// Directories known to exist, so `ensure_dir` costs nothing after the first time.
    dirs: Mutex<HashSet<String>>,
}

impl Locker {
    pub fn new(server_url: &str, token: &str) -> Result<Self, RemoteError> {
        let server = normalize_server_url(server_url)?;
        Ok(Self {
            agent: agent(&user_agent()),
            base: format!("{server}/api/v1"),
            auth: Zeroizing::new(format!("Bearer {token}")),
            dirs: Mutex::new(HashSet::new()),
        })
    }

    fn url(&self, endpoint: &str, path: &str) -> String {
        let mut u = format!("{}/{endpoint}", self.base);
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            u.push('/');
            u.extend(utf8_percent_encode(seg, SEGMENT));
        }
        u
    }

    fn send(&self, method: Method, url: String, headers: &[(&str, &str)], body: Vec<u8>)
        -> Result<ureq::http::Response<Body>, RemoteError> {
        let mut req = Request::builder().method(method).uri(url).header("Authorization", self.auth.as_str());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let req = req.body(body).map_err(|e| RemoteError::Protocol(e.to_string()))?;
        self.agent.run(req).map_err(map_error)
    }

    /// Checks that the token works; also tells how much is stored.
    pub fn check(&self) -> Result<Account, RemoteError> {
        let mut resp = self.send(Method::GET, format!("{}/account", self.base), &[], Vec::new())?;
        match resp.status().as_u16() {
            200 => parse(resp.body_mut()),
            code => Err(status_error(code)),
        }
    }

    /// Ends this device's access. Its files stay on the server.
    pub fn sign_out(&self) -> Result<(), RemoteError> {
        let resp = self.send(Method::POST, format!("{}/sign-out", self.base), &[], Vec::new())?;
        match resp.status().as_u16() {
            204 | 401 => Ok(()),
            code => Err(status_error(code)),
        }
    }

    /// With `since: None`, the current cursor at once. Otherwise waits up to `wait` (at most
    /// [`MAX_CHANGES_WAIT`]) for another device to change something, and returns the folders
    /// it changed (empty when time ran out). A device never hears about its own writes.
    pub fn changes(&self, since: Option<i64>, wait: Duration) -> Result<Changes, RemoteError> {
        let wait = wait.min(MAX_CHANGES_WAIT).as_secs();
        let url = match since {
            Some(since) => format!("{}/changes?since={since}&wait={wait}", self.base),
            None => format!("{}/changes", self.base),
        };
        let mut resp = self.send(Method::GET, url, &[], Vec::new())?;
        match resp.status().as_u16() {
            200 => parse(resp.body_mut()),
            code => Err(status_error(code)),
        }
    }
}

impl RemoteStore for Locker {
    fn list(&self, dir: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        #[derive(Deserialize)]
        struct Entry {
            name: String,
            size: u64,
            is_dir: bool,
        }
        let mut resp = self.send(Method::GET, self.url("list", dir), &[], Vec::new())?;
        match resp.status().as_u16() {
            200 => Ok(parse::<Vec<Entry>>(resp.body_mut())?
                .into_iter()
                .map(|e| RemoteEntry { name: e.name, size: e.size, is_dir: e.is_dir })
                .collect()),
            code => Err(status_error(code)),
        }
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let mut resp = self.send(Method::GET, self.url("files", path), &[], Vec::new())?;
        match resp.status().as_u16() {
            200 => read_body(resp.body_mut()),
            code => Err(status_error(code)),
        }
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<(), RemoteError> {
        let resp = self.send(Method::PUT, self.url("files", path), &[], data.to_vec())?;
        match resp.status().as_u16() {
            200..=204 => Ok(()),
            code => Err(status_error(code)),
        }
    }

    fn put_new(&self, path: &str, data: &[u8]) -> Result<bool, RemoteError> {
        let resp = self.send(Method::PUT, self.url("files", path), &[("If-None-Match", "*")], data.to_vec())?;
        match resp.status().as_u16() {
            200..=204 => Ok(true),
            412 => Ok(false),
            code => Err(status_error(code)),
        }
    }

    fn delete(&self, path: &str) -> Result<(), RemoteError> {
        let resp = self.send(Method::DELETE, self.url("files", path), &[], Vec::new())?;
        match resp.status().as_u16() {
            200..=204 | 404 => {
                let path = path.trim_matches('/');
                self.dirs.lock().unwrap().retain(|d| d != path && !d.starts_with(&format!("{path}/")));
                Ok(())
            }
            code => Err(status_error(code)),
        }
    }

    fn ensure_dir(&self, dir: &str) -> Result<(), RemoteError> {
        let dir = dir.trim_matches('/');
        if dir.is_empty() || self.dirs.lock().unwrap().contains(dir) {
            return Ok(());
        }
        let resp = self.send(Method::PUT, self.url("dirs", dir), &[], Vec::new())?;
        match resp.status().as_u16() {
            200..=204 => {
                self.dirs.lock().unwrap().insert(dir.to_string());
                Ok(())
            }
            code => Err(status_error(code)),
        }
    }
}

/// Test helpers, also for the apps' tests (feature `testing`).
#[cfg(any(test, feature = "testing"))]
#[allow(unused_imports, dead_code)]
pub mod tests {
    use super::*;
    use crate::sync::remote::tests::{Dirs, conformance};

    /// A store on the RustyLocker from rustylocker's `tool/test_server.sh`, or `None` (test
    /// skipped) when `RL_TEST_URL` isn't set. Each call signs in as a new device and gets
    /// its own folder.
    pub fn locker() -> Option<(Locker, String)> {
        let url = std::env::var("RL_TEST_URL").ok()?;
        let user = std::env::var("RL_TEST_USER").unwrap_or_else(|_| "tester".into());
        let password = std::env::var("RL_TEST_PASSWORD").unwrap_or_else(|_| "tester-password".into());
        let token = sign_in(&url, &user, &password, "rustykit test").unwrap();
        let store = Locker::new(&url, &token).unwrap();
        let folder = format!("rk-test-{}", uuid::Uuid::now_v7());
        Some((store, folder))
    }

    #[test]
    fn segments_are_escaped() {
        let l = Locker::new("http://h", "t").unwrap();
        assert_eq!(l.url("files", "/Rusty Coin/a&b/c%d#"), "http://h/api/v1/files/Rusty%20Coin/a%26b/c%25d%23");
        assert_eq!(l.url("list", ""), "http://h/api/v1/list");
    }

    #[test]
    fn locker_behaves_like_the_memory_store() {
        let Some((store, folder)) = locker() else {
            eprintln!("skipped: RL_TEST_URL not set (see rustylocker's tool/test_server.sh)");
            return;
        };
        store.check().unwrap();
        conformance(&store, &folder, Dirs::Real);
        // Names with characters that need escaping survive the round trip.
        store.put(&format!("{folder}/a/x y&z+%"), b"1").unwrap();
        assert!(store.list(&format!("{folder}/a")).unwrap().iter().any(|e| e.name == "x y&z+%"));
        store.delete(&folder).unwrap();
        assert_eq!(store.list(&folder), Err(RemoteError::NotFound));
    }

    #[test]
    fn locker_reports_other_devices_changes() {
        let (Some((a, folder)), Some((b, _))) = (locker(), locker()) else { return };
        let start = b.changes(None, Duration::ZERO).unwrap();
        assert!(start.folders.is_empty());
        let wanted = folder.clone();
        // Other tests write to the same account meanwhile: wait until our folder shows up.
        let waiting = std::thread::spawn(move || {
            let mut since = start.cursor;
            for _ in 0..20 {
                let seen = b.changes(Some(since), Duration::from_secs(20)).unwrap();
                if seen.folders.contains(&wanted) {
                    return true;
                }
                since = seen.cursor;
            }
            false
        });
        std::thread::sleep(Duration::from_millis(300));
        a.ensure_dir(&folder).unwrap();
        a.put(&format!("{folder}/f"), b"1").unwrap();
        assert!(waiting.join().unwrap(), "the change feed never reported {folder}");
        // Its own writes don't wake the writer.
        let own = a.changes(Some(start.cursor), Duration::ZERO).unwrap();
        assert!(!own.folders.contains(&folder), "{own:?} {folder}");
        a.delete(&folder).unwrap();
    }

    #[test]
    fn locker_rejects_wrong_passwords_and_revoked_tokens() {
        let Some((store, _)) = locker() else { return };
        let url = std::env::var("RL_TEST_URL").unwrap();
        let user = std::env::var("RL_TEST_USER").unwrap_or_else(|_| "tester".into());
        assert_eq!(sign_in(&url, &user, "not-the-password", "x").map(|_| ()), Err(RemoteError::Unauthorized));
        store.sign_out().unwrap();
        assert_eq!(store.check(), Err(RemoteError::Unauthorized));
        assert_eq!(Locker::new("http://127.0.0.1:9", "t").unwrap().check(), Err(RemoteError::Offline));
    }
}
