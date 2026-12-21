//! The storage a sync group lives on (§9.8). A dumb file store: it only ever
//! sees ciphertext, and everything above this trait is backend-agnostic.
//! Paths are `/`-separated and relative to the store's root folder.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoteError {
    #[error("server unreachable")]
    Offline,
    #[error("login rejected")]
    Unauthorized,
    #[error("not found")]
    NotFound,
    #[error("server storage is full")]
    InsufficientStorage,
    #[error("server error {0}")]
    Server(u16),
    #[error("unexpected response: {0}")]
    Protocol(String),
    /// The server's certificate has expired (or isn't valid yet).
    #[error("server certificate expired")]
    CertificateExpired,
    /// Self-signed, unknown issuer, or issued for another name.
    #[error("server certificate not trusted")]
    CertificateUntrusted,
    /// Plain HTTP, which only debug builds accept.
    #[error("unencrypted connection refused")]
    Insecure,
    /// The access token handed in by the platform expired (Google Drive on
    /// Android): get a fresh one and try again.
    #[error("access token expired")]
    TokenExpired,
    /// The user cancelled a sign-in, or it timed out.
    #[error("sign-in cancelled")]
    Cancelled,
}

pub trait RemoteStore: Send + Sync {
    /// Direct children of `dir`. A missing directory is [`RemoteError::NotFound`].
    fn list(&self, dir: &str) -> Result<Vec<RemoteEntry>, RemoteError>;
    fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError>;
    /// Creates or atomically replaces a file. The parent directory must exist.
    fn put(&self, path: &str, data: &[u8]) -> Result<(), RemoteError>;
    /// Creates a file only if it doesn't exist yet, atomically on the server:
    /// `Ok(false)` if it already existed. Decides which of two concurrent key
    /// rotations wins.
    fn put_new(&self, path: &str, data: &[u8]) -> Result<bool, RemoteError>;
    /// Deleting a missing file succeeds.
    fn delete(&self, path: &str) -> Result<(), RemoteError>;
    /// Creates `dir` and its parents; existing ones are fine.
    fn ensure_dir(&self, dir: &str) -> Result<(), RemoteError>;
    /// Loads everything below `dir` at once, for stores where each request
    /// is slow (Google Drive); later listings and reads there may use it.
    /// What this store writes itself stays visible.
    fn prefetch(&self, _dir: &str) -> Result<(), RemoteError> {
        Ok(())
    }
    /// Whether [`put_new`](Self::put_new) is atomic on the server. Where it
    /// isn't (Google Drive), two devices can both believe they created a file;
    /// the earliest copy is the one everybody reads.
    fn atomic_create(&self) -> bool {
        true
    }
}

/// What the next calls to a [`MemoryStore`] should get wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Every call fails with [`RemoteError::Offline`].
    Offline,
    /// The next upload is lost and reports an error.
    DropPut,
    /// The next upload is stored, but the response is lost.
    LosePutResponse,
}

/// In-memory store for tests, with fault injection.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    fault: Option<Fault>,
    puts: usize,
    /// Like Google Drive whose listing lags: `put_new` of an existing file
    /// reports success, and its copy is a later duplicate nobody reads.
    blind_create: bool,
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_fault(&self, fault: Option<Fault>) {
        self.inner.lock().unwrap().fault = fault;
    }

    pub fn set_blind_create(&self, on: bool) {
        self.inner.lock().unwrap().blind_create = on;
    }

    /// Paths of all files, sorted.
    pub fn files(&self) -> Vec<String> {
        self.inner.lock().unwrap().files.keys().cloned().collect()
    }

    pub fn put_count(&self) -> usize {
        self.inner.lock().unwrap().puts
    }

    pub fn raw(&self, path: &str) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().files.get(path).cloned()
    }

    pub fn set_raw(&self, path: &str, data: Vec<u8>) {
        self.inner.lock().unwrap().files.insert(path.to_string(), data);
    }

    fn check(inner: &Inner) -> Result<(), RemoteError> {
        if inner.fault == Some(Fault::Offline) { Err(RemoteError::Offline) } else { Ok(()) }
    }
}

impl RemoteStore for MemoryStore {
    fn list(&self, dir: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        let inner = self.inner.lock().unwrap();
        Self::check(&inner)?;
        if !dir.is_empty() && !inner.dirs.contains(dir) {
            return Err(RemoteError::NotFound);
        }
        let mut out: Vec<RemoteEntry> = inner
            .dirs
            .iter()
            .filter(|d| parent(d) == dir && !d.is_empty())
            .map(|d| RemoteEntry { name: d.rsplit('/').next().unwrap().into(), size: 0, is_dir: true })
            .collect();
        out.extend(inner.files.iter().filter(|(p, _)| parent(p) == dir).map(|(p, data)| RemoteEntry {
            name: p.rsplit('/').next().unwrap().into(),
            size: data.len() as u64,
            is_dir: false,
        }));
        Ok(out)
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, RemoteError> {
        let inner = self.inner.lock().unwrap();
        Self::check(&inner)?;
        inner.files.get(path).cloned().ok_or(RemoteError::NotFound)
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<(), RemoteError> {
        let mut inner = self.inner.lock().unwrap();
        Self::check(&inner)?;
        let dir = parent(path);
        if !dir.is_empty() && !inner.dirs.contains(dir) {
            return Err(RemoteError::Server(409));
        }
        match inner.fault.take() {
            Some(Fault::DropPut) => return Err(RemoteError::Server(500)),
            Some(Fault::LosePutResponse) => {
                inner.files.insert(path.to_string(), data.to_vec());
                return Err(RemoteError::Offline);
            }
            other => inner.fault = other,
        }
        inner.puts += 1;
        inner.files.insert(path.to_string(), data.to_vec());
        Ok(())
    }

    fn put_new(&self, path: &str, data: &[u8]) -> Result<bool, RemoteError> {
        {
            let inner = self.inner.lock().unwrap();
            Self::check(&inner)?;
            if inner.files.contains_key(path) {
                return Ok(inner.blind_create);
            }
        }
        self.put(path, data).map(|_| true)
    }

    fn delete(&self, path: &str) -> Result<(), RemoteError> {
        let mut inner = self.inner.lock().unwrap();
        Self::check(&inner)?;
        inner.files.remove(path);
        Ok(())
    }

    fn ensure_dir(&self, dir: &str) -> Result<(), RemoteError> {
        let mut inner = self.inner.lock().unwrap();
        Self::check(&inner)?;
        let mut acc = String::new();
        for part in dir.split('/').filter(|p| !p.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            inner.dirs.insert(acc.clone());
        }
        Ok(())
    }

    fn atomic_create(&self) -> bool {
        !self.inner.lock().unwrap().blind_create
    }
}

/// Test helpers, also for the apps' tests (feature `testing`).
#[cfg(any(test, feature = "testing"))]
#[allow(unused_imports, dead_code)]
pub mod tests {
    use super::*;

    /// How a backend treats directories.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Dirs {
        /// Real directories: a missing one is NotFound, and a put needs its parent.
        Real,
        /// Implied by the paths of files (Google Drive): a missing directory
        /// is empty and `ensure_dir` does nothing.
        Implied,
    }

    /// Behavior every backend must share; `root` is a fresh folder.
    pub fn conformance(s: &dyn RemoteStore, root: &str, dirs: Dirs) {
        let p = |rel: &str| format!("{root}/{rel}");
        match dirs {
            Dirs::Real => {
                assert_eq!(s.list(&p("a")), Err(RemoteError::NotFound));
                assert!(s.put(&p("a/b/f"), b"x").is_err(), "parent must exist");
            }
            Dirs::Implied => assert_eq!(s.list(&p("a")), Ok(Vec::new())),
        }
        assert_eq!(s.get(&p("nothing")), Err(RemoteError::NotFound));
        s.ensure_dir(&p("a/b")).unwrap();
        s.ensure_dir(&p("a/b")).unwrap();
        s.put(&p("a/b/f"), b"xy").unwrap();
        s.put(&p("a/g"), b"z").unwrap();
        s.put(&p("a/g"), b"zz").unwrap(); // replace
        let mut names: Vec<_> = s.list(&p("a")).unwrap().into_iter().map(|e| (e.name, e.size, e.is_dir)).collect();
        names.sort();
        assert_eq!(names, [("b".into(), 0, true), ("g".into(), 2, false)]);
        let names: Vec<_> = s.list(&p("a/b")).unwrap().into_iter().map(|e| (e.name, e.size, e.is_dir)).collect();
        assert_eq!(names, [("f".into(), 2, false)]);
        assert_eq!(s.get(&p("a/g")).unwrap(), b"zz");
        let big: Vec<u8> = (0..3_000_000u32).map(|i| i as u8).collect();
        s.put(&p("a/big"), &big).unwrap();
        assert_eq!(s.get(&p("a/big")).unwrap(), big);
        assert!(s.put_new(&p("a/new"), b"first").unwrap());
        assert!(!s.put_new(&p("a/new"), b"second").unwrap());
        assert_eq!(s.get(&p("a/new")).unwrap(), b"first");
        s.delete(&p("a/b/f")).unwrap();
        s.delete(&p("a/b/f")).unwrap();
        assert_eq!(s.get(&p("a/b/f")), Err(RemoteError::NotFound));
        assert!(s.list(&p("a/b")).unwrap().is_empty());
    }

    #[test]
    fn memory_store_behaves_like_a_file_tree() {
        let s = MemoryStore::new();
        conformance(&s, "root", Dirs::Real);
        s.ensure_dir("a").unwrap();
        s.set_fault(Some(Fault::LosePutResponse));
        assert!(s.put("a/h", b"1").is_err());
        assert_eq!(s.get("a/h").unwrap(), b"1"); // stored anyway
        s.set_fault(Some(Fault::DropPut));
        assert!(s.put("a/i", b"1").is_err());
        assert_eq!(s.get("a/i"), Err(RemoteError::NotFound));
        s.set_fault(Some(Fault::Offline));
        assert_eq!(s.list(""), Err(RemoteError::Offline));
    }
}
