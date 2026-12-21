//! What tells the apps apart. Set once per process, before any vault or
//! sync call. The labels end up in key derivation and file headers, so an
//! app's values must never change once it has users.

use std::sync::OnceLock;

/// A desktop OAuth client for Google Drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoogleClient {
    pub id: &'static str,
    pub secret: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Profile {
    /// Shown to people: HTTP user agent, Nextcloud app-password name, the
    /// page after Google sign-in. E.g. "RustyCoin".
    pub name: &'static str,
    /// The app's version, for the user agent (`env!("CARGO_PKG_VERSION")`).
    pub version: &'static str,
    /// Domain-separation label for keys and AEAD context, e.g. "rustycoin":
    /// `<label>/keyslot/v1/`, `<label>/sync/v1/…`, `<label> sync key check`.
    pub label: &'static str,
    /// Two-letter prefix of the sync file magics (`RC` → `RCSB`, `RCSD`, …).
    pub magic: [u8; 2],
    /// Desktop Google Drive client compiled into this build, if any.
    pub google_client: Option<GoogleClient>,
}

static PROFILE: OnceLock<&'static Profile> = OnceLock::new();

/// Sets the profile. Calling it again with the same profile is a no-op;
/// a different one panics (two apps can't share a process).
pub fn set(p: &'static Profile) {
    let current = PROFILE.get_or_init(|| p);
    assert!(
        std::ptr::eq(*current, p) || **current == *p,
        "rustykit profile already set to {}, not {}",
        current.name,
        p.name
    );
}

/// The profile set by [`set`].
///
/// # Panics
/// If [`set`] hasn't been called.
pub fn get() -> &'static Profile {
    // The crate's own tests run under a test profile.
    #[cfg(test)]
    PROFILE.get_or_init(|| &TEST);
    PROFILE.get().copied().expect("rustykit::profile::set must be called before using the vault or sync")
}

/// Builds a `GoogleClient` from two `option_env!` values (both non-empty).
pub const fn google_client(id: Option<&'static str>, secret: Option<&'static str>) -> Option<GoogleClient> {
    match (id, secret) {
        (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => Some(GoogleClient { id, secret }),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) static TEST: Profile = Profile { name: "RustyKit", version: "0", label: "rustykit-test", magic: *b"RK", google_client: None };
