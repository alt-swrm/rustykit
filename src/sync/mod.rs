//! Building blocks for sync through a dumb, untrusted file store. The
//! engine (what to upload, how to merge) stays in each app.

pub mod envelope;
pub mod gdrive;
pub mod locker;
pub mod pairing;
pub mod remote;
pub mod rotation;
pub mod webdav;

/// Why reading sync data failed. Apps fold these into their own sync error
/// (same names, so a `From` impl maps them one to one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// The sync key doesn't match the group (wrong code, or the key was rotated).
    #[error("wrong sync key")]
    WrongKey,
    #[error("remote data is damaged")]
    Corrupt,
    /// Written by a newer app version.
    #[error("remote data needs a newer app version")]
    UpdateRequired,
    #[error("not a pairing code")]
    InvalidCode,
    /// A key rotation isn't signed by a known group member.
    #[error("a key rotation could not be verified")]
    RotationUntrusted,
    /// A file encrypted under a key epoch this device doesn't have.
    #[error("file from an unknown key epoch")]
    UnknownEpoch,
}

/// `<name>/<version>`, e.g. `RustyCoin/0.1.0`.
pub(crate) fn user_agent() -> String {
    let p = crate::profile::get();
    format!("{}/{}", p.name, p.version)
}
