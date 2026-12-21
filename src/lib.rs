//! Shared core of RustyCoin and RustyBucket.
//!
//! - [`crypto`]: key derivation, key wrapping, recovery codes.
//! - [`vault`]: an encrypted SQLCipher database plus the key file that
//!   unlocks it (PIN/password, recovery code, biometric slots).
//! - [`hlc`]: hybrid logical clock for `updated_at`.
//! - [`sync`]: building blocks for sync through an untrusted file store —
//!   file encryption, key rotation, pairing codes, and the WebDAV
//!   (Nextcloud) and Google Drive stores. The engine that decides what to
//!   upload and how to merge stays in each app: it knows the app's tables.
//!
//! Each app calls [`profile::set`] once at startup with its own
//! [`profile::Profile`]: names, crypto labels and file markers differ per
//! app, so data of one can never be read as the other's.

pub mod crypto;
pub mod error;
pub mod hlc;
pub mod profile;
pub mod sync;
pub mod vault;

pub use error::{KitError, KitResult};
