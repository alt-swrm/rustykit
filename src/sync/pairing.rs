//! Pairing codes: `<xx>sync1:` (`rcsync1:` for RustyCoin) + base64url(compact JSON), shown as a QR
//! code or copyable text. A code carries the server and the sync key, never a
//! password: each device logs in itself and gets its own app password.
//! A Google Drive code (`b: "gdrive"`) names the account and has no server
//! or folder.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::SecretKey;

use super::ProtoError as SyncError;

/// `rcsync1:` for RustyCoin: the profile's letters, lowercase.
fn prefix() -> String {
    let [a, b] = crate::profile::get().magic;
    format!("{}{}sync1:", (a as char).to_ascii_lowercase(), (b as char).to_ascii_lowercase())
}

#[derive(Clone)]
pub struct PairingCode {
    pub backend: String,
    pub server_url: String,
    pub username: String,
    pub folder: String,
    pub sync_id: [u8; 16],
    pub key: SecretKey,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    b: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    u: String,
    n: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    f: String,
    s: String,
    k: String,
}

impl PairingCode {
    pub fn encode(&self) -> Zeroizing<String> {
        let wire = Zeroizing::new(
            serde_json::to_vec(&Wire {
                b: self.backend.clone(),
                u: self.server_url.clone(),
                n: self.username.clone(),
                f: self.folder.clone(),
                s: B64.encode(self.sync_id),
                k: B64.encode(self.key.expose()),
            })
            .expect("serializable"),
        );
        Zeroizing::new(format!("{}{}", prefix(), B64.encode(&*wire)))
    }

    /// Accepts the code with surrounding whitespace (pasted text).
    pub fn parse(code: &str) -> Result<Self, SyncError> {
        let body = code.trim().strip_prefix(prefix().as_str()).ok_or(SyncError::InvalidCode)?;
        let json = Zeroizing::new(B64.decode(body).map_err(|_| SyncError::InvalidCode)?);
        let w: Wire = serde_json::from_slice(&json).map_err(|_| SyncError::InvalidCode)?;
        let sync_id = B64.decode(&w.s).ok().and_then(|v| v.try_into().ok()).ok_or(SyncError::InvalidCode)?;
        let key = Zeroizing::new(B64.decode(&w.k).map_err(|_| SyncError::InvalidCode)?);
        Ok(Self {
            backend: w.b,
            server_url: w.u,
            username: w.n,
            folder: w.f,
            sync_id,
            key: SecretKey::from_slice(&key).map_err(|_| SyncError::InvalidCode)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_garbage() {
        let code = PairingCode {
            backend: "webdav".into(),
            server_url: "https://cloud.example.org".into(),
            username: "anna".into(),
            folder: "RustyCoin".into(),
            sync_id: [7; 16],
            key: SecretKey::generate(),
        };
        let text = code.encode();
        assert!(text.starts_with("rksync1:")); // the test profile's letters
        assert!(text.len() < 250, "{}", text.len()); // fits a small QR code
        let back = PairingCode::parse(&format!("  {}\n", *text)).unwrap();
        assert_eq!((back.server_url.as_str(), back.username.as_str(), back.sync_id), ("https://cloud.example.org", "anna", [7; 16]));
        assert_eq!(back.key.expose(), code.key.expose());
        let drive = PairingCode {
            backend: "gdrive".into(),
            server_url: String::new(),
            username: "anna@gmail.com".into(),
            folder: String::new(),
            sync_id: [7; 16],
            key: SecretKey::generate(),
        };
        let text = drive.encode();
        let json = String::from_utf8(B64.decode(text.strip_prefix(prefix().as_str()).unwrap()).unwrap()).unwrap();
        assert!(!json.contains("\"u\"") && !json.contains("\"f\""), "{json}");
        let back = PairingCode::parse(&text).unwrap();
        assert_eq!((back.backend.as_str(), back.username.as_str(), back.folder.as_str()), ("gdrive", "anna@gmail.com", ""));
        for bad in ["", "rcsync1:", "rcsync1:!!!", "rcsync2:e30", "rcsync1:e30"] {
            assert!(matches!(PairingCode::parse(bad), Err(SyncError::InvalidCode)), "{bad}");
        }
    }
}
