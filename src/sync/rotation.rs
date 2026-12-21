//! Key rotation when a device is removed (§9.11).
//!
//! The remover generates the next epoch's sync key and seals it to each
//! remaining device's X25519 key (`keys/e<N>/<signer>/<device>.rck`). It then
//! creates `keys/e<N>.rcr`, a rotation record signed with its Ed25519 key,
//! using a create-only upload: the server lets exactly one rotation per epoch
//! exist. Other devices accept it only when the signer is a member they
//! pinned earlier and isn't itself being removed.
//!
//! A removed device asked to erase its data (`Rotation::erase`) reports it
//! first with `devices/<device>.erased`, signed with its own Ed25519 key.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN, NONCE_LEN, SecretKey};

use super::ProtoError as SyncError;

const FORMAT: u32 = 1;
/// `<label>/sync/v1/<what>\0`: what a signature or key derivation is for.
fn context(what: &str) -> Vec<u8> {
    format!("{}/sync/v1/{what}\0", crate::profile::get().label).into_bytes()
}

pub fn record_path(epoch: u32) -> String {
    format!("keys/e{epoch:06}.rcr")
}

pub fn key_path(epoch: u32, signer: Uuid, device: Uuid) -> String {
    format!("keys/e{epoch:06}/{signer}/{device}.rck")
}

pub fn erased_path(device: Uuid) -> String {
    format!("devices/{device}.erased")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub format: u32,
    pub sync_id: String,
    /// The new epoch.
    pub epoch: u32,
    pub signer: Uuid,
    pub removed: Vec<Uuid>,
    pub remaining: Vec<Uuid>,
    /// SHA-256 (hex) of each remaining device's key file.
    pub key_files: BTreeMap<Uuid, String>,
    /// The signer's cursors when it rotated: a removed device's batches after
    /// its seq here are ignored.
    pub cutoff: BTreeMap<Uuid, i64>,
    pub created: i64,
    /// Removed devices asked to erase their data. Left out when empty, so
    /// older versions read the same records (they just don't erase).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erase: Vec<Uuid>,
}

/// A removed device's report that it erased its data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Erased {
    pub sync_id: String,
    pub device: Uuid,
    pub erased_at: i64,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    /// The record's JSON, signed as is (no canonicalization needed).
    record: String,
    signature: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn sign(context: &[u8], value: &impl Serialize, key: &SigningKey) -> Vec<u8> {
    let record = serde_json::to_string(value).expect("serializable");
    let sig = key.sign(&[context, record.as_bytes()].concat());
    serde_json::to_vec(&Signed { record, signature: B64.encode(sig.to_bytes()) }).expect("serializable")
}

/// Checks the signature of a signed record with `key`.
fn verify_signed(context: &[u8], signed: &Signed, key: &[u8; 32]) -> Result<(), SyncError> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| SyncError::RotationUntrusted)?;
    let sig: [u8; 64] = B64
        .decode(&signed.signature)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(SyncError::RotationUntrusted)?;
    key.verify(&[context, signed.record.as_bytes()].concat(), &Signature::from_bytes(&sig))
        .map_err(|_| SyncError::RotationUntrusted)
}

impl Erased {
    pub fn sign(&self, key: &SigningKey) -> Vec<u8> {
        sign(&context("erased"), self, key)
    }

    /// Parses and checks a report from `device`, whose pinned Ed25519 key is `key`.
    pub fn verify(data: &[u8], sync_id: &str, device: Uuid, key: &[u8; 32]) -> Result<Self, SyncError> {
        let signed: Signed = serde_json::from_slice(data).map_err(|_| SyncError::Corrupt)?;
        verify_signed(&context("erased"), &signed, key)?;
        let e: Erased = serde_json::from_str(&signed.record).map_err(|_| SyncError::Corrupt)?;
        if e.sync_id != sync_id || e.device != device {
            return Err(SyncError::RotationUntrusted);
        }
        Ok(e)
    }
}

impl Rotation {
    pub fn sign(&self, key: &SigningKey) -> Vec<u8> {
        sign(&context("rotation"), self, key)
    }

    /// Whether `device` is removed and asked to erase its data.
    pub fn erases(&self, device: &Uuid) -> bool {
        self.removed.contains(device) && self.erase.contains(device)
    }

    /// Parses and checks a signed record: `signer_key` returns the pinned
    /// Ed25519 key of a device that is a current member, if any.
    pub fn verify(data: &[u8], sync_id: &str, epoch: u32, signer_key: impl Fn(&Uuid) -> Option<[u8; 32]>)
        -> Result<Self, SyncError> {
        let signed: Signed = serde_json::from_slice(data).map_err(|_| SyncError::Corrupt)?;
        let r: Rotation = serde_json::from_str(&signed.record).map_err(|_| SyncError::Corrupt)?;
        if r.format > FORMAT {
            return Err(SyncError::UpdateRequired);
        }
        if r.sync_id != sync_id || r.epoch != epoch || r.removed.contains(&r.signer) {
            return Err(SyncError::RotationUntrusted);
        }
        let key = signer_key(&r.signer).ok_or(SyncError::RotationUntrusted)?;
        verify_signed(&context("rotation"), &signed, &key)?;
        Ok(r)
    }
}

fn wrap_key(shared: &[u8; 32], sync_id: &[u8; 16], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(sync_id), shared).expand(info, &mut k[..]).expect("valid length");
    k
}

fn info(epoch: u32, device: Uuid, eph: &[u8; 32], recipient: &[u8; 32]) -> Vec<u8> {
    let mut i = context("rotation-key");
    i.extend_from_slice(&epoch.to_le_bytes());
    i.extend_from_slice(device.as_bytes());
    i.extend_from_slice(eph);
    i.extend_from_slice(recipient);
    i
}

/// Seals `key` so only `device` (X25519 public key `recipient`) can open it:
/// `ephemeral public key | nonce | ciphertext`.
pub fn seal_key(sync_id: &[u8; 16], epoch: u32, device: Uuid, recipient: &[u8; 32], key: &SecretKey) -> Vec<u8> {
    let eph = StaticSecret::from(crypto::random_bytes::<32>());
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient));
    let info = info(epoch, device, &eph_pub, recipient);
    let k = wrap_key(shared.as_bytes(), sync_id, &info);
    let nonce = crypto::random_bytes::<NONCE_LEN>();
    let ct = XChaCha20Poly1305::new_from_slice(&k[..])
        .expect("key length")
        .encrypt(&XNonce::from(nonce), Payload { msg: key.expose(), aad: &info })
        .expect("encryption cannot fail");
    [&eph_pub[..], &nonce, &ct].concat()
}

pub fn open_key(sync_id: &[u8; 16], epoch: u32, device: Uuid, secret: &StaticSecret, data: &[u8])
    -> Result<SecretKey, SyncError> {
    if data.len() < 32 + NONCE_LEN {
        return Err(SyncError::Corrupt);
    }
    let eph_pub: [u8; 32] = data[..32].try_into().expect("32 bytes");
    let shared = secret.diffie_hellman(&PublicKey::from(eph_pub));
    if !shared.was_contributory() {
        return Err(SyncError::Corrupt);
    }
    let info = info(epoch, device, &eph_pub, PublicKey::from(secret).as_bytes());
    let k = wrap_key(shared.as_bytes(), sync_id, &info);
    let nonce: [u8; NONCE_LEN] = data[32..32 + NONCE_LEN].try_into().expect("nonce length");
    let pt = Zeroizing::new(
        XChaCha20Poly1305::new_from_slice(&k[..])
            .expect("key length")
            .decrypt(&XNonce::from(nonce), Payload { msg: &data[32 + NONCE_LEN..], aad: &info })
            .map_err(|_| SyncError::Corrupt)?,
    );
    SecretKey::from_slice(&pt).map_err(|_| SyncError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(signer: Uuid, removed: Uuid) -> Rotation {
        Rotation {
            format: FORMAT,
            sync_id: "ab".into(),
            epoch: 2,
            signer,
            removed: vec![removed],
            remaining: vec![signer],
            key_files: BTreeMap::new(),
            cutoff: BTreeMap::new(),
            created: 1,
            erase: Vec::new(),
        }
    }

    #[test]
    fn records_verify_only_with_the_pinned_key() {
        let (a, x) = (Uuid::now_v7(), Uuid::now_v7());
        let ka = SigningKey::from_bytes(&crypto::random_bytes());
        let kx = SigningKey::from_bytes(&crypto::random_bytes());
        let pinned = |d: &Uuid| (*d == a).then(|| ka.verifying_key().to_bytes());
        let signed = record(a, x).sign(&ka);
        assert_eq!(Rotation::verify(&signed, "ab", 2, pinned).unwrap(), record(a, x));
        assert!(matches!(Rotation::verify(&signed, "ab", 3, pinned), Err(SyncError::RotationUntrusted)));
        assert!(matches!(Rotation::verify(&signed, "cd", 2, pinned), Err(SyncError::RotationUntrusted)));
        // Signed by someone else claiming to be a.
        let forged = record(a, x).sign(&kx);
        assert!(matches!(Rotation::verify(&forged, "ab", 2, pinned), Err(SyncError::RotationUntrusted)));
        // Altered after signing.
        let mut s: Signed = serde_json::from_slice(&signed).unwrap();
        s.record = s.record.replace("\"epoch\":2", "\"epoch\":2 ");
        let altered = serde_json::to_vec(&s).unwrap();
        assert!(Rotation::verify(&altered, "ab", 2, pinned).is_err());
        // An unknown signer, or one removing itself, isn't accepted.
        let by_x = record(x, a).sign(&kx);
        assert!(matches!(Rotation::verify(&by_x, "ab", 2, pinned), Err(SyncError::RotationUntrusted)));
        let self_removal = record(a, a).sign(&ka);
        assert!(matches!(Rotation::verify(&self_removal, "ab", 2, pinned), Err(SyncError::RotationUntrusted)));
    }

    #[test]
    fn records_without_erase_keep_the_old_format() {
        let (a, x) = (Uuid::now_v7(), Uuid::now_v7());
        let plain = serde_json::to_string(&record(a, x)).unwrap();
        assert!(!plain.contains("erase"));
        let mut r = record(a, x);
        r.erase = vec![x];
        let k = SigningKey::from_bytes(&crypto::random_bytes());
        let back = Rotation::verify(&r.sign(&k), "ab", 2, |_| Some(k.verifying_key().to_bytes())).unwrap();
        assert!(back.erases(&x));
        assert!(!back.erases(&a));
        // Listed for erasing but not removed: nothing to erase.
        r.erase = vec![a];
        assert!(!r.erases(&a));
    }

    #[test]
    fn erase_reports_verify_with_the_device_key() {
        let (x, y) = (Uuid::now_v7(), Uuid::now_v7());
        let kx = SigningKey::from_bytes(&crypto::random_bytes());
        let ky = SigningKey::from_bytes(&crypto::random_bytes());
        let e = Erased { sync_id: "ab".into(), device: x, erased_at: 5 };
        let signed = e.sign(&kx);
        let px = kx.verifying_key().to_bytes();
        assert_eq!(Erased::verify(&signed, "ab", x, &px).unwrap(), e);
        assert!(Erased::verify(&signed, "cd", x, &px).is_err());
        assert!(Erased::verify(&signed, "ab", y, &px).is_err());
        assert!(Erased::verify(&e.sign(&ky), "ab", x, &px).is_err());
        // A rotation signature doesn't pass as an erase report.
        let as_rotation = sign(&context("rotation"), &e, &kx);
        assert!(Erased::verify(&as_rotation, "ab", x, &px).is_err());
    }

    #[test]
    fn sealed_keys_open_only_for_their_device() {
        let sync_id = [3; 16];
        let (d, other) = (Uuid::now_v7(), Uuid::now_v7());
        let secret = StaticSecret::from(crypto::random_bytes::<32>());
        let public = PublicKey::from(&secret).to_bytes();
        let key = SecretKey::generate();
        let sealed = seal_key(&sync_id, 2, d, &public, &key);
        assert_eq!(open_key(&sync_id, 2, d, &secret, &sealed).unwrap().expose(), key.expose());
        assert!(open_key(&sync_id, 3, d, &secret, &sealed).is_err());
        assert!(open_key(&sync_id, 2, other, &secret, &sealed).is_err());
        let wrong = StaticSecret::from(crypto::random_bytes::<32>());
        assert!(open_key(&sync_id, 2, d, &wrong, &sealed).is_err());
    }
}
