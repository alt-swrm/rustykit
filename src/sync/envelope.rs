//! Encryption of everything a sync group stores remotely (§9.5).
//!
//! `K_sync` (random, shared by QR) never encrypts anything itself; HKDF-SHA256
//! derives one key per purpose. Every file starts with a small header
//! `magic(4) | u8 format | u32 key epoch (LE)`, and the AAD binds the file to its
//! group and path, so a file can't be renamed, moved to another device's
//! folder or replayed into another group.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{self, NONCE_LEN, SecretKey};

use super::ProtoError as SyncError;

const FORMAT: u8 = 1;
const HEADER_LEN: usize = 9;
/// Plaintext of the key-check file: `<label> sync key check`.
fn key_check_text() -> Vec<u8> {
    format!("{} sync key check", crate::profile::get().label).into_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Batch,
    Device,
    Snapshot,
    /// Small sidecar with a snapshot's metadata, so planning needn't download it.
    Covers,
    KeyCheck,
}

impl Kind {
    /// The profile's two letters, `S`, and the kind: `RCSB` for a RustyCoin batch.
    fn magic(self) -> [u8; 4] {
        let [a, b] = crate::profile::get().magic;
        let k = match self {
            Kind::Batch => b'B',
            Kind::Device => b'D',
            Kind::Snapshot => b'S',
            Kind::Covers => b'C',
            Kind::KeyCheck => b'K',
        };
        [a, b, b'S', k]
    }
}

/// The keys of one sync group at one key epoch.
pub struct GroupKeys {
    sync_id: [u8; 16],
    epoch: u32,
    data: SecretKey,
    snap: SecretKey,
    check: SecretKey,
}

fn derive(k_sync: &SecretKey, sync_id: &[u8; 16], purpose: &str) -> SecretKey {
    let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
    Hkdf::<Sha256>::new(Some(sync_id), k_sync.expose())
        .expand(format!("{}/sync/v1/{purpose}", crate::profile::get().label).as_bytes(), &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    SecretKey::from_slice(&out[..]).expect("length matches")
}

fn cipher(key: &SecretKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(key.expose()).expect("key length is fixed")
}

impl GroupKeys {
    pub fn new(sync_id: [u8; 16], epoch: u32, k_sync: &SecretKey) -> Self {
        Self {
            sync_id,
            epoch,
            data: derive(k_sync, &sync_id, "data"),
            snap: derive(k_sync, &sync_id, "snapshot"),
            check: derive(k_sync, &sync_id, "check"),
        }
    }

    fn header(&self, kind: Kind) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&kind.magic());
        h[4] = FORMAT;
        h[5..].copy_from_slice(&self.epoch.to_le_bytes());
        h
    }

    fn aad(&self, path: &str, header: &[u8]) -> Vec<u8> {
        let mut a = format!("{}/sync/v1/", crate::profile::get().label).into_bytes();
        a.extend(self.sync_id.iter().flat_map(|b| format!("{b:02x}").into_bytes()));
        a.push(b'/');
        a.extend_from_slice(path.as_bytes());
        a.push(0);
        a.extend_from_slice(header);
        a
    }

    fn key(&self, kind: Kind) -> &SecretKey {
        match kind {
            Kind::Batch | Kind::Device | Kind::Covers => &self.data,
            Kind::Snapshot => &self.snap,
            Kind::KeyCheck => &self.check,
        }
    }

    /// `header | nonce | ciphertext`. `path` is relative to the group folder.
    pub fn seal(&self, kind: Kind, path: &str, plaintext: &[u8]) -> Vec<u8> {
        let header = self.header(kind);
        let nonce = crypto::random_bytes::<NONCE_LEN>();
        let ct = cipher(self.key(kind))
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &self.aad(path, &header) })
            .expect("encryption cannot fail");
        let mut out = header.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Checks the header and decrypts. A file from a later key epoch can't be
    /// opened yet; anything else that fails is damaged or from another key.
    pub fn open(&self, kind: Kind, path: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        let (header, rest) = self.check_header(kind, data)?;
        if rest.len() < NONCE_LEN {
            return Err(SyncError::Corrupt);
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        cipher(self.key(kind))
            .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: &self.aad(path, header) })
            .map(Zeroizing::new)
            .map_err(|_| SyncError::Corrupt)
    }

    fn check_header<'a>(&self, kind: Kind, data: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), SyncError> {
        if data.len() < HEADER_LEN || data[..4] != kind.magic() {
            return Err(SyncError::Corrupt);
        }
        if data[4] > FORMAT {
            return Err(SyncError::UpdateRequired);
        }
        let epoch = u32::from_le_bytes(data[5..9].try_into().expect("4 bytes"));
        if epoch != self.epoch {
            return Err(SyncError::WrongKey);
        }
        Ok(data.split_at(HEADER_LEN))
    }

    /// Stored in plaintext `meta.json`, so a wrong key is caught at pairing.
    pub fn key_check(&self) -> Vec<u8> {
        self.seal(Kind::KeyCheck, "meta.json", &key_check_text())
    }

    pub fn verify_key_check(&self, blob: &[u8]) -> Result<(), SyncError> {
        match self.open(Kind::KeyCheck, "meta.json", blob) {
            Ok(pt) if *pt == key_check_text() => Ok(()),
            Ok(_) | Err(SyncError::Corrupt) => Err(SyncError::WrongKey),
            Err(e) => Err(e),
        }
    }

    /// Snapshot: `header | u32 meta length | meta | nonce | wrapped db key | db`.
    /// The database is a SQLCipher file under its own random key, wrapped with
    /// `K_snap`; the AAD of the wrap covers everything before it, so the
    /// plaintext metadata can't be altered either.
    pub fn seal_snapshot(&self, path: &str, meta: &[u8], db_key: &SecretKey, db: &[u8]) -> Vec<u8> {
        let mut out = self.header(Kind::Snapshot).to_vec();
        out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
        out.extend_from_slice(meta);
        let (nonce, wrapped) = crypto::wrap(&self.snap, db_key, &self.aad(path, &out));
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(db);
        out
    }

    /// Returns `(meta, db key, db bytes)`.
    pub fn open_snapshot<'a>(&self, path: &str, data: &'a [u8]) -> Result<(&'a [u8], SecretKey, &'a [u8]), SyncError> {
        let (_, rest) = self.check_header(Kind::Snapshot, data)?;
        let corrupt = || SyncError::Corrupt;
        let len = u32::from_le_bytes(rest.get(..4).ok_or_else(corrupt)?.try_into().expect("4 bytes")) as usize;
        let meta_end = HEADER_LEN + 4 + len;
        let wrap_end = meta_end + NONCE_LEN + crypto::KEY_LEN + 16;
        if data.len() < wrap_end {
            return Err(corrupt());
        }
        let key = crypto::unwrap(
            &self.snap,
            &data[meta_end..meta_end + NONCE_LEN],
            &data[meta_end + NONCE_LEN..wrap_end],
            &self.aad(path, &data[..meta_end]),
        )
        .map_err(|_| corrupt())?;
        Ok((&data[HEADER_LEN + 4..meta_end], key, &data[wrap_end..]))
    }
}

/// All key epochs a device knows. Writes always use the current epoch;
/// reads pick the key by the epoch in the file header, so files written before
/// a key rotation stay readable.
pub struct Keyring {
    current: GroupKeys,
    older: Vec<GroupKeys>,
}

impl Keyring {
    pub fn new(current: GroupKeys, older: Vec<GroupKeys>) -> Self {
        Self { current, older }
    }

    pub fn current(&self) -> &GroupKeys {
        &self.current
    }

    pub fn epoch(&self) -> u32 {
        self.current.epoch
    }

    /// The keys for the epoch in a file's header; [`SyncError::UnknownEpoch`]
    /// if this device doesn't have them (e.g. it joined after a rotation).
    fn for_file(&self, data: &[u8]) -> Result<&GroupKeys, SyncError> {
        let epoch = data
            .get(5..HEADER_LEN)
            .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
            .ok_or(SyncError::Corrupt)?;
        std::iter::once(&self.current)
            .chain(&self.older)
            .find(|k| k.epoch == epoch)
            .ok_or(SyncError::UnknownEpoch)
    }

    pub fn seal(&self, kind: Kind, path: &str, plaintext: &[u8]) -> Vec<u8> {
        self.current.seal(kind, path, plaintext)
    }

    pub fn seal_snapshot(&self, path: &str, meta: &[u8], db_key: &SecretKey, db: &[u8]) -> Vec<u8> {
        self.current.seal_snapshot(path, meta, db_key, db)
    }

    pub fn open(&self, kind: Kind, path: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, SyncError> {
        self.for_file(data)?.open(kind, path, data)
    }

    pub fn open_snapshot<'a>(&self, path: &str, data: &'a [u8]) -> Result<(&'a [u8], SecretKey, &'a [u8]), SyncError> {
        self.for_file(data)?.open_snapshot(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_files_are_bound_to_group_path_and_kind() {
        let k = SecretKey::generate();
        let g = GroupKeys::new([1; 16], 1, &k);
        let blob = g.seal(Kind::Batch, "batches/a/1.rcb", b"rows");
        assert_eq!(&g.open(Kind::Batch, "batches/a/1.rcb", &blob).unwrap()[..], b"rows");
        assert!(matches!(g.open(Kind::Batch, "batches/b/1.rcb", &blob), Err(SyncError::Corrupt)));
        assert!(matches!(g.open(Kind::Device, "batches/a/1.rcb", &blob), Err(SyncError::Corrupt)));
        let other_group = GroupKeys::new([2; 16], 1, &k);
        assert!(matches!(other_group.open(Kind::Batch, "batches/a/1.rcb", &blob), Err(SyncError::Corrupt)));
        let next_epoch = GroupKeys::new([1; 16], 2, &k);
        assert!(matches!(next_epoch.open(Kind::Batch, "batches/a/1.rcb", &blob), Err(SyncError::WrongKey)));
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(g.open(Kind::Batch, "batches/a/1.rcb", &tampered), Err(SyncError::Corrupt)));

        g.verify_key_check(&g.key_check()).unwrap();
        // A keyring opens files of every epoch it knows and writes the current one.
        let ring = Keyring::new(next_epoch, vec![GroupKeys::new([1; 16], 1, &k)]);
        assert_eq!(&ring.open(Kind::Batch, "batches/a/1.rcb", &blob).unwrap()[..], b"rows");
        let newer = ring.seal(Kind::Batch, "batches/a/2.rcb", b"new");
        assert!(matches!(g.open(Kind::Batch, "batches/a/2.rcb", &newer), Err(SyncError::WrongKey)));
        let only_old = Keyring::new(GroupKeys::new([1; 16], 1, &k), vec![]);
        assert!(matches!(only_old.open(Kind::Batch, "batches/a/2.rcb", &newer), Err(SyncError::UnknownEpoch)));
        let wrong = GroupKeys::new([1; 16], 1, &SecretKey::generate());
        assert!(matches!(wrong.verify_key_check(&g.key_check()), Err(SyncError::WrongKey)));
    }

    #[test]
    fn snapshot_metadata_is_authenticated() {
        let g = GroupKeys::new([1; 16], 1, &SecretKey::generate());
        let dbk = SecretKey::generate();
        let blob = g.seal_snapshot("snapshots/x.rcs", b"{\"a\":1}", &dbk, b"DBBYTES");
        let (meta, key, db) = g.open_snapshot("snapshots/x.rcs", &blob).unwrap();
        assert_eq!((meta, key.expose(), db), (&b"{\"a\":1}"[..], dbk.expose(), &b"DBBYTES"[..]));
        let mut tampered = blob.clone();
        tampered[HEADER_LEN + 6] ^= 1; // inside the metadata
        assert!(g.open_snapshot("snapshots/x.rcs", &tampered).is_err());
        assert!(g.open_snapshot("snapshots/y.rcs", &blob).is_err());
    }
}
