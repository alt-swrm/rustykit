//! The vault: an encrypted database plus the key file that unlocks it.
//!
//! The database key (DEK) is random; each unlock method ("slot") wraps it
//! under its own key: Argon2id of the PIN/password, Argon2id of the recovery
//! code, or a random key the platform keeps behind biometrics. Only
//! `keys.json` is unencrypted. The app says how its database is opened and
//! migrated through [`VaultSpec`].

mod keyfile;

use std::fs;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use keyfile::SlotKind;
use keyfile::KeyFile;

use crate::crypto::{KdfParams, SecretKey, recovery};
use crate::error::KitError as CoreError;

/// What the app decides about its vault.
pub trait VaultSpec {
    /// The app's error type; vault errors convert into it.
    type Error: From<CoreError> + From<std::io::Error>;
    /// The app's identity; applied on every vault entry point.
    const PROFILE: &'static crate::profile::Profile;
    /// The database file in the vault folder, e.g. `rustycoin.db`.
    const DB_FILE: &'static str;
    /// Opens (or creates) the encrypted database with `key` and migrates it.
    fn open_db(path: &Path, key: &SecretKey) -> Result<Connection, Self::Error>;
    /// Removes files the app keeps beside the database that belong to it:
    /// called before a new vault is created and when one is erased.
    fn remove_extra(_dir: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

const KEY_FILE: &str = "keys.json";
/// Left by an erase (§9.11) so the next screen can say why the data is gone.
const ERASED_FILE: &str = "erased.json";

/// Wrong attempts allowed before cooldowns start.
const FREE_ATTEMPTS: u32 = 5;
const BASE_COOLDOWN_SECS: u64 = 30;
const MAX_COOLDOWN_SECS: u64 = 3600;

pub const MIN_PIN_LEN: usize = 6;
pub const MIN_PASSWORD_LEN: usize = 8;

/// Whether the user unlocks with a numeric PIN or a free-form password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Pin,
    Password,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultStatus {
    NotCreated,
    Locked { secret_kind: SecretKind, biometric_enabled: bool },
}

/// Why the vault is gone: another device removed this one from sync and asked
/// it to erase its data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasedNotice {
    /// The name of the device that asked.
    pub by: String,
    /// Unix ms.
    pub at: i64,
}

pub enum Credential<'a> {
    Secret(&'a str),
    RecoveryCode(&'a str),
    BiometricKey(&'a SecretKey),
}

pub struct Vault<S: VaultSpec> {
    dir: PathBuf,
    keys: KeyFile,
    dek: SecretKey,
    conn: Connection,
    kdf: KdfParams,
    spec: PhantomData<S>,
}

type Res<T, S> = Result<T, <S as VaultSpec>::Error>;

impl<S: VaultSpec> Vault<S> {
    pub fn status(dir: &Path) -> Res<VaultStatus, S> {
        crate::profile::set(S::PROFILE);
        let path = dir.join(KEY_FILE);
        if !path.exists() {
            return Ok(VaultStatus::NotCreated);
        }
        let kf = KeyFile::load(&path)?;
        Ok(VaultStatus::Locked {
            secret_kind: kf.secret_kind,
            biometric_enabled: kf.has_slot(SlotKind::Biometric),
        })
    }

    /// Creates a new vault. Returns it unlocked, with the recovery code to show the user once.
    pub fn create(dir: &Path, secret: &str, kind: SecretKind) -> Res<(Self, Zeroizing<String>), S> {
        Self::create_with(dir, secret, kind, KdfParams::DEFAULT)
    }

    /// Like [`Self::create`] with explicit KDF costs (tests use [`KdfParams::TEST`]).
    #[doc(hidden)]
    pub fn create_with(dir: &Path, secret: &str, kind: SecretKind, kdf: KdfParams)
        -> Res<(Self, Zeroizing<String>), S> {
        crate::profile::set(S::PROFILE);
        validate_secret(secret, kind)?;
        fs::create_dir_all(dir)?;
        if dir.join(KEY_FILE).exists() {
            return Err(CoreError::VaultAlreadyExists.into());
        }
        // A DB without a key file is a leftover from an interrupted create or
        // erase: unusable, discard. So are an erase's notice and capture files.
        remove_db_files::<S>(dir)?;
        remove_if_exists(&dir.join(ERASED_FILE))?;
        S::remove_extra(dir).map_err(CoreError::from)?;

        let dek = SecretKey::generate();
        let conn = S::open_db(&dir.join(S::DB_FILE), &dek)?;

        let code = recovery::generate();
        let mut keys = KeyFile::new(kind);
        keys.set_derived_slot(SlotKind::Secret, secret.as_bytes(), &dek, kdf)?;
        let norm = recovery::normalize(&code).expect("generated code is valid");
        keys.set_derived_slot(SlotKind::Recovery, norm.as_bytes(), &dek, kdf)?;
        // Written last: its presence marks the vault as created.
        keys.save(&dir.join(KEY_FILE))?;

        Ok((Self { dir: dir.to_path_buf(), keys, dek, conn, kdf, spec: PhantomData }, code))
    }

    pub fn unlock(dir: &Path, cred: Credential) -> Res<Self, S> {
        Self::unlock_at(dir, cred, now_secs())
    }

    /// Like [`Self::unlock`] at a given time (unix seconds), for cooldown tests.
    #[doc(hidden)]
    pub fn unlock_at(dir: &Path, cred: Credential, now: u64) -> Res<Self, S> {
        crate::profile::set(S::PROFILE);
        let key_path = dir.join(KEY_FILE);
        if !key_path.exists() {
            return Err(CoreError::VaultNotFound.into());
        }
        let mut keys = KeyFile::load(&key_path)?;

        if let Some(wait) = cooldown_remaining(&keys, now) {
            return Err(CoreError::TooManyAttempts { retry_after_secs: wait }.into());
        }

        let result = match cred {
            Credential::Secret(s) => keys.open_derived_slot(SlotKind::Secret, s.as_bytes()),
            Credential::RecoveryCode(c) => match recovery::normalize(c) {
                Some(n) => keys.open_derived_slot(SlotKind::Recovery, n.as_bytes()),
                None => Err(CoreError::WrongCredentials),
            },
            Credential::BiometricKey(k) => keys.open_raw_slot(SlotKind::Biometric, k),
        };

        let dek = match result {
            Ok(dek) => dek,
            Err(CoreError::WrongCredentials) => {
                keys.failed_attempts += 1;
                keys.last_failed_at = now;
                keys.save(&key_path)?;
                return Err(match cooldown_remaining(&keys, now) {
                    Some(wait) => CoreError::TooManyAttempts { retry_after_secs: wait },
                    None => CoreError::WrongCredentials,
                }
                .into());
            }
            Err(e) => return Err(e.into()),
        };

        if keys.failed_attempts > 0 {
            keys.failed_attempts = 0;
            keys.last_failed_at = 0;
            keys.save(&key_path)?;
        }

        let conn = S::open_db(&dir.join(S::DB_FILE), &dek)?;
        let kdf = keys.slot(SlotKind::Secret).and_then(|s| s.kdf).unwrap_or(KdfParams::DEFAULT);
        Ok(Self { dir: dir.to_path_buf(), keys, dek, conn, kdf, spec: PhantomData })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn secret_kind(&self) -> SecretKind {
        self.keys.secret_kind
    }

    /// Replaces the PIN/password. Only re-wraps the DEK; the database is untouched.
    pub fn change_secret(&mut self, new_secret: &str, kind: SecretKind) -> Res<(), S> {
        validate_secret(new_secret, kind)?;
        let mut keys = self.keys.clone();
        keys.secret_kind = kind;
        keys.set_derived_slot(SlotKind::Secret, new_secret.as_bytes(), &self.dek, self.kdf)?;
        self.commit_keys(keys)
    }

    /// Invalidates the old recovery code and returns a new one.
    pub fn regenerate_recovery_code(&mut self) -> Res<Zeroizing<String>, S> {
        let code = recovery::generate();
        let norm = recovery::normalize(&code).expect("generated code is valid");
        let mut keys = self.keys.clone();
        keys.set_derived_slot(SlotKind::Recovery, norm.as_bytes(), &self.dek, self.kdf)?;
        self.commit_keys(keys)?;
        Ok(code)
    }

    /// Creates a biometric slot. The returned KEK must be handed to the platform
    /// keystore (biometric-bound) and is needed for every biometric unlock.
    pub fn enable_biometric(&mut self) -> Res<SecretKey, S> {
        let kek = SecretKey::generate();
        let mut keys = self.keys.clone();
        keys.set_raw_slot(SlotKind::Biometric, &kek, &self.dek);
        self.commit_keys(keys)?;
        Ok(kek)
    }

    pub fn disable_biometric(&mut self) -> Res<(), S> {
        let mut keys = self.keys.clone();
        keys.remove_slot(SlotKind::Biometric);
        self.commit_keys(keys)
    }

    pub fn biometric_enabled(&self) -> bool {
        self.keys.has_slot(SlotKind::Biometric)
    }

    /// Erases the vault (§9.11) and leaves `notice` in its folder. The key file
    /// goes first: without it the database can't be opened, even with the
    /// PIN, so an erase cut short already leaves nothing readable. Then the
    /// database, the app's extra files and the rest of the folder.
    pub fn erase(self, notice: &ErasedNotice) -> Res<(), S> {
        let dir = self.dir.clone();
        // Closes the database and wipes the keys from memory.
        drop(self);
        fs::write(dir.join(ERASED_FILE), serde_json::to_vec(notice).expect("serializable"))?;
        remove_if_exists(&dir.join(KEY_FILE))?;
        remove_db_files::<S>(&dir)?;
        S::remove_extra(&dir).map_err(CoreError::from)?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_name() == ERASED_FILE {
                continue;
            }
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    /// The notice of an erase, while no new vault was created.
    pub fn erased_notice(dir: &Path) -> Option<ErasedNotice> {
        if dir.join(KEY_FILE).exists() {
            return None;
        }
        serde_json::from_slice(&fs::read(dir.join(ERASED_FILE)).ok()?).ok()
    }

    pub fn dismiss_erased_notice(dir: &Path) -> Res<(), S> {
        Ok(remove_if_exists(&dir.join(ERASED_FILE))?)
    }

    /// Persist first, then update memory, so a failed write leaves both consistent.
    fn commit_keys(&mut self, keys: KeyFile) -> Res<(), S> {
        keys.save(&self.dir.join(KEY_FILE))?;
        self.keys = keys;
        Ok(())
    }
}

fn validate_secret(secret: &str, kind: SecretKind) -> Result<(), CoreError> {
    let ok = match kind {
        SecretKind::Pin => {
            secret.len() >= MIN_PIN_LEN && secret.bytes().all(|b| b.is_ascii_digit())
        }
        SecretKind::Password => secret.chars().count() >= MIN_PASSWORD_LEN,
    };
    if ok { Ok(()) } else { Err(CoreError::WeakSecret) }
}

fn cooldown_remaining(keys: &KeyFile, now: u64) -> Option<u64> {
    let over = keys.failed_attempts.checked_sub(FREE_ATTEMPTS)?;
    let cooldown = BASE_COOLDOWN_SECS
        .saturating_mul(1u64 << over.min(16))
        .min(MAX_COOLDOWN_SECS);
    let until = keys.last_failed_at.saturating_add(cooldown);
    (now < until).then(|| until - now)
}

fn remove_db_files<S: VaultSpec>(dir: &Path) -> Result<(), CoreError> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let p = dir.join(format!("{}{suffix}", S::DB_FILE));
        if p.exists() {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), CoreError> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plain SQLCipher database with one table.
    pub(crate) struct TestSpec;

    pub(crate) const EXTRA: &str = "extra.bin";

    impl VaultSpec for TestSpec {
        type Error = CoreError;
        const PROFILE: &'static crate::profile::Profile = &crate::profile::TEST;
        const DB_FILE: &'static str = "test.db";
        fn open_db(path: &Path, key: &SecretKey) -> Result<Connection, CoreError> {
            let hex: String = key.expose().iter().map(|b| format!("{b:02x}")).collect();
            let c = Connection::open(path).map_err(|e| CoreError::Io(e.to_string()))?;
            c.execute_batch(&format!(
                "PRAGMA key = \"x'{hex}'\"; CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT);"
            ))
            .map_err(|_| CoreError::WrongCredentials)?;
            Ok(c)
        }
        fn remove_extra(dir: &Path) -> std::io::Result<()> {
            match fs::remove_file(dir.join(EXTRA)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }
    }

    type Vault = super::Vault<TestSpec>;
    const DB_FILE: &str = TestSpec::DB_FILE;

    const PIN: &str = "135790";
    const T0: u64 = 1_760_000_000;

    fn create(dir: &Path) -> (Vault, Zeroizing<String>) {
        Vault::create_with(dir, PIN, SecretKind::Pin, KdfParams::TEST).unwrap()
    }

    fn put(v: &Vault, val: &str) {
        v.conn().execute("INSERT OR REPLACE INTO setting(key, value) VALUES ('k', ?1)", [val]).unwrap();
    }

    fn get(v: &Vault) -> String {
        v.conn().query_row("SELECT value FROM setting WHERE key = 'k'", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn erase_leaves_only_the_notice() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = create(dir.path());
        put(&v, "secret");
        fs::write(dir.path().join(EXTRA), b"app data").unwrap();
        fs::create_dir_all(dir.path().join("sync-tmp")).unwrap();
        assert_eq!(Vault::erased_notice(dir.path()), None);

        let notice = ErasedNotice { by: "Pixel".into(), at: 42 };
        v.erase(&notice).unwrap();
        let left: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, [ERASED_FILE]);
        assert_eq!(Vault::status(dir.path()).unwrap(), VaultStatus::NotCreated);
        assert_eq!(Vault::erased_notice(dir.path()), Some(notice));
        assert!(matches!(Vault::unlock(dir.path(), Credential::Secret(PIN)), Err(CoreError::VaultNotFound)));

        // A new vault starts clean; the notice goes with it.
        let (v, _) = create(dir.path());
        assert_eq!(Vault::erased_notice(dir.path()), None);
        assert!(!dir.path().join(ERASED_FILE).exists());
        drop(v);
    }

    #[test]
    fn an_erase_cut_short_after_the_key_file_leaves_nothing_readable() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = create(dir.path());
        put(&v, "secret");
        drop(v);
        let notice = ErasedNotice { by: "Pixel".into(), at: 42 };
        fs::write(dir.path().join(ERASED_FILE), serde_json::to_vec(&notice).unwrap()).unwrap();
        fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
        assert!(dir.path().join(DB_FILE).exists());
        assert_eq!(Vault::status(dir.path()).unwrap(), VaultStatus::NotCreated);
        assert_eq!(Vault::erased_notice(dir.path()), Some(notice));
        Vault::dismiss_erased_notice(dir.path()).unwrap();
        assert_eq!(Vault::erased_notice(dir.path()), None);
        let (v, _) = create(dir.path());
        let n: i64 = v.conn().query_row("SELECT count(*) FROM setting WHERE key = 'k'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn create_lock_unlock() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Vault::status(dir.path()).unwrap(), VaultStatus::NotCreated);

        let (v, code) = create(dir.path());
        put(&v, "data");
        drop(v);

        assert_eq!(
            Vault::status(dir.path()).unwrap(),
            VaultStatus::Locked { secret_kind: SecretKind::Pin, biometric_enabled: false }
        );
        let v = Vault::unlock(dir.path(), Credential::Secret(PIN)).unwrap();
        assert_eq!(get(&v), "data");
        drop(v);

        let v = Vault::unlock(dir.path(), Credential::RecoveryCode(&code.to_lowercase())).unwrap();
        assert_eq!(get(&v), "data");

        assert!(matches!(
            Vault::create_with(dir.path(), PIN, SecretKind::Pin, KdfParams::TEST),
            Err(CoreError::VaultAlreadyExists)
        ));
    }

    #[test]
    fn key_file_holds_no_plaintext_key() {
        let dir = tempfile::tempdir().unwrap();
        let (v, _) = create(dir.path());
        let json = fs::read_to_string(dir.path().join(KEY_FILE)).unwrap();
        let dek_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, v.dek.expose());
        assert!(!json.contains(&dek_b64));
        assert!(!json.contains(PIN));
    }

    #[test]
    fn weak_secrets_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (s, k) in [("12345", SecretKind::Pin), ("12a456", SecretKind::Pin), ("short", SecretKind::Password)] {
            assert!(matches!(
                Vault::create_with(dir.path(), s, k, KdfParams::TEST),
                Err(CoreError::WeakSecret)
            ));
        }
        // Non-ASCII passwords count characters, not bytes.
        assert!(Vault::create_with(dir.path(), "пароль12", SecretKind::Password, KdfParams::TEST).is_ok());
    }

    #[test]
    fn change_secret_and_regenerate_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, old_code) = create(dir.path());
        put(&v, "data");
        v.change_secret("correct horse", SecretKind::Password).unwrap();
        let new_code = v.regenerate_recovery_code().unwrap();
        drop(v);

        assert!(matches!(Vault::unlock(dir.path(), Credential::Secret(PIN)), Err(CoreError::WrongCredentials)));
        assert!(matches!(
            Vault::unlock(dir.path(), Credential::RecoveryCode(&old_code)),
            Err(CoreError::WrongCredentials)
        ));
        assert_eq!(get(&Vault::unlock(dir.path(), Credential::Secret("correct horse")).unwrap()), "data");
        assert_eq!(get(&Vault::unlock(dir.path(), Credential::RecoveryCode(&new_code)).unwrap()), "data");
        assert!(matches!(
            Vault::status(dir.path()).unwrap(),
            VaultStatus::Locked { secret_kind: SecretKind::Password, .. }
        ));
    }

    #[test]
    fn biometric_slot() {
        let dir = tempfile::tempdir().unwrap();
        let (mut v, _) = create(dir.path());
        let kek = v.enable_biometric().unwrap();
        drop(v);

        assert!(matches!(
            Vault::status(dir.path()).unwrap(),
            VaultStatus::Locked { biometric_enabled: true, .. }
        ));
        let mut v = Vault::unlock(dir.path(), Credential::BiometricKey(&kek)).unwrap();
        assert!(matches!(
            Vault::unlock(dir.path(), Credential::BiometricKey(&SecretKey::generate())),
            Err(CoreError::WrongCredentials)
        ));
        v.disable_biometric().unwrap();
        drop(v);
        assert!(matches!(
            Vault::unlock(dir.path(), Credential::BiometricKey(&kek)),
            Err(CoreError::WrongCredentials)
        ));
    }

    #[test]
    fn cooldown_after_repeated_failures() {
        let dir = tempfile::tempdir().unwrap();
        drop(create(dir.path()));
        let wrong = || Vault::unlock_at(dir.path(), Credential::Secret("000000"), T0);

        for _ in 0..FREE_ATTEMPTS - 1 {
            assert!(matches!(wrong(), Err(CoreError::WrongCredentials)));
        }
        // The 5th failure starts the first cooldown.
        assert!(matches!(wrong(), Err(CoreError::TooManyAttempts { retry_after_secs: 30 })));
        // Even the right PIN is refused during the cooldown.
        assert!(matches!(
            Vault::unlock_at(dir.path(), Credential::Secret(PIN), T0 + 10),
            Err(CoreError::TooManyAttempts { retry_after_secs: 20 })
        ));
        // After it expires, another failure doubles the wait.
        assert!(matches!(
            Vault::unlock_at(dir.path(), Credential::Secret("000000"), T0 + 30),
            Err(CoreError::TooManyAttempts { retry_after_secs: 60 })
        ));
        // Success resets the counter.
        Vault::unlock_at(dir.path(), Credential::Secret(PIN), T0 + 90).unwrap();
        assert!(matches!(
            Vault::unlock_at(dir.path(), Credential::Secret("000000"), T0 + 91),
            Err(CoreError::WrongCredentials)
        ));
    }

    #[test]
    fn interrupted_create_is_recovered() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(DB_FILE), b"garbage from a crashed create").unwrap();
        assert_eq!(Vault::status(dir.path()).unwrap(), VaultStatus::NotCreated);
        create(dir.path());
    }
}
