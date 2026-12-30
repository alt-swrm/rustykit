# rustykit

Shared Rust core of RustyCoin and RustyBucket.

- `crypto`: Argon2id key derivation, XChaCha20-Poly1305 key wrapping, recovery codes.
- `vault`: an encrypted SQLCipher database plus `keys.json`, which unlocks it with a PIN/password, recovery code or biometric slot. Includes cooldowns after wrong attempts and erase.
- `hlc`: a hybrid logical clock for `updated_at`.
- `sync`: building blocks for syncing through an untrusted file store:
  - `envelope`: file encryption.
  - `rotation`: key rotation when a device is removed.
  - `pairing`: pairing codes.
  - `remote`: the store trait, plus an in-memory store for tests.
  - `webdav`: Nextcloud.
  - `locker`: RustyLocker, the self-hosted store (github.com/alt-swrm/rustylocker), with a change feed that tells an open app when another device uploaded, and an optional reader of text in pictures (the only thing it gets unencrypted).
  - `gdrive`: Google Drive.

The sync engine and merge rules stay in each app, because they know the app's tables.

## Using it

Each app has a `Profile` (name, crypto label, file magic, Google client) and a `VaultSpec` (database file, how to open and migrate it):

```rust
pub static PROFILE: Profile = Profile {
    name: "RustyBucket",
    version: env!("CARGO_PKG_VERSION"),
    label: "rustybucket",
    magic: *b"RB",
    google_client: profile::google_client(option_env!("RB_GOOGLE_CLIENT_ID"), option_env!("RB_GOOGLE_CLIENT_SECRET")),
};
```

The label and magic go into key derivation and file headers. **Never change them once an app has users.** Different values per app also keep one app from reading the other's data.

The apps depend on this crate by path (`../../rustykit`), so check it out next to them.

## Tests

`cargo test`. The live store tests run only when these are set:

- `RC_NEXTCLOUD_URL`, `RC_NEXTCLOUD_USER`, `RC_NEXTCLOUD_PASSWORD`: see `tool/nextcloud.sh` in RustyCoin.
- `RL_TEST_URL`, `RL_TEST_USER`, `RL_TEST_PASSWORD`: see `tool/test_server.sh` in RustyLocker.
- `RC_GDRIVE_TEST_REFRESH_TOKEN`.

The `testing` feature exports the test helpers for the apps' tests.
