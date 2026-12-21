/// Errors of the vault and key handling. Apps convert them into their own
/// error type (`impl From<KitError> for CoreError`).
#[derive(Debug, thiserror::Error)]
pub enum KitError {
    #[error("wrong PIN, password or recovery code")]
    WrongCredentials,
    #[error("too many attempts; retry in {retry_after_secs}s")]
    TooManyAttempts { retry_after_secs: u64 },
    #[error("PIN or password does not meet the minimum requirements")]
    WeakSecret,
    #[error("vault not found")]
    VaultNotFound,
    #[error("vault already exists")]
    VaultAlreadyExists,
    #[error("key file is corrupted or unsupported")]
    CorruptKeyFile,
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for KitError {
    fn from(e: std::io::Error) -> Self {
        KitError::Io(e.to_string())
    }
}

pub type KitResult<T> = Result<T, KitError>;
