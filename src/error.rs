use thiserror::Error;

pub type Result<T> = std::result::Result<T, EnigmaRatchetError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnigmaRatchetError {
    #[error("invalid packet")]
    InvalidPacket,
    #[error("invalid header")]
    InvalidHeader,
    #[error("aead failure")]
    AeadError,
    #[error("skip limit exceeded")]
    SkipLimitExceeded,
    #[error("message replay detected")]
    ReplayDetected,
    #[error("invalid state")]
    InvalidState,
    #[error("cryptographic failure")]
    CryptoError,
}
