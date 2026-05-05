use ag_crypto::CryptoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RwinCoreError {
    #[error("invalid ell parameter")]
    InvalidEll,
    #[error("target bitstring does not match ell")]
    InvalidTargetLength,
    #[error("point encoding failure: {0}")]
    Crypto(#[from] CryptoError),
}
