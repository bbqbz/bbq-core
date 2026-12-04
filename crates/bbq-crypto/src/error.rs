use bbq_types::{AlgId, AlgLifecycleState};
use thiserror::Error;

/// Cryptographic errors for BBQ post-quantum operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("algorithm {alg_id} ({}) is not active at genesis: {reason}", alg_id.hex_id())]
    AlgorithmNotActiveAtGenesis { alg_id: AlgId, reason: String },

    #[error("algorithm {alg_id} ({}) is in state {state:?} and cannot be used for direct signing/spending", alg_id.hex_id())]
    AlgorithmFrozenOrInactive {
        alg_id: AlgId,
        state: AlgLifecycleState,
    },

    #[error("invalid public key length for {alg_id}: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength {
        alg_id: AlgId,
        expected: usize,
        actual: usize,
    },

    #[error("invalid secret key length for {alg_id}: expected {expected} bytes, got {actual}")]
    InvalidSecretKeyLength {
        alg_id: AlgId,
        expected: usize,
        actual: usize,
    },

    #[error("invalid signature length for {alg_id}: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength {
        alg_id: AlgId,
        expected: usize,
        actual: usize,
    },

    #[error("algorithm mismatch: key is {key_alg}, signature/tx is {sig_alg}")]
    AlgorithmMismatch { key_alg: AlgId, sig_alg: AlgId },

    #[error("malformed public key encoding: {0}")]
    MalformedPublicKey(String),

    #[error("malformed secret key encoding: {0}")]
    MalformedSecretKey(String),

    #[error("signing failed: {0}")]
    SigningFailed(String),

    #[error("post-quantum signature verification failed for {alg_id}")]
    VerificationFailed { alg_id: AlgId },

    #[error("OS CSPRNG failure: {0}")]
    RngFailure(String),

    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    #[error("24-word mnemonic (256-bit entropy) required for PQ-HD quantum resistance, got {word_count} words")]
    InsufficientMnemonicEntropy { word_count: usize },

    #[error("public key commitment pk_id mismatch")]
    PkIdMismatch,

    #[error("tx_hash mismatch: transaction integrity check failed")]
    TxHashMismatch,
}
