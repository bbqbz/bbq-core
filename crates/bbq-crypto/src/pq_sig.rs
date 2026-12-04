//! Real NIST Post-Quantum Digital Signatures (`BBQ-PQ v1`):
//! - `AlgId::MlDsa65` (`0x01`): NIST FIPS 204 ML-DSA-65 (Category 3)
//! - `AlgId::SlhDsaSha2_128s` (`0x02`): NIST FIPS 205 SLH-DSA-SHA2-128s (stateless hash-based)
//! - `AlgId::HybridMlDsa65SlhDsa128s` (`0x03`): Strong Combiner ML-DSA-65 + SLH-DSA-SHA2-128s
//! - `AlgId::FnDsa512Reserved` (`0x07`): Reserved FN-DSA-512 slot, explicitly rejected at genesis.

use crate::error::CryptoError;
use crate::hash::{compute_pk_id, compute_tx_hash, compute_tx_signing_digest, kmac256};
use bbq_types::constants::{
    HYBRID_PK_BYTES, HYBRID_SIG_BYTES, HYBRID_SK_BYTES, ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_BYTES,
    ML_DSA_65_SK_BYTES, SLH_DSA_128S_PK_BYTES, SLH_DSA_128S_SIG_BYTES, SLH_DSA_128S_SK_BYTES,
};
use bbq_types::{
    AlgId, Gas4D, Hash32, PkMode, PqPublicKey, PqSignature, PqTransaction, PqTxBody,
};
use fips204::ml_dsa_65;
use fips204::traits::{
    KeyGen as Fips204KeyGen, SerDes as Fips204SerDes, Signer as Fips204Signer,
    Verifier as Fips204Verifier,
};
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{
    KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer,
    Verifier as Fips205Verifier,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Domain-separated FIPS 204/205 context strings (`ctx`, <= 255 bytes).
pub const CTX_ML_DSA_65: &[u8] = b"BBQ-PQ-V1-MLDSA65";
pub const CTX_SLH_DSA_128S: &[u8] = b"BBQ-PQ-V1-SLHDSA128S";
pub const CTX_HYBRID_LATTICE: &[u8] = b"BBQ-HYB-0x03-LATTICE";
pub const CTX_HYBRID_HASH: &[u8] = b"BBQ-HYB-0x03-HASH";

/// Ensure an algorithm is permitted at BBQ genesis (explicitly rejects `FN-DSA-512` `0x07`).
pub fn ensure_genesis_active(alg_id: AlgId) -> Result<(), CryptoError> {
    match alg_id {
        AlgId::FnDsa512Reserved => Err(CryptoError::AlgorithmNotActiveAtGenesis {
            alg_id,
            reason: "FN-DSA-512 (AlgID=0x07) is reserved/PROPOSED at genesis pending FIPS 206 finalization and constant-time non-float implementations".to_string(),
        }),
        AlgId::MlDsa65 | AlgId::SlhDsaSha2_128s | AlgId::HybridMlDsa65SlhDsa128s => Ok(()),
    }
}

/// Complete Post-Quantum keypair for any active BBQ `AlgId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqKeypair {
    pub alg_id: AlgId,
    pub public_key: PqPublicKey,
    #[serde(with = "bbq_types::hex_bytes")]
    pub secret_key: Vec<u8>,
    pub pk_id: Hash32,
}

impl PqKeypair {
    /// Generate a fresh keypair using the OS CSPRNG (`getrandom`).
    pub fn generate(alg_id: AlgId) -> Result<Self, CryptoError> {
        ensure_genesis_active(alg_id)?;
        let mut seed = [0u8; 64];
        getrandom::getrandom(&mut seed).map_err(|e| CryptoError::RngFailure(e.to_string()))?;
        Self::from_seed(alg_id, &seed)
    }

    /// Deterministically derive a keypair from a 64-byte PQ-HD key seed via KMAC256.
    pub fn from_seed(alg_id: AlgId, seed: &[u8]) -> Result<Self, CryptoError> {
        ensure_genesis_active(alg_id)?;
        match alg_id {
            AlgId::MlDsa65 => {
                let (pk_bytes, sk_bytes) = keygen_ml_dsa_65_from_seed(seed);
                let pk_id = compute_pk_id(alg_id, &pk_bytes);
                Ok(Self {
                    alg_id,
                    public_key: PqPublicKey::new(alg_id, pk_bytes),
                    secret_key: sk_bytes,
                    pk_id,
                })
            }
            AlgId::SlhDsaSha2_128s => {
                let (pk_bytes, sk_bytes) = keygen_slh_dsa_128s_from_seed(seed);
                let pk_id = compute_pk_id(alg_id, &pk_bytes);
                Ok(Self {
                    alg_id,
                    public_key: PqPublicKey::new(alg_id, pk_bytes),
                    secret_key: sk_bytes,
                    pk_id,
                })
            }
            AlgId::HybridMlDsa65SlhDsa128s => {
                let (ml_pk, ml_sk) = keygen_ml_dsa_65_from_seed(seed);
                let (slh_pk, slh_sk) = keygen_slh_dsa_128s_from_seed(seed);
                let mut pk_bytes = Vec::with_capacity(HYBRID_PK_BYTES);
                pk_bytes.extend_from_slice(&ml_pk);
                pk_bytes.extend_from_slice(&slh_pk);
                let mut sk_bytes = Vec::with_capacity(HYBRID_SK_BYTES);
                sk_bytes.extend_from_slice(&ml_sk);
                sk_bytes.extend_from_slice(&slh_sk);
                let pk_id = compute_pk_id(alg_id, &pk_bytes);
                Ok(Self {
                    alg_id,
                    public_key: PqPublicKey::new(alg_id, pk_bytes),
                    secret_key: sk_bytes,
                    pk_id,
                })
            }
            AlgId::FnDsa512Reserved => unreachable!("rejected by ensure_genesis_active"),
        }
    }

    /// Sign an arbitrary message using the real NIST FIPS 204 / FIPS 205 primitive.
    pub fn sign(&self, message: &[u8], pk_mode: PkMode) -> Result<PqSignature, CryptoError> {
        sign_with_secret_key(self.alg_id, &self.secret_key, message, pk_mode, Some(self.pk_id))
    }

    /// Sign a `PqTxBody` and assemble a complete verified-ready `PqTransaction`.
    pub fn sign_transaction(
        &self,
        body: PqTxBody,
        pk_mode: PkMode,
        gas_4d: Gas4D,
    ) -> Result<PqTransaction, CryptoError> {
        if body.alg_id != self.alg_id {
            return Err(CryptoError::AlgorithmMismatch {
                key_alg: self.alg_id,
                sig_alg: body.alg_id,
            });
        }
        let digest = compute_tx_signing_digest(&body);
        let signature = self.sign(digest.as_bytes(), pk_mode)?;
        let tx_hash = compute_tx_hash(&digest, &signature.bytes);

        let public_key = match pk_mode {
            PkMode::InlinePk => Some(self.public_key.clone()),
            PkMode::RefByAccount | PkMode::RefByHash32 => None,
        };

        Ok(PqTransaction {
            chain_id: body.chain_id,
            tx_hash,
            from: body.from,
            to: body.to,
            asset: body.asset,
            amount: body.amount,
            nonce: body.nonce,
            track: body.track,
            alg_id: body.alg_id,
            pk_mode,
            public_key,
            pk_id: Some(self.pk_id),
            signature,
            data: body.data,
            gas_4d,
            timestamp: body.timestamp,
        })
    }
}

/// Sign `message` with a raw secret key slice for `alg_id`.
pub fn sign_with_secret_key(
    alg_id: AlgId,
    secret_key: &[u8],
    message: &[u8],
    pk_mode: PkMode,
    pk_id: Option<Hash32>,
) -> Result<PqSignature, CryptoError> {
    ensure_genesis_active(alg_id)?;
    let sig_bytes = match alg_id {
        AlgId::MlDsa65 => sign_ml_dsa_65(secret_key, message, CTX_ML_DSA_65)?,
        AlgId::SlhDsaSha2_128s => sign_slh_dsa_128s(secret_key, message, CTX_SLH_DSA_128S)?,
        AlgId::HybridMlDsa65SlhDsa128s => {
            if secret_key.len() != HYBRID_SK_BYTES {
                return Err(CryptoError::InvalidSecretKeyLength {
                    alg_id,
                    expected: HYBRID_SK_BYTES,
                    actual: secret_key.len(),
                });
            }
            let ml_sig = sign_ml_dsa_65(
                &secret_key[..ML_DSA_65_SK_BYTES],
                message,
                CTX_HYBRID_LATTICE,
            )?;
            let slh_sig = sign_slh_dsa_128s(
                &secret_key[ML_DSA_65_SK_BYTES..],
                message,
                CTX_HYBRID_HASH,
            )?;
            let mut combined = Vec::with_capacity(HYBRID_SIG_BYTES);
            combined.extend_from_slice(&ml_sig);
            combined.extend_from_slice(&slh_sig);
            combined
        }
        AlgId::FnDsa512Reserved => unreachable!("rejected by ensure_genesis_active"),
    };

    Ok(PqSignature {
        alg_id,
        pk_mode,
        pk_id,
        bytes: sig_bytes,
    })
}

/// Cryptographically verify a `PqSignature` against `PqPublicKey` and `message`.
///
/// Returns verification elapsed time in microseconds on success.
pub fn verify_signature(
    pk: &PqPublicKey,
    message: &[u8],
    sig: &PqSignature,
) -> Result<u64, CryptoError> {
    ensure_genesis_active(sig.alg_id)?;
    if pk.alg_id != sig.alg_id {
        return Err(CryptoError::AlgorithmMismatch {
            key_alg: pk.alg_id,
            sig_alg: sig.alg_id,
        });
    }
    if pk.bytes.len() != pk.alg_id.pk_len() {
        return Err(CryptoError::InvalidPublicKeyLength {
            alg_id: pk.alg_id,
            expected: pk.alg_id.pk_len(),
            actual: pk.bytes.len(),
        });
    }
    if sig.bytes.len() != sig.alg_id.sig_len() {
        return Err(CryptoError::InvalidSignatureLength {
            alg_id: sig.alg_id,
            expected: sig.alg_id.sig_len(),
            actual: sig.bytes.len(),
        });
    }

    let start = Instant::now();
    let ok = match sig.alg_id {
        AlgId::MlDsa65 => verify_ml_dsa_65(&pk.bytes, message, &sig.bytes, CTX_ML_DSA_65)?,
        AlgId::SlhDsaSha2_128s => {
            verify_slh_dsa_128s(&pk.bytes, message, &sig.bytes, CTX_SLH_DSA_128S)?
        }
        AlgId::HybridMlDsa65SlhDsa128s => {
            // Strong Combiner: BOTH orthogonal primitives MUST verify with distinct contexts.
            let ml_ok = verify_ml_dsa_65(
                &pk.bytes[..ML_DSA_65_PK_BYTES],
                message,
                &sig.bytes[..ML_DSA_65_SIG_BYTES],
                CTX_HYBRID_LATTICE,
            )?;
            let slh_ok = verify_slh_dsa_128s(
                &pk.bytes[ML_DSA_65_PK_BYTES..],
                message,
                &sig.bytes[ML_DSA_65_SIG_BYTES..],
                CTX_HYBRID_HASH,
            )?;
            ml_ok && slh_ok
        }
        AlgId::FnDsa512Reserved => unreachable!("rejected by ensure_genesis_active"),
    };
    let elapsed_us = start.elapsed().as_micros() as u64;

    if ok {
        Ok(elapsed_us)
    } else {
        Err(CryptoError::VerificationFailed { alg_id: sig.alg_id })
    }
}

/// Verify a signed `PqTransaction` against its resolved `PqPublicKey` (either inline or from `0x010E`).
///
/// Validates algorithm consistency, `pk_id` commitment (if present), `tx_hash` integrity,
/// and the full post-quantum signature. Returns verify elapsed time in microseconds.
pub fn verify_transaction(
    tx: &PqTransaction,
    resolved_pk: &PqPublicKey,
) -> Result<u64, CryptoError> {
    if tx.alg_id != tx.signature.alg_id {
        return Err(CryptoError::AlgorithmMismatch {
            key_alg: tx.alg_id,
            sig_alg: tx.signature.alg_id,
        });
    }
    if let Some(expected_pk_id) = tx.pk_id {
        let actual_pk_id = compute_pk_id(resolved_pk.alg_id, &resolved_pk.bytes);
        if actual_pk_id != expected_pk_id {
            return Err(CryptoError::PkIdMismatch);
        }
    }
    let body = tx.body();
    let digest = compute_tx_signing_digest(&body);
    let expected_tx_hash = compute_tx_hash(&digest, &tx.signature.bytes);
    if expected_tx_hash != tx.tx_hash {
        return Err(CryptoError::TxHashMismatch);
    }
    verify_signature(resolved_pk, digest.as_bytes(), &tx.signature)
}

// ---------------------------------------------------------------------------
// Internal FIPS 204 (ML-DSA-65) and FIPS 205 (SLH-DSA-SHA2-128s) primitives
// ---------------------------------------------------------------------------

fn keygen_ml_dsa_65_from_seed(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let xi_vec = kmac256(seed, b"MLDSA65", b"BBQ-PQ-KEYGEN-V1", 32);
    let mut xi = [0u8; 32];
    xi.copy_from_slice(&xi_vec);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
}

fn sign_ml_dsa_65(sk_bytes: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sk_arr: [u8; ML_DSA_65_SK_BYTES] = sk_bytes.try_into().map_err(|_| {
        CryptoError::InvalidSecretKeyLength {
            alg_id: AlgId::MlDsa65,
            expected: ML_DSA_65_SK_BYTES,
            actual: sk_bytes.len(),
        }
    })?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| CryptoError::MalformedSecretKey(e.to_string()))?;
    // Hedged signing using OS RNG (FIPS 204 §5.2, resistant to DFA fault injection).
    let sig = sk
        .try_sign(msg, ctx)
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    Ok(sig.to_vec())
}

fn verify_ml_dsa_65(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
) -> Result<bool, CryptoError> {
    let pk_arr: [u8; ML_DSA_65_PK_BYTES] = pk_bytes.try_into().map_err(|_| {
        CryptoError::InvalidPublicKeyLength {
            alg_id: AlgId::MlDsa65,
            expected: ML_DSA_65_PK_BYTES,
            actual: pk_bytes.len(),
        }
    })?;
    let sig_arr: [u8; ML_DSA_65_SIG_BYTES] = sig_bytes.try_into().map_err(|_| {
        CryptoError::InvalidSignatureLength {
            alg_id: AlgId::MlDsa65,
            expected: ML_DSA_65_SIG_BYTES,
            actual: sig_bytes.len(),
        }
    })?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| CryptoError::MalformedPublicKey(e.to_string()))?;
    Ok(pk.verify(msg, &sig_arr, ctx))
}

fn keygen_slh_dsa_128s_from_seed(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let raw = kmac256(seed, b"SLHDSA128S", b"BBQ-PQ-KEYGEN-V1", 48);
    let mut sk_seed = [0u8; 16];
    let mut sk_prf = [0u8; 16];
    let mut pk_seed = [0u8; 16];
    sk_seed.copy_from_slice(&raw[0..16]);
    sk_prf.copy_from_slice(&raw[16..32]);
    pk_seed.copy_from_slice(&raw[32..48]);
    let (pk, sk) = slh_dsa_sha2_128s::KG::keygen_with_seeds(&sk_seed, &sk_prf, &pk_seed);
    (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
}

fn sign_slh_dsa_128s(sk_bytes: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sk_arr: [u8; SLH_DSA_128S_SK_BYTES] = sk_bytes.try_into().map_err(|_| {
        CryptoError::InvalidSecretKeyLength {
            alg_id: AlgId::SlhDsaSha2_128s,
            expected: SLH_DSA_128S_SK_BYTES,
            actual: sk_bytes.len(),
        }
    })?;
    let sk = slh_dsa_sha2_128s::PrivateKey::try_from_bytes(&sk_arr)
        .map_err(|e| CryptoError::MalformedSecretKey(e.to_string()))?;
    // Hedged FIPS 205 signing (`hedged = true`).
    let sig = sk
        .try_sign(msg, ctx, true)
        .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    Ok(sig.to_vec())
}

fn verify_slh_dsa_128s(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
    ctx: &[u8],
) -> Result<bool, CryptoError> {
    let pk_arr: [u8; SLH_DSA_128S_PK_BYTES] = pk_bytes.try_into().map_err(|_| {
        CryptoError::InvalidPublicKeyLength {
            alg_id: AlgId::SlhDsaSha2_128s,
            expected: SLH_DSA_128S_PK_BYTES,
            actual: pk_bytes.len(),
        }
    })?;
    let sig_arr: [u8; SLH_DSA_128S_SIG_BYTES] = sig_bytes.try_into().map_err(|_| {
        CryptoError::InvalidSignatureLength {
            alg_id: AlgId::SlhDsaSha2_128s,
            expected: SLH_DSA_128S_SIG_BYTES,
            actual: sig_bytes.len(),
        }
    })?;
    let pk = slh_dsa_sha2_128s::PublicKey::try_from_bytes(&pk_arr)
        .map_err(|e| CryptoError::MalformedPublicKey(e.to_string()))?;
    Ok(pk.verify(msg, &sig_arr, ctx))
}
