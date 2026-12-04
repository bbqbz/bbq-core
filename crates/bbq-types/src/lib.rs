//! Shared post-quantum domain types for the BBQ-L2 PQ-EVM Testnet.
//!
//! Defines `BBQ-PQ v1` algorithm identifiers, 32-byte Native AA addresses,
//! `0x010E PQ_PUBKEY_REGISTRY`, `0x010F AlgorithmRegistry`,
//! Track 1 BBQ-STARK aggregation / Track 2 direct fallback, and BBQ 4D Gas.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Protocol & cryptographic constants for the BBQ Testnet.
pub mod constants {
    /// BBQ Testnet Chain ID (`0x5001`).
    pub const CHAIN_ID: u64 = 20481;
    /// Canonical chain display name.
    pub const CHAIN_NAME: &str = "BBQ-Testnet";
    /// Base token precision: 1 BBQ = 1_000_000 uBBQ (fits natively in Goldilocks field & JS Number).
    pub const TOKEN_DECIMALS: u32 = 6;
    pub const ONE_BBQ: u64 = 1_000_000;
    pub const ONE_TBNB: u64 = 1_000_000;

    /// System & precompile addresses (`0x0100..=0x010F`).
    pub const PRECOMPILE_ML_DSA_65: u16 = 0x0100;
    pub const PRECOMPILE_SLH_DSA_128S: u16 = 0x0102;
    pub const PRECOMPILE_STARK_VERIFY: u16 = 0x0106;
    pub const PRECOMPILE_PQ_HYBRID_CHECK: u16 = 0x0107;
    pub const SYSTEM_PQ_PUBKEY_REGISTRY: u16 = 0x010E;
    pub const SYSTEM_ALGORITHM_REGISTRY: u16 = 0x010F;

    /// NIST FIPS 204 ML-DSA-65 (Category 3) exact wire sizes.
    pub const ML_DSA_65_PK_BYTES: usize = 1_952;
    pub const ML_DSA_65_SK_BYTES: usize = 4_032;
    pub const ML_DSA_65_SIG_BYTES: usize = 3_309;

    /// NIST FIPS 205 SLH-DSA-SHA2-128s (Category 1, hash-based) exact wire sizes.
    pub const SLH_DSA_128S_PK_BYTES: usize = 32;
    pub const SLH_DSA_128S_SK_BYTES: usize = 64;
    pub const SLH_DSA_128S_SIG_BYTES: usize = 7_856;

    /// Orthogonal Hybrid ML-DSA-65 + SLH-DSA-SHA2-128s exact wire sizes.
    pub const HYBRID_PK_BYTES: usize = ML_DSA_65_PK_BYTES + SLH_DSA_128S_PK_BYTES; // 1,984 B
    pub const HYBRID_SK_BYTES: usize = ML_DSA_65_SK_BYTES + SLH_DSA_128S_SK_BYTES; // 4,096 B
    pub const HYBRID_SIG_BYTES: usize = ML_DSA_65_SIG_BYTES + SLH_DSA_128S_SIG_BYTES; // 11,165 B

    /// Reserved FN-DSA-512 (FIPS 206 draft) sizes (rejected at genesis).
    pub const FN_DSA_512_PK_BYTES: usize = 897;
    pub const FN_DSA_512_SIG_BYTES: usize = 666;

    /// Self-describing PQ signature envelope header (`version|alg_id|flags|pk_mode|payload_len`).
    pub const SIG_ENVELOPE_HEADER_BYTES: usize = 8;

    /// BBQ 4D Gas calibration parameters.
    pub const BASE_TRANSFER_COMPUTE_GAS: u64 = 21_000;
    pub const DA_GAS_PER_BYTE: u64 = 16;
    /// Amortized BBQ-STARK proof DA bytes per Track 1 tx (~168 B).
    pub const TRACK1_AMORTIZED_DA_BYTES: u64 = 168;
    /// Amortized STARK prover verification/proof gas per Track 1 tx.
    pub const TRACK1_STARK_PROOF_GAS: u64 = 4_500;
    /// Refundable 4th-dimension state deposit for `0x010E` pubkey registration.
    pub const PUBKEY_REGISTRY_DEPOSIT_GAS: u64 = 20_000;
}

/// Errors produced when parsing or validating BBQ domain types.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TypesError {
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid length: expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("unknown algorithm id: {0}")]
    UnknownAlgId(String),
    #[error("unknown transaction track: {0}")]
    UnknownTxTrack(String),
}

/// Serde module for `0x`-prefixed lowercase hex encoding of arbitrary byte vectors.
pub mod hex_bytes {
    use super::*;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut s = String::with_capacity(2 + bytes.len() * 2);
        s.push_str("0x");
        s.push_str(&hex::encode(bytes));
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        decode_hex_prefixed(&s).map_err(de::Error::custom)
    }
}

/// Decode a hex string accepting optional `0x` or `bbq0x` prefix.
pub fn decode_hex_prefixed(input: &str) -> Result<Vec<u8>, TypesError> {
    let trimmed = input.trim();
    let stripped = trimmed
        .strip_prefix("bbq0x")
        .or_else(|| trimmed.strip_prefix("BBQ0x"))
        .or_else(|| trimmed.strip_prefix("0x"))
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|e| TypesError::InvalidHex(e.to_string()))
}

/// Encode bytes as a `0x`-prefixed lowercase hex string.
pub fn encode_hex_0x(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    out.push_str(&hex::encode(bytes));
    out
}

/// 256-bit (32-byte) quantum-resistant Native AA account address.
///
/// Formats canonically as `bbq0x<64 lowercase hex chars>`.
/// Deserialization accepts `bbq0x...`, `0x...`, or raw 64-character hex.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address32(pub [u8; 32]);

impl Address32 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Canonical `bbq0x...` string representation.
    pub fn to_bbq_string(&self) -> String {
        let mut out = String::with_capacity(5 + 64);
        out.push_str("bbq0x");
        out.push_str(&hex::encode(self.0));
        out
    }

    /// Standard `0x...` 32-byte hex representation.
    pub fn to_hex(&self) -> String {
        encode_hex_0x(&self.0)
    }

    /// Parse from `bbq0x...`, `0x...`, or 64-char hex.
    pub fn from_hex(s: &str) -> Result<Self, TypesError> {
        let raw = decode_hex_prefixed(s)?;
        if raw.len() != 32 {
            return Err(TypesError::InvalidLength {
                expected: 32,
                actual: raw.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    /// Read-only low 20-byte EVM ABI compatibility view (never for high-value authorization!).
    pub fn to_evm_view_20(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out.copy_from_slice(&self.0[12..32]);
        out
    }
}

impl fmt::Debug for Address32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address32({})", self.to_bbq_string())
    }
}

impl fmt::Display for Address32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bbq_string())
    }
}

impl FromStr for Address32 {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for Address32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_bbq_string())
    }
}

impl<'de> Deserialize<'de> for Address32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(de::Error::custom)
    }
}

/// 256-bit (32-byte) cryptographic hash / commitment (`tx_hash`, `pk_id`, `state_root`, etc.).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        encode_hex_0x(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, TypesError> {
        let raw = decode_hex_prefixed(s)?;
        if raw.len() != 32 {
            return Err(TypesError::InvalidLength {
                expected: 32,
                actual: raw.len(),
            });
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({})", self.to_hex())
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for Hash32 {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl From<[u8; 32]> for Hash32 {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl Serialize for Hash32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(de::Error::custom)
    }
}

/// Five-state lifecycle state machine in `0x010F AlgorithmRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AlgLifecycleState {
    /// Registered metadata only; rejected for signing/spending at genesis.
    Proposed = 0x00,
    /// Active for account binding, signing, and verification.
    Active = 0x01,
    /// Soft deprecation: no new accounts; existing accounts may migrate.
    DeprecatedNewOnly = 0x02,
    /// Emergency circuit-breaker: direct spending frozen, SLH-DSA / BBQ-STARK recovery unlocked.
    FreezeDirectSpend = 0x03,
    /// Permanently retired.
    Revoked = 0x04,
}

impl AlgLifecycleState {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn allows_direct_spend(self) -> bool {
        matches!(self, Self::Active | Self::DeprecatedNewOnly)
    }

    pub const fn allows_new_account(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Post-Quantum Signature Algorithm Identifier (`BBQ-PQ v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AlgId {
    /// `0x01` — NIST FIPS 204 ML-DSA-65 (Category 3, default high-frequency signer).
    MlDsa65 = 0x0001,
    /// `0x02` — NIST FIPS 205 SLH-DSA-SHA2-128s (pure hash-based vault and recovery).
    SlhDsaSha2_128s = 0x0002,
    /// `0x03` — Orthogonal Hybrid ML-DSA-65 + SLH-DSA-SHA2-128s (lattice + hash double-signing).
    HybridMlDsa65SlhDsa128s = 0x0003,
    /// `0x07` — Reserved FN-DSA-512 slot — `PROPOSED` / rejected at genesis.
    FnDsa512Reserved = 0x0007,
}

impl AlgId {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub fn hex_id(self) -> &'static str {
        match self {
            Self::MlDsa65 => "0x01",
            Self::SlhDsaSha2_128s => "0x02",
            Self::HybridMlDsa65SlhDsa128s => "0x03",
            Self::FnDsa512Reserved => "0x07",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::HybridMlDsa65SlhDsa128s => "HYBRID-ML-DSA-65+SLH-DSA-128s",
            Self::FnDsa512Reserved => "FN-DSA-512",
        }
    }

    pub const fn nist_standard(self) -> &'static str {
        match self {
            Self::MlDsa65 => "NIST FIPS 204 (Module-Lattice)",
            Self::SlhDsaSha2_128s => "NIST FIPS 205 (Stateless Hash-Based SHA-2)",
            Self::HybridMlDsa65SlhDsa128s => "FIPS 204 + FIPS 205 (Orthogonal Hybrid)",
            Self::FnDsa512Reserved => "FIPS 206 Draft (Reserved / Isolated at Genesis)",
        }
    }

    pub const fn security_level(self) -> &'static str {
        match self {
            Self::MlDsa65 => "NIST Category 3 (~AES-192)",
            Self::SlhDsaSha2_128s => "NIST Category 1 (~AES-128, Zero Algebraic Assumption)",
            Self::HybridMlDsa65SlhDsa128s => "Category 3 Lattice + Category 1 Pure Hash",
            Self::FnDsa512Reserved => "NIST Category 1 (Disabled at Genesis)",
        }
    }

    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa65 => constants::ML_DSA_65_PK_BYTES,
            Self::SlhDsaSha2_128s => constants::SLH_DSA_128S_PK_BYTES,
            Self::HybridMlDsa65SlhDsa128s => constants::HYBRID_PK_BYTES,
            Self::FnDsa512Reserved => constants::FN_DSA_512_PK_BYTES,
        }
    }

    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa65 => constants::ML_DSA_65_SIG_BYTES,
            Self::SlhDsaSha2_128s => constants::SLH_DSA_128S_SIG_BYTES,
            Self::HybridMlDsa65SlhDsa128s => constants::HYBRID_SIG_BYTES,
            Self::FnDsa512Reserved => constants::FN_DSA_512_SIG_BYTES,
        }
    }

    /// Direct native precompile verification compute gas.
    pub const fn verify_gas(self) -> u64 {
        match self {
            Self::MlDsa65 => 12_000,
            Self::SlhDsaSha2_128s => 65_000,
            Self::HybridMlDsa65SlhDsa128s => 78_000, // 12k + 65k + 1k combiner
            Self::FnDsa512Reserved => 6_000,
        }
    }

    pub const fn default_genesis_state(self) -> AlgLifecycleState {
        match self {
            Self::MlDsa65 | Self::SlhDsaSha2_128s | Self::HybridMlDsa65SlhDsa128s => {
                AlgLifecycleState::Active
            }
            Self::FnDsa512Reserved => AlgLifecycleState::Proposed,
        }
    }

    pub const fn recommended_track(self) -> TxTrack {
        match self {
            Self::MlDsa65 => TxTrack::Track1StarkAggregated,
            Self::SlhDsaSha2_128s | Self::HybridMlDsa65SlhDsa128s | Self::FnDsa512Reserved => {
                TxTrack::Track2DirectFallback
            }
        }
    }

    pub const fn all_genesis() -> [Self; 4] {
        [
            Self::MlDsa65,
            Self::SlhDsaSha2_128s,
            Self::HybridMlDsa65SlhDsa128s,
            Self::FnDsa512Reserved,
        ]
    }

    pub fn from_u16(value: u16) -> Result<Self, TypesError> {
        match value {
            0x0001 => Ok(Self::MlDsa65),
            0x0002 => Ok(Self::SlhDsaSha2_128s),
            0x0003 => Ok(Self::HybridMlDsa65SlhDsa128s),
            0x0007 => Ok(Self::FnDsa512Reserved),
            other => Err(TypesError::UnknownAlgId(format!("0x{other:04x}"))),
        }
    }

    /// Flexible string parser accepting hex (`0x01`), decimal (`1`), or canonical NIST names (`ML-DSA-65`, `hybrid`, etc.).
    pub fn from_str_flexible(s: &str) -> Result<Self, TypesError> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "0x01" | "0x0001" | "1" | "ml-dsa-65" | "mldsa65" | "ml_dsa_65" => Ok(Self::MlDsa65),
            "0x02" | "0x0002" | "2" | "slh-dsa-sha2-128s" | "slh-dsa-128s" | "slh-dsa"
            | "slhdsa" | "slh_dsa_sha2_128s" => Ok(Self::SlhDsaSha2_128s),
            "0x03" | "0x0003" | "3" | "hybrid" | "hybrid-ml-dsa-65+slh-dsa-128s"
            | "hybrid_ml_dsa_65_slh_dsa_128s" | "ml-dsa-65+slh-dsa-128s" => {
                Ok(Self::HybridMlDsa65SlhDsa128s)
            }
            "0x07" | "0x0007" | "7" | "fn-dsa-512" | "fn-dsa" | "fndsa" | "fn_dsa_512" => {
                Ok(Self::FnDsa512Reserved)
            }
            _ => Err(TypesError::UnknownAlgId(s.to_string())),
        }
    }

    pub fn spec(self) -> AlgSpec {
        AlgSpec {
            alg_id: self,
            alg_id_u16: self.as_u16(),
            alg_id_hex: self.hex_id().to_string(),
            name: self.name().to_string(),
            nist_standard: self.nist_standard().to_string(),
            security_level: self.security_level().to_string(),
            pk_bytes: self.pk_len(),
            sig_bytes: self.sig_len(),
            verify_gas: self.verify_gas(),
            state: self.default_genesis_state(),
            recommended_track: self.recommended_track(),
        }
    }
}

impl fmt::Display for AlgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for AlgId {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_flexible(s)
    }
}

impl Serialize for AlgId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for AlgId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AlgIdVisitor;

        impl<'de> de::Visitor<'de> for AlgIdVisitor {
            type Value = AlgId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an AlgId string (e.g. \"ML-DSA-65\", \"0x01\") or u16 integer")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let id = u16::try_from(v).map_err(|_| E::custom("alg_id out of u16 range"))?;
                AlgId::from_u16(id).map_err(E::custom)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                AlgId::from_str_flexible(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(AlgIdVisitor)
    }
}

/// Serializable algorithm metadata entry for `/api/v1/status` and explorer UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgSpec {
    pub alg_id: AlgId,
    pub alg_id_u16: u16,
    pub alg_id_hex: String,
    pub name: String,
    pub nist_standard: String,
    pub security_level: String,
    pub pk_bytes: usize,
    pub sig_bytes: usize,
    pub verify_gas: u64,
    pub state: AlgLifecycleState,
    pub recommended_track: TxTrack,
}

/// Public key carriage mode in the PQ Signature Envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PkMode {
    /// `0x00`: Full public key carried inline (e.g., first tx before registry registration).
    InlinePk = 0x00,
    /// `0x01`: 0 extra bytes on wire — resolved via account's registered `pk_id` in `0x010E`.
    RefByAccount = 0x01,
    /// `0x02`: 32-byte `pk_id` reference carried on wire instead of full 1,952 B pubkey.
    RefByHash32 = 0x02,
}

impl PkMode {
    pub const fn extra_wire_pk_bytes(self, full_pk_len: usize) -> usize {
        match self {
            Self::InlinePk => full_pk_len,
            Self::RefByAccount => 0,
            Self::RefByHash32 => 32,
        }
    }
}

/// Post-Quantum public key container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPublicKey {
    pub alg_id: AlgId,
    #[serde(with = "hex_bytes")]
    pub bytes: Vec<u8>,
}

impl PqPublicKey {
    pub fn new(alg_id: AlgId, bytes: Vec<u8>) -> Self {
        Self { alg_id, bytes }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn to_hex(&self) -> String {
        encode_hex_0x(&self.bytes)
    }
}

/// Self-describing Post-Quantum signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    pub alg_id: AlgId,
    pub pk_mode: PkMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_id: Option<Hash32>,
    #[serde(with = "hex_bytes")]
    pub bytes: Vec<u8>,
}

impl PqSignature {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn to_hex(&self) -> String {
        encode_hex_0x(&self.bytes)
    }

    /// Exact wire envelope byte length (`8B header + pk_bytes_per_mode + sig_bytes`).
    pub fn envelope_wire_bytes(&self) -> usize {
        constants::SIG_ENVELOPE_HEADER_BYTES
            + self.pk_mode.extra_wire_pk_bytes(self.alg_id.pk_len())
            + self.bytes.len()
    }
}

/// Dual-track execution path on BBQ-L2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxTrack {
    /// Track 1: Batched into a hash-based BBQ-STARK proof; raw PQ witness stripped (~80% Gas discount).
    Track1StarkAggregated,
    /// Track 2: Anti-censorship direct raw PQ verification fallback (full resource pricing).
    Track2DirectFallback,
}

impl TxTrack {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Track1StarkAggregated => 1,
            Self::Track2DirectFallback => 2,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track1StarkAggregated => "Track1StarkAggregated",
            Self::Track2DirectFallback => "Track2DirectFallback",
        }
    }

    pub fn from_str_flexible(s: &str) -> Result<Self, TypesError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "track1starkaggregated" | "track1" | "track_1" | "1" | "stark" | "aggregated" => {
                Ok(Self::Track1StarkAggregated)
            }
            "track2directfallback" | "track2" | "track_2" | "2" | "direct" | "fallback" | "raw" => {
                Ok(Self::Track2DirectFallback)
            }
            _ => Err(TypesError::UnknownTxTrack(s.to_string())),
        }
    }
}

impl fmt::Display for TxTrack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for TxTrack {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TxTrack {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TxTrackVisitor;

        impl<'de> de::Visitor<'de> for TxTrackVisitor {
            type Value = TxTrack;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("TxTrack (Track1StarkAggregated / Track2DirectFallback / track1 / track2 / 1 / 2)")
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match v {
                    1 => Ok(TxTrack::Track1StarkAggregated),
                    2 => Ok(TxTrack::Track2DirectFallback),
                    _ => Err(E::custom(format!("invalid track number: {v}"))),
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                TxTrack::from_str_flexible(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(TxTrackVisitor)
    }
}

/// BBQ 4D Gas Metering.
///
/// Separates execution compute, PQ signature verification compute, DA witness bytes,
/// BBQ-STARK proof amortization, and optional refundable state deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Gas4D {
    /// Execution compute gas (e.g., 21,000 for base transfer).
    pub compute: u64,
    /// Direct PQ precompile verification compute gas (0 on Track 1 STARK-aggregated).
    pub verify: u64,
    /// Witness / calldata DA byte gas (`16 Gas/byte` raw on Track 2; ~168 B amortized on Track 1).
    pub da_bytes: u64,
    /// Amortized FRI-STARK proof generation/verification gas (Track 1 only).
    pub stark_proof: u64,
    /// Optional 4th-dimension refundable state deposit (e.g., `0x010E` pubkey registration).
    #[serde(default)]
    pub state_deposit: u64,
    /// Effective billable gas (`compute + verify + da_bytes + stark_proof`).
    pub total_gas: u64,
    /// Baseline raw Track 2 unaggregated gas (inline PK, no STARK) for transparent savings calculation.
    pub raw_unaggregated_gas: u64,
    /// Discount in basis points vs raw unaggregated baseline (e.g., `7850` = 78.50% savings).
    pub discount_bps: u32,
}

impl Gas4D {
    /// Deterministically compute 4D Post-Quantum Gas for a transaction.
    pub fn calculate(
        alg_id: AlgId,
        track: TxTrack,
        pk_mode: PkMode,
        extra_calldata_bytes: usize,
        state_deposit: u64,
    ) -> Self {
        let compute = constants::BASE_TRANSFER_COMPUTE_GAS;
        let extra_da = (extra_calldata_bytes as u64) * constants::DA_GAS_PER_BYTE;

        // Baseline: Track 2 with inline PK (no registry compression, no STARK aggregation).
        let raw_envelope_bytes =
            (constants::SIG_ENVELOPE_HEADER_BYTES + alg_id.pk_len() + alg_id.sig_len()) as u64;
        let raw_unaggregated_gas =
            compute + alg_id.verify_gas() + raw_envelope_bytes * constants::DA_GAS_PER_BYTE + extra_da;

        let (verify, da_bytes, stark_proof) = match track {
            TxTrack::Track1StarkAggregated => {
                // Witness stripped by FRI-STARK batch proof; only amortized proof DA + prover fee apply.
                let amortized_da =
                    constants::TRACK1_AMORTIZED_DA_BYTES * constants::DA_GAS_PER_BYTE + extra_da;
                (0, amortized_da, constants::TRACK1_STARK_PROOF_GAS)
            }
            TxTrack::Track2DirectFallback => {
                let wire_bytes = (constants::SIG_ENVELOPE_HEADER_BYTES
                    + pk_mode.extra_wire_pk_bytes(alg_id.pk_len())
                    + alg_id.sig_len()) as u64;
                (
                    alg_id.verify_gas(),
                    wire_bytes * constants::DA_GAS_PER_BYTE + extra_da,
                    0,
                )
            }
        };

        let total_gas = compute + verify + da_bytes + stark_proof;
        let discount_bps = if raw_unaggregated_gas > total_gas && raw_unaggregated_gas > 0 {
            (((raw_unaggregated_gas - total_gas) as u128 * 10_000) / (raw_unaggregated_gas as u128))
                as u32
        } else {
            0
        };

        Self {
            compute,
            verify,
            da_bytes,
            stark_proof,
            state_deposit,
            total_gas,
            raw_unaggregated_gas,
            discount_bps,
        }
    }

    /// Convert gas units into fee denominated in uBBQ (`1 Gas = 1 uBBQ` on testnet, capped safely).
    pub const fn fee_ubbq(&self, gas_price_ubbq: u64) -> u64 {
        self.total_gas.saturating_mul(gas_price_ubbq)
    }
}

/// Supported native L2 testnet assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AssetKind {
    #[default]
    #[serde(alias = "bbq", alias = "Bbq")]
    Bbq,
    #[serde(alias = "tbnb", alias = "tBNB", alias = "Tbnb", alias = "tBNB-L2")]
    Tbnb,
}

impl AssetKind {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Bbq => 0x01,
            Self::Tbnb => 0x02,
        }
    }

    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Bbq => "BBQ",
            Self::Tbnb => "tBNB",
        }
    }
}

/// Native AA Post-Quantum account state stored on BBQ-L2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountState {
    pub address: Address32,
    /// Native BBQ balance in uBBQ (`1 BBQ = 1_000_000 uBBQ`).
    pub balance_bbq: u64,
    /// Bridged/testnet BNB balance in utBNB (`1 tBNB = 1_000_000 utBNB`).
    pub balance_tbnb: u64,
    pub nonce: u64,
    pub alg_id: AlgId,
    /// 32-byte pubkey commitment (`SHA3-256(alg_id || pubkey)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_id: Option<Hash32>,
    /// Whether the pubkey has been registered in `0x010E PQ_PUBKEY_REGISTRY`.
    pub pubkey_registered: bool,
    /// Hidden 32-byte SLH-DSA-SHA2-128s recovery key commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_commit: Option<Hash32>,
    /// Dormant asset BBQ-STARK migration commitment anchored into `address`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_migration_commit: Option<Hash32>,
    /// Optional human-readable account label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl AccountState {
    pub fn new(address: Address32, alg_id: AlgId) -> Self {
        Self {
            address,
            balance_bbq: 0,
            balance_tbnb: 0,
            nonce: 0,
            alg_id,
            pk_id: None,
            pubkey_registered: false,
            recovery_commit: None,
            seed_migration_commit: None,
            label: None,
        }
    }
}

/// Unsigned canonical body of a BBQ Post-Quantum transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTxBody {
    pub chain_id: u64,
    pub from: Address32,
    pub to: Address32,
    #[serde(default)]
    pub asset: AssetKind,
    pub amount: u64,
    pub nonce: u64,
    pub track: TxTrack,
    pub alg_id: AlgId,
    #[serde(default, with = "hex_bytes")]
    pub data: Vec<u8>,
    pub timestamp: u64,
}

/// Signed Post-Quantum Native AA transaction (`Type 0x05: PQ_AA_TX`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTransaction {
    pub chain_id: u64,
    pub tx_hash: Hash32,
    pub from: Address32,
    pub to: Address32,
    #[serde(default)]
    pub asset: AssetKind,
    pub amount: u64,
    pub nonce: u64,
    pub track: TxTrack,
    pub alg_id: AlgId,
    pub pk_mode: PkMode,
    /// Inline public key (present for `PkMode::InlinePk`; omitted when registered in `0x010E`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PqPublicKey>,
    /// 32-byte `pk_id` reference into `0x010E PQ_PUBKEY_REGISTRY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pk_id: Option<Hash32>,
    pub signature: PqSignature,
    #[serde(default, with = "hex_bytes")]
    pub data: Vec<u8>,
    pub gas_4d: Gas4D,
    pub timestamp: u64,
}

impl PqTransaction {
    /// Extract the unsigned canonical body for signing digest recomputation.
    pub fn body(&self) -> PqTxBody {
        PqTxBody {
            chain_id: self.chain_id,
            from: self.from,
            to: self.to,
            asset: self.asset,
            amount: self.amount,
            nonce: self.nonce,
            track: self.track,
            alg_id: self.alg_id,
            data: self.data.clone(),
            timestamp: self.timestamp,
        }
    }

    /// Wire byte length of the PQ cryptographic envelope carried by this transaction.
    pub fn pq_wire_bytes(&self) -> usize {
        self.signature.envelope_wire_bytes()
    }
}

/// Execution status of a transaction receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxStatus {
    Success,
    Reverted(String),
}

/// Receipt emitted after verifying and executing a `PqTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxReceipt {
    pub tx_hash: Hash32,
    pub block_height: u64,
    pub tx_index: u32,
    pub status: TxStatus,
    pub track: TxTrack,
    pub alg_id: AlgId,
    pub pk_mode: PkMode,
    pub gas_used: Gas4D,
    pub fee_paid: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_batch_id: Option<u64>,
    pub verify_time_us: u64,
    pub wire_bytes: usize,
}

/// Metadata summary of a hash-based BBQ-STARK batch proof (`bbq-stark`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkBatchProofMeta {
    pub batch_id: u64,
    pub block_height: u64,
    pub prev_state_root: Hash32,
    pub new_state_root: Hash32,
    pub pq_witness_root: Hash32,
    pub tx_count: u32,
    pub proof_hash: Hash32,
    pub proof_bytes_len: usize,
    pub raw_pq_bytes_saved: usize,
    pub fri_rounds: u32,
    pub blowup_factor: u32,
    pub num_queries: u32,
    pub trace_len: u32,
    pub prover_ms: u64,
    pub verifier_ms: u64,
    pub security_bits_estimate: u32,
    pub verified: bool,
    pub timestamp: u64,
}

/// BBQ-L2 block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub chain_id: u64,
    pub timestamp: u64,
    pub parent_hash: Hash32,
    pub state_root: Hash32,
    pub tx_root: Hash32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_batch_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_proof_hash: Option<Hash32>,
    pub track1_tx_count: u32,
    pub track2_tx_count: u32,
    pub block_hash: Hash32,
}

/// Full BBQ-L2 block with transactions, receipts, and optional Track 1 STARK batch metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<PqTransaction>,
    pub receipts: Vec<TxReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stark_batch: Option<StarkBatchProofMeta>,
}

/// `0x010F AlgorithmRegistry` cryptographic circuit-breaker status per algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryStatus {
    pub alg_id: AlgId,
    pub alg_id_hex: String,
    pub state: AlgLifecycleState,
    pub canary_pk_id: Hash32,
    pub bounty_pool_bbq: u64,
    pub circuit_breaker_triggered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_at_block: Option<u64>,
    pub fallback_recovery_alg: AlgId,
    pub notes: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address32_hex_roundtrip_and_prefixes() {
        let addr = Address32::from_bytes([0xAB; 32]);
        let bbq_str = addr.to_bbq_string();
        assert!(bbq_str.starts_with("bbq0x"));
        assert_eq!(bbq_str.len(), 5 + 64);

        let parsed_bbq = Address32::from_hex(&bbq_str).unwrap();
        let parsed_0x = Address32::from_hex(&addr.to_hex()).unwrap();
        let parsed_raw = Address32::from_hex(&hex::encode([0xABu8; 32])).unwrap();
        assert_eq!(addr, parsed_bbq);
        assert_eq!(addr, parsed_0x);
        assert_eq!(addr, parsed_raw);

        let json = serde_json::to_string(&addr).unwrap();
        assert_eq!(json, format!("\"{bbq_str}\""));
        let de: Address32 = serde_json::from_str(&json).unwrap();
        assert_eq!(de, addr);
        assert_eq!(addr.to_evm_view_20(), [0xAB; 20]);
    }

    #[test]
    fn alg_id_serde_flexible_and_constants() {
        assert_eq!(AlgId::MlDsa65.as_u16(), 0x01);
        assert_eq!(AlgId::SlhDsaSha2_128s.as_u16(), 0x02);
        assert_eq!(AlgId::HybridMlDsa65SlhDsa128s.as_u16(), 0x03);
        assert_eq!(AlgId::FnDsa512Reserved.as_u16(), 0x07);

        assert_eq!(AlgId::MlDsa65.pk_len(), 1952);
        assert_eq!(AlgId::MlDsa65.sig_len(), 3309);
        assert_eq!(AlgId::SlhDsaSha2_128s.pk_len(), 32);
        assert_eq!(AlgId::SlhDsaSha2_128s.sig_len(), 7856);
        assert_eq!(AlgId::HybridMlDsa65SlhDsa128s.pk_len(), 1984);
        assert_eq!(AlgId::HybridMlDsa65SlhDsa128s.sig_len(), 11165);

        let a1: AlgId = serde_json::from_str("\"0x01\"").unwrap();
        let a2: AlgId = serde_json::from_str("2").unwrap();
        let a3: AlgId = serde_json::from_str("\"hybrid\"").unwrap();
        let a7: AlgId = serde_json::from_str("\"FN-DSA-512\"").unwrap();
        assert_eq!(a1, AlgId::MlDsa65);
        assert_eq!(a2, AlgId::SlhDsaSha2_128s);
        assert_eq!(a3, AlgId::HybridMlDsa65SlhDsa128s);
        assert_eq!(a7, AlgId::FnDsa512Reserved);
    }

    #[test]
    fn gas_4d_track1_discount_vs_track2() {
        let t1 = Gas4D::calculate(
            AlgId::MlDsa65,
            TxTrack::Track1StarkAggregated,
            PkMode::RefByAccount,
            0,
            0,
        );
        let t2_inline = Gas4D::calculate(
            AlgId::MlDsa65,
            TxTrack::Track2DirectFallback,
            PkMode::InlinePk,
            0,
            0,
        );
        let t2_reg = Gas4D::calculate(
            AlgId::MlDsa65,
            TxTrack::Track2DirectFallback,
            PkMode::RefByAccount,
            0,
            0,
        );
        assert_eq!(t1.verify, 0);
        assert_eq!(t2_inline.verify, 12_000);
        assert!(t1.total_gas < t2_reg.total_gas);
        assert!(t2_reg.total_gas < t2_inline.total_gas);
        // Track 1 ML-DSA-65 achieves >75% discount vs raw inline unaggregated!
        assert!(t1.discount_bps >= 7500, "discount_bps={}", t1.discount_bps);
    }
}
