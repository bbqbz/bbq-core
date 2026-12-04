//! Goldilocks prime field `F_p` (`p = 2^64 - 2^32 + 1`) and its quadratic extension
//! `F_{p^2} = F_p[u] / (u^2 - 7)` (128-bit challenge space).
//!
//! Two-adicity of `F_p` is 32 (`p - 1 = 2^32 * (2^32 - 1)`), supporting power-of-two NTT
//! domains up to size `2^32`. Because `7` is a primitive root of `F_p^*`, `7` is a
//! quadratic non-residue (`7^((p - 1)/2) == p - 1`), so `u^2 - 7` is irreducible over `F_p`.
//! Zero elliptic-curve dependencies.

use core::fmt;
use core::ops::{Add, AddAssign, Div, Mul, MulAssign, Neg, Sub, SubAssign};
use serde::{Deserialize, Serialize};

/// Goldilocks prime modulus: `p = 2^64 - 2^32 + 1 = 18446744069414584321`.
pub const MODULUS: u64 = 0xFFFF_FFFF_0000_0001;

/// `EPSILON = 2^32 - 1`, satisfying `2^64 == EPSILON (mod p)`.
const EPSILON: u64 = 0xFFFF_FFFF;

/// Multiplicative generator of `F_p^*` (and quadratic non-residue for `F_{p^2}`).
pub const GENERATOR: Goldilocks = Goldilocks(7);

/// Quadratic non-residue `W = 7` defining `F_{p^2} = F_p[u] / (u^2 - W)`.
pub const EXT2_NON_RESIDUE: Goldilocks = GENERATOR;

/// Primitive `2^32`-th root of unity in `F_p`: `7^((p - 1) / 2^32) mod p`.
pub const TWO_ADIC_ROOT_OF_UNITY: Goldilocks = Goldilocks(1753635133440165772);

/// Maximum log2 domain size supported by the Goldilocks field.
pub const TWO_ADICITY: u32 = 32;

/// Coset shift generator for LDE evaluation domains disjoint from trace subgroups.
/// Because `7` is a primitive root of `F_p^*` (not a quadratic residue), `7` lies
/// outside every proper `2^k`-subgroup (`k <= 31`), guaranteeing `c * H_LDE` is
/// disjoint from `H_trace` and `H_LDE`.
pub const COSET_OFFSET: Goldilocks = GENERATOR;

/// Canonical element of the Goldilocks prime field `F_p` (`0 <= val < MODULUS`).
#[derive(Copy, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Goldilocks(u64);

impl Goldilocks {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);

    /// Construct a canonical field element from a `u64` (reduces if `>= MODULUS`).
    #[inline]
    pub const fn new(val: u64) -> Self {
        if val >= MODULUS {
            Self(val - MODULUS)
        } else {
            Self(val)
        }
    }

    /// Construct from a `u128` via fast Goldilocks reduction.
    #[inline]
    pub const fn from_u128(x: u128) -> Self {
        Self(reduce_u128(x))
    }

    /// Construct strictly from a canonical `u64`, rejecting values `>= MODULUS`.
    #[inline]
    pub const fn from_canonical_u64(val: u64) -> Option<Self> {
        if val < MODULUS {
            Some(Self(val))
        } else {
            None
        }
    }

    /// Return the canonical `u64` value in `[0, MODULUS - 1]`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Little-endian 8-byte representation.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Map a 32-byte digest into a Goldilocks field element with negligible bias (`< 2^-64`).
    #[inline]
    pub fn from_hash_bytes(bytes: &[u8; 32]) -> Self {
        let lo = u128::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let hi = u128::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let a = Self::from_u128(lo);
        let b = Self::from_u128(hi);
        a + b * GENERATOR
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn add_const(self, rhs: Self) -> Self {
        let (sum, carry) = self.0.overflowing_add(rhs.0);
        let reduced = if carry { sum + EPSILON } else { sum };
        if reduced >= MODULUS {
            Self(reduced - MODULUS)
        } else {
            Self(reduced)
        }
    }

    #[inline]
    pub const fn sub_const(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(MODULUS - (rhs.0 - self.0))
        }
    }

    #[inline]
    pub const fn neg_const(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(MODULUS - self.0)
        }
    }

    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        Self(reduce_u128((self.0 as u128) * (rhs.0 as u128)))
    }

    #[inline]
    pub const fn square(self) -> Self {
        self.mul_const(self)
    }

    #[inline]
    pub const fn cube(self) -> Self {
        self.square().mul_const(self)
    }

    /// Square-and-multiply exponentiation `self^exp mod p`.
    #[inline]
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Multiplicative inverse via Fermat's Little Theorem (`self^(p - 2) mod p`).
    /// Returns `None` for zero.
    #[inline]
    pub fn inv(self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        Some(self.pow(MODULUS - 2))
    }

    /// Montgomery batch inversion: computes inverses of all non-zero elements in a single `inv`.
    /// Returns `None` if any element is zero.
    pub fn batch_inv(values: &[Self]) -> Option<Vec<Self>> {
        if values.is_empty() {
            return Some(Vec::new());
        }
        let mut prefix = Vec::with_capacity(values.len());
        let mut running = Self::ONE;
        for &v in values {
            if v.is_zero() {
                return None;
            }
            running *= v;
            prefix.push(running);
        }
        let mut inv_running = running.inv()?;
        let mut result = vec![Self::ZERO; values.len()];
        for i in (1..values.len()).rev() {
            result[i] = inv_running * prefix[i - 1];
            inv_running *= values[i];
        }
        result[0] = inv_running;
        Some(result)
    }

    /// Primitive `2^log_n`-th root of unity (`0 <= log_n <= 32`).
    pub fn primitive_root_of_unity(log_n: u32) -> Self {
        assert!(
            log_n <= TWO_ADICITY,
            "log_n={} exceeds Goldilocks 2-adicity {}",
            log_n,
            TWO_ADICITY
        );
        let mut root = TWO_ADIC_ROOT_OF_UNITY;
        for _ in log_n..TWO_ADICITY {
            root = root.square();
        }
        root
    }
}

/// Exact Goldilocks reduction of a 128-bit integer modulo `p = 2^64 - 2^32 + 1`.
///
/// Uses `2^64 == EPSILON (mod p)` and `2^96 == -1 (mod p)`.
#[inline]
const fn reduce_u128(x: u128) -> u64 {
    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let x_hi_hi = x_hi >> 32;
    let x_hi_lo = x_hi & EPSILON;

    let (t0, borrow) = x_lo.overflowing_sub(x_hi_hi);
    let t0 = if borrow { t0.wrapping_sub(EPSILON) } else { t0 };

    let t1 = x_hi_lo * EPSILON;
    let (res, carry) = t0.overflowing_add(t1);
    let res = if carry { res.wrapping_add(EPSILON) } else { res };

    if res >= MODULUS {
        res - MODULUS
    } else {
        res
    }
}

impl From<u64> for Goldilocks {
    #[inline]
    fn from(v: u64) -> Self {
        Self::new(v)
    }
}

impl From<u32> for Goldilocks {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v as u64)
    }
}

impl fmt::Debug for Goldilocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "F({})", self.0)
    }
}

impl fmt::Display for Goldilocks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Add for Goldilocks {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.add_const(rhs)
    }
}

impl AddAssign for Goldilocks {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = self.add_const(rhs);
    }
}

impl Sub for Goldilocks {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.sub_const(rhs)
    }
}

impl SubAssign for Goldilocks {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.sub_const(rhs);
    }
}

impl Neg for Goldilocks {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self.neg_const()
    }
}

impl Mul for Goldilocks {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}

impl MulAssign for Goldilocks {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}

impl Div for Goldilocks {
    type Output = Self;
    #[inline]
    fn div(self, rhs: Self) -> Self {
        self * rhs.inv().expect("division by zero in Goldilocks field")
    }
}

// =============================================================================
// Quadratic Extension Field F_{p^2} = F_p[u] / (u^2 - 7)
// =============================================================================

/// Element `c0 + c1 * u` of the quadratic extension field `F_{p^2} = F_p[u] / (u^2 - 7)`.
///
/// Field size `|F_{p^2}| = p^2 ≈ 2^128`, providing a 128-bit Fiat-Shamir challenge,
/// out-of-domain sampling, and DEEP-FRI folding space.
#[derive(Copy, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GoldilocksExt2 {
    pub c0: Goldilocks,
    pub c1: Goldilocks,
}

impl GoldilocksExt2 {
    pub const ZERO: Self = Self {
        c0: Goldilocks::ZERO,
        c1: Goldilocks::ZERO,
    };
    pub const ONE: Self = Self {
        c0: Goldilocks::ONE,
        c1: Goldilocks::ZERO,
    };

    #[inline]
    pub const fn new(c0: Goldilocks, c1: Goldilocks) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn from_base(c0: Goldilocks) -> Self {
        Self {
            c0,
            c1: Goldilocks::ZERO,
        }
    }

    #[inline]
    pub const fn from_u64_pair(pair: [u64; 2]) -> Self {
        Self {
            c0: Goldilocks::new(pair[0]),
            c1: Goldilocks::new(pair[1]),
        }
    }

    /// Construct strictly from canonical `[u64; 2]`, rejecting coordinates `>= MODULUS`.
    #[inline]
    pub const fn from_canonical_pair(pair: [u64; 2]) -> Option<Self> {
        let Some(c0) = Goldilocks::from_canonical_u64(pair[0]) else {
            return None;
        };
        let Some(c1) = Goldilocks::from_canonical_u64(pair[1]) else {
            return None;
        };
        Some(Self { c0, c1 })
    }

    #[inline]
    pub const fn to_u64_pair(self) -> [u64; 2] {
        [self.c0.as_u64(), self.c1.as_u64()]
    }

    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        let a = self.c0.to_le_bytes();
        let b = self.c1.to_le_bytes();
        [
            a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5],
            b[6], b[7],
        ]
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }

    #[inline]
    pub const fn add_const(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.add_const(rhs.c0),
            c1: self.c1.add_const(rhs.c1),
        }
    }

    #[inline]
    pub const fn sub_const(self, rhs: Self) -> Self {
        Self {
            c0: self.c0.sub_const(rhs.c0),
            c1: self.c1.sub_const(rhs.c1),
        }
    }

    #[inline]
    pub const fn neg_const(self) -> Self {
        Self {
            c0: self.c0.neg_const(),
            c1: self.c1.neg_const(),
        }
    }

    /// Scalar multiplication by a base-field element `s in F_p`.
    #[inline]
    pub const fn mul_base(self, s: Goldilocks) -> Self {
        Self {
            c0: self.c0.mul_const(s),
            c1: self.c1.mul_const(s),
        }
    }

    /// Multiplication in `F_p[u] / (u^2 - 7)`:
    /// `(a0 + a1*u)(b0 + b1*u) = (a0*b0 + 7*a1*b1) + (a0*b1 + a1*b0)*u`.
    #[inline]
    pub const fn mul_const(self, rhs: Self) -> Self {
        let a0b0 = self.c0.mul_const(rhs.c0);
        let a1b1 = self.c1.mul_const(rhs.c1);
        let a0b1 = self.c0.mul_const(rhs.c1);
        let a1b0 = self.c1.mul_const(rhs.c0);
        Self {
            c0: a0b0.add_const(a1b1.mul_const(EXT2_NON_RESIDUE)),
            c1: a0b1.add_const(a1b0),
        }
    }

    #[inline]
    pub const fn square(self) -> Self {
        let a0_sq = self.c0.square();
        let a1_sq = self.c1.square();
        let a0a1 = self.c0.mul_const(self.c1);
        Self {
            c0: a0_sq.add_const(a1_sq.mul_const(EXT2_NON_RESIDUE)),
            c1: a0a1.add_const(a0a1),
        }
    }

    #[inline]
    pub const fn cube(self) -> Self {
        self.square().mul_const(self)
    }

    /// Frobenius automorphism `x -> x^p = c0 - c1 * u`.
    #[inline]
    pub const fn frobenius(self) -> Self {
        Self {
            c0: self.c0,
            c1: self.c1.neg_const(),
        }
    }

    /// Field norm `N(a) = a * a^p = c0^2 - 7 * c1^2 in F_p`.
    #[inline]
    pub const fn norm(self) -> Goldilocks {
        self.c0
            .square()
            .sub_const(self.c1.square().mul_const(EXT2_NON_RESIDUE))
    }

    /// Multiplicative inverse in `F_{p^2}` (`a^{-1} = frobenius(a) / norm(a)`).
    /// Returns `None` if `self == 0`.
    #[inline]
    pub fn inv(self) -> Option<Self> {
        let norm_inv = self.norm().inv()?;
        Some(self.frobenius().mul_base(norm_inv))
    }

    /// Square-and-multiply exponentiation `self^exp` in `F_{p^2}`.
    #[inline]
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Montgomery batch inversion over `F_{p^2}`. Returns `None` if any element is zero.
    pub fn batch_inv(values: &[Self]) -> Option<Vec<Self>> {
        if values.is_empty() {
            return Some(Vec::new());
        }
        let mut prefix = Vec::with_capacity(values.len());
        let mut running = Self::ONE;
        for &v in values {
            if v.is_zero() {
                return None;
            }
            running *= v;
            prefix.push(running);
        }
        let mut inv_running = running.inv()?;
        let mut result = vec![Self::ZERO; values.len()];
        for i in (1..values.len()).rev() {
            result[i] = inv_running * prefix[i - 1];
            inv_running *= values[i];
        }
        result[0] = inv_running;
        Some(result)
    }
}

impl From<Goldilocks> for GoldilocksExt2 {
    #[inline]
    fn from(v: Goldilocks) -> Self {
        Self::from_base(v)
    }
}

impl fmt::Debug for GoldilocksExt2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "F2({}, {})", self.c0.as_u64(), self.c1.as_u64())
    }
}

impl fmt::Display for GoldilocksExt2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({} + {}*u)", self.c0.as_u64(), self.c1.as_u64())
    }
}

impl Add for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.add_const(rhs)
    }
}

impl AddAssign for GoldilocksExt2 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = self.add_const(rhs);
    }
}

impl Sub for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.sub_const(rhs)
    }
}

impl SubAssign for GoldilocksExt2 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.sub_const(rhs);
    }
}

impl Neg for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        self.neg_const()
    }
}

impl Mul for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}

impl MulAssign for GoldilocksExt2 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul_const(rhs);
    }
}

impl Div for GoldilocksExt2 {
    type Output = Self;
    #[inline]
    fn div(self, rhs: Self) -> Self {
        self * rhs
            .inv()
            .expect("division by zero in GoldilocksExt2 field")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_goldilocks_reduction_matches_u128_mod() {
        let p = MODULUS as u128;
        let edge_cases: Vec<u128> = vec![
            0,
            1,
            MODULUS as u128 - 1,
            MODULUS as u128,
            MODULUS as u128 + 1,
            u64::MAX as u128,
            (u64::MAX as u128) + 1,
            (MODULUS as u128 - 1) * (MODULUS as u128 - 1),
            (u64::MAX as u128) * (u64::MAX as u128),
            u128::MAX - 1,
            u128::MAX,
            (1u128 << 96) - 1,
            1u128 << 96,
            (1u128 << 96) + 1,
        ];
        for x in edge_cases {
            assert_eq!(
                Goldilocks::from_u128(x).as_u64(),
                (x % p) as u64,
                "failed for x={x}"
            );
        }

        let mut s: u128 = 0x1234_5678_9ABC_DEF0_FEDC_BA98_7654_3210;
        for _ in 0..10_000 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            assert_eq!(Goldilocks::from_u128(s).as_u64(), (s % p) as u64);
        }
    }

    #[test]
    fn test_generator_and_roots_of_unity() {
        let pm1 = MODULUS - 1;
        assert_eq!(GENERATOR.pow(pm1), Goldilocks::ONE);
        for factor in [2u64, 3, 5, 17, 257, 65537] {
            assert_eq!(pm1 % factor, 0);
            assert_ne!(
                GENERATOR.pow(pm1 / factor),
                Goldilocks::ONE,
                "7 must be primitive root (failed factor {factor})"
            );
        }

        // Verify 7 is a quadratic non-residue: 7^((p-1)/2) == p - 1 == -1
        assert_eq!(EXT2_NON_RESIDUE.pow(pm1 / 2), -Goldilocks::ONE);

        // Verify TWO_ADIC_ROOT_OF_UNITY == 7^((p-1)/2^32)
        assert_eq!(GENERATOR.pow(pm1 >> 32), TWO_ADIC_ROOT_OF_UNITY);

        for k in 1..=16u32 {
            let w = Goldilocks::primitive_root_of_unity(k);
            assert_eq!(w.pow(1u64 << k), Goldilocks::ONE);
            assert_eq!(w.pow(1u64 << (k - 1)), -Goldilocks::ONE);
        }
    }

    #[test]
    fn test_field_identities_and_batch_inv() {
        let a = Goldilocks::new(MODULUS - 1);
        let b = Goldilocks::new(MODULUS - 2);
        assert_eq!(a + Goldilocks::ONE, Goldilocks::ZERO);
        assert_eq!(a - a, Goldilocks::ZERO);
        assert_eq!(a + b, Goldilocks::new(MODULUS - 3));
        assert_eq!(a * a, Goldilocks::ONE);
        assert_eq!(a.inv().unwrap(), a);

        let vals: Vec<Goldilocks> = (1..=64u64)
            .map(|i| Goldilocks::new(i * 987654321))
            .collect();
        let invs = Goldilocks::batch_inv(&vals).unwrap();
        for (v, iv) in vals.iter().zip(invs.iter()) {
            assert_eq!(*v * *iv, Goldilocks::ONE);
        }
        assert!(Goldilocks::batch_inv(&[Goldilocks::ONE, Goldilocks::ZERO]).is_none());
    }

    #[test]
    fn test_ext2_field_axioms_frobenius_and_non_residue() {
        // Explicit non-residue check: 7^((p-1)/2) == -1
        assert_eq!(
            EXT2_NON_RESIDUE.pow((MODULUS - 1) / 2),
            Goldilocks::new(MODULUS - 1)
        );

        let u = GoldilocksExt2::new(Goldilocks::ZERO, Goldilocks::ONE);
        assert_eq!(u * u, GoldilocksExt2::from_base(EXT2_NON_RESIDUE));
        assert_eq!(u.square(), GoldilocksExt2::from_base(EXT2_NON_RESIDUE));

        let a = GoldilocksExt2::from_u64_pair([0xDEAD_BEEF_1234_5678, 0xCAFE_BABE_8765_4321]);
        let b = GoldilocksExt2::from_u64_pair([MODULUS - 1, MODULUS - 42]);
        let c = GoldilocksExt2::from_u64_pair([12345678901234567, 98765432109876543]);

        // Field axioms: commutativity, associativity, distributivity, identity, inverse
        assert_eq!(a + b, b + a);
        assert_eq!(a * b, b * a);
        assert_eq!((a + b) + c, a + (b + c));
        assert_eq!((a * b) * c, a * (b * c));
        assert_eq!(a * (b + c), a * b + a * c);
        assert_eq!(a * GoldilocksExt2::ONE, a);
        assert_eq!(a + GoldilocksExt2::ZERO, a);
        assert_eq!(a - a, GoldilocksExt2::ZERO);
        assert_eq!(a.square(), a * a);
        assert_eq!(a.cube(), a * a * a);

        // Inverse & division
        let a_inv = a.inv().unwrap();
        assert_eq!(a * a_inv, GoldilocksExt2::ONE);
        assert_eq!((a * b) / a, b);
        assert!(GoldilocksExt2::ZERO.inv().is_none());

        // Frobenius automorphism: a^p == frobenius(a) and a * frobenius(a) == norm(a)
        assert_eq!(a.pow(MODULUS), a.frobenius());
        assert_eq!(b.pow(MODULUS), b.frobenius());
        assert_eq!(a * a.frobenius(), GoldilocksExt2::from_base(a.norm()));

        // Batch inversion over F_{p^2}
        let vals: Vec<GoldilocksExt2> = (1..=32u64)
            .map(|i| GoldilocksExt2::from_u64_pair([i * 11111111 + 3, i * 22222222 + 7]))
            .collect();
        let invs = GoldilocksExt2::batch_inv(&vals).unwrap();
        for (v, iv) in vals.iter().zip(invs.iter()) {
            assert_eq!(*v * *iv, GoldilocksExt2::ONE);
        }
        assert!(GoldilocksExt2::batch_inv(&[a, GoldilocksExt2::ZERO]).is_none());
    }
}
