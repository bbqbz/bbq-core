//! Polynomial arithmetic and Radix-2 Number Theoretic Transform (NTT / INTT)
//! over power-of-two multiplicative subgroups and cosets of the Goldilocks field,
//! with quadratic extension `F_{p^2}` evaluation and coset interpolation helpers.

use crate::field::{Goldilocks, GoldilocksExt2, COSET_OFFSET};

/// In-place bit-reversal permutation for radix-2 Cooley-Tukey NTT.
#[inline]
fn bit_reverse_permute(a: &mut [Goldilocks]) {
    let n = a.len();
    let log_n = n.trailing_zeros();
    for i in 0..n {
        let j = i.reverse_bits() >> (usize::BITS - log_n);
        if i < j {
            a.swap(i, j);
        }
    }
}

/// Forward Radix-2 NTT in place over the multiplicative subgroup `<omega>` of size `n = 2^k`.
///
/// Transforms polynomial coefficients `c[0..n]` into evaluations `c(omega^i)` for `i in 0..n`.
pub fn ntt_in_place(a: &mut [Goldilocks]) {
    let n = a.len();
    assert!(n.is_power_of_two(), "NTT length must be a power of two");
    if n <= 1 {
        return;
    }
    let log_n = n.trailing_zeros();
    bit_reverse_permute(a);

    let mut len = 2;
    let mut stage = 1u32;
    while len <= n {
        let w_len = Goldilocks::primitive_root_of_unity(stage);
        let half = len >> 1;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = Goldilocks::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half] * w;
                chunk[j] = u + v;
                chunk[j + half] = u - v;
                w *= w_len;
            }
        }
        len <<= 1;
        stage += 1;
    }
    debug_assert_eq!(stage - 1, log_n);
}

/// Inverse Radix-2 NTT in place over `<omega>` of size `n = 2^k`.
///
/// Transforms evaluations `f(omega^i)` back into polynomial coefficients `c[0..n]`.
pub fn intt_in_place(a: &mut [Goldilocks]) {
    let n = a.len();
    assert!(n.is_power_of_two(), "INTT length must be a power of two");
    if n <= 1 {
        return;
    }
    let log_n = n.trailing_zeros();
    bit_reverse_permute(a);

    let mut len = 2;
    let mut stage = 1u32;
    while len <= n {
        let w_len = Goldilocks::primitive_root_of_unity(stage)
            .inv()
            .expect("root of unity is non-zero");
        let half = len >> 1;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = Goldilocks::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half] * w;
                chunk[j] = u + v;
                chunk[j + half] = u - v;
                w *= w_len;
            }
        }
        len <<= 1;
        stage += 1;
    }
    debug_assert_eq!(stage - 1, log_n);

    let n_inv = Goldilocks::new(n as u64)
        .inv()
        .expect("power of two is invertible");
    for x in a.iter_mut() {
        *x *= n_inv;
    }
}

/// Interpolate evaluations on `H` (size `n`) into polynomial coefficients of degree `< n`.
pub fn interpolate(evals: &[Goldilocks]) -> Vec<Goldilocks> {
    let mut coeffs = evals.to_vec();
    intt_in_place(&mut coeffs);
    coeffs
}

/// Evaluate base-field polynomial coefficients `coeffs` on the coset `offset * H_lde`.
pub fn evaluate_on_coset(
    coeffs: &[Goldilocks],
    lde_size: usize,
    offset: Goldilocks,
) -> Vec<Goldilocks> {
    assert!(lde_size.is_power_of_two());
    assert!(
        coeffs.len() <= lde_size,
        "coeffs len {} exceeds LDE domain size {}",
        coeffs.len(),
        lde_size
    );
    let mut buf = vec![Goldilocks::ZERO; lde_size];
    let mut pow_offset = Goldilocks::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = c * pow_offset;
        pow_offset *= offset;
    }
    ntt_in_place(&mut buf);
    buf
}

/// Interpolate base-field evaluations taken on `offset * H_lde` back into standard coefficients.
pub fn interpolate_from_coset(evals: &[Goldilocks], offset: Goldilocks) -> Vec<Goldilocks> {
    let mut coeffs = evals.to_vec();
    intt_in_place(&mut coeffs);
    let inv_offset = offset.inv().expect("coset offset is non-zero");
    let mut pow_inv = Goldilocks::ONE;
    for c in coeffs.iter_mut() {
        *c *= pow_inv;
        pow_inv *= inv_offset;
    }
    coeffs
}

/// Interpolate `F_{p^2}`-valued evaluations on the base-field coset `offset * H_lde`
/// into `F_{p^2}` polynomial coefficients (by linearity across `c0` and `c1`).
pub fn interpolate_ext2_from_coset(
    evals: &[GoldilocksExt2],
    offset: Goldilocks,
) -> Vec<GoldilocksExt2> {
    let c0_evals: Vec<Goldilocks> = evals.iter().map(|e| e.c0).collect();
    let c1_evals: Vec<Goldilocks> = evals.iter().map(|e| e.c1).collect();
    let c0_coeffs = interpolate_from_coset(&c0_evals, offset);
    let c1_coeffs = interpolate_from_coset(&c1_evals, offset);
    c0_coeffs
        .into_iter()
        .zip(c1_coeffs)
        .map(|(c0, c1)| GoldilocksExt2::new(c0, c1))
        .collect()
}

/// Evaluate `F_{p^2}` polynomial coefficients on the base-field coset `offset * H_lde`.
pub fn evaluate_ext2_on_coset(
    coeffs: &[GoldilocksExt2],
    lde_size: usize,
    offset: Goldilocks,
) -> Vec<GoldilocksExt2> {
    let c0_coeffs: Vec<Goldilocks> = coeffs.iter().map(|e| e.c0).collect();
    let c1_coeffs: Vec<Goldilocks> = coeffs.iter().map(|e| e.c1).collect();
    let c0_evals = evaluate_on_coset(&c0_coeffs, lde_size, offset);
    let c1_evals = evaluate_on_coset(&c1_coeffs, lde_size, offset);
    c0_evals
        .into_iter()
        .zip(c1_evals)
        .map(|(c0, c1)| GoldilocksExt2::new(c0, c1))
        .collect()
}

/// Low-degree extension (LDE): given trace evaluations on `H` (size `n`), returns
/// `(coefficients, coset_lde_evaluations)` on `COSET_OFFSET * H_lde` of size `n * blowup`.
pub fn coset_lde(evals: &[Goldilocks], blowup: usize) -> (Vec<Goldilocks>, Vec<Goldilocks>) {
    assert!(evals.len().is_power_of_two());
    assert!(blowup.is_power_of_two() && blowup >= 2);
    let coeffs = interpolate(evals);
    let lde = evaluate_on_coset(&coeffs, evals.len() * blowup, COSET_OFFSET);
    (coeffs, lde)
}

/// Evaluate a base-field polynomial in coefficient form at a base-field point `x`.
#[inline]
pub fn eval_poly(coeffs: &[Goldilocks], x: Goldilocks) -> Goldilocks {
    let mut acc = Goldilocks::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Evaluate a base-field polynomial `coeffs in F_p[X]` at an extension-field point `x in F_{p^2}`.
#[inline]
pub fn eval_base_poly_at_ext2(coeffs: &[Goldilocks], x: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + GoldilocksExt2::from_base(c);
    }
    acc
}

/// Evaluate an extension-field polynomial `coeffs in F_{p^2}[X]` at `x in F_{p^2}`.
#[inline]
pub fn eval_ext2_poly(coeffs: &[GoldilocksExt2], x: GoldilocksExt2) -> GoldilocksExt2 {
    let mut acc = GoldilocksExt2::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Generate the coset evaluation domain points `offset * omega^i` for `i in 0..size`.
pub fn coset_domain_points(size: usize, offset: Goldilocks) -> Vec<Goldilocks> {
    assert!(size.is_power_of_two());
    let omega = Goldilocks::primitive_root_of_unity(size.trailing_zeros());
    let mut pts = Vec::with_capacity(size);
    let mut x = offset;
    for _ in 0..size {
        pts.push(x);
        x *= omega;
    }
    pts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_intt_roundtrip_and_horner_match() {
        let coeffs: Vec<Goldilocks> = (0..16u64).map(|i| Goldilocks::new(i * 17 + 3)).collect();
        let mut evals = coeffs.clone();
        ntt_in_place(&mut evals);

        let omega = Goldilocks::primitive_root_of_unity(4);
        let mut x = Goldilocks::ONE;
        for (i, &ev) in evals.iter().enumerate() {
            assert_eq!(ev, eval_poly(&coeffs, x), "mismatch at index {i}");
            x *= omega;
        }

        intt_in_place(&mut evals);
        assert_eq!(evals, coeffs);
    }

    #[test]
    fn test_coset_lde_and_ext2_coset_roundtrip() {
        let trace_evals: Vec<Goldilocks> = (0..8u64).map(|i| Goldilocks::new(i * i + 5)).collect();
        let (coeffs, lde) = coset_lde(&trace_evals, 8);
        assert_eq!(lde.len(), 64);

        let pts = coset_domain_points(64, COSET_OFFSET);
        for (x, &y) in pts.iter().zip(lde.iter()) {
            assert_eq!(y, eval_poly(&coeffs, *x));
        }

        let recovered = interpolate_from_coset(&lde, COSET_OFFSET);
        assert_eq!(&recovered[..8], &coeffs[..]);
        for &c in &recovered[8..] {
            assert_eq!(c, Goldilocks::ZERO);
        }

        // Extension-field coset eval & interpolation roundtrip
        let ext_coeffs: Vec<GoldilocksExt2> = (0..8u64)
            .map(|i| GoldilocksExt2::from_u64_pair([i * 11 + 1, i * 29 + 7]))
            .collect();
        let ext_lde = evaluate_ext2_on_coset(&ext_coeffs, 64, COSET_OFFSET);
        for (x, &y) in pts.iter().zip(ext_lde.iter()) {
            assert_eq!(y, eval_ext2_poly(&ext_coeffs, GoldilocksExt2::from_base(*x)));
        }
        let ext_rec = interpolate_ext2_from_coset(&ext_lde, COSET_OFFSET);
        assert_eq!(&ext_rec[..8], &ext_coeffs[..]);
        for &c in &ext_rec[8..] {
            assert_eq!(c, GoldilocksExt2::ZERO);
        }
    }
}
