//! The prover's side of the witnessed recovery (`recover_witnessed`): the key by the plain
//! recovery, and the coefficients as a short vector of the lattice of `r / s`
//! (`oracle_common::short_vector_4d`). Host only.

use super::super::context::ECRECOVER_CONTEXT;
use super::super::hooks::{DefaultSecp256k1Hooks, RecoveryWitness};
use super::super::points::Affine;
use super::super::recover::compute_from_point;
use super::super::recover_witnessed::WITNESS_COEFFICIENT_BITS;
use super::super::scalars::Scalar;
use crate::oracle_common::{short_vector_4d, Endomorphism};

/// The witness for the signature `(r, s)` of `message` (reduced) with the point `point`, as the
/// `Secp256k1Hooks::recovery_witness` hook of a prover answers: `None` when the recovered key is
/// the point at infinity (the recovery fails then, computed), or when no short enough vector
/// was found (it always is: the bound is well above the Minkowski bound)
pub fn recovery_witness(
    point: &Affine,
    r: &Scalar,
    s: &Scalar,
    message: &Scalar,
) -> Option<RecoveryWitness> {
    let key = compute_from_point(
        point,
        *r,
        *s,
        *message,
        &ECRECOVER_CONTEXT,
        &mut DefaultSecp256k1Hooks,
    )
    .ok()?;
    let mut key_x = [0u8; 32];
    let mut key_y = [0u8; 32];
    key.write_coordinates(&mut key_x, &mut key_y);
    Some(RecoveryWitness {
        key_x,
        key_y,
        coefficients: decompose_4d(r, s)?,
    })
}

/// The limbs of the scalar, the low one first
fn limbs(scalar: &Scalar) -> [u64; 4] {
    let bytes = scalar.to_be_bytes();
    core::array::from_fn(|i| {
        let mut limb = [0u8; 8];
        limb.copy_from_slice(&bytes[24 - 8 * i..32 - 8 * i]);
        u64::from_be_bytes(limb)
    })
}

/// A generator `a1 + b1 ω` of the prime of `Z[ω]` above the order that `ω - λ` lies in
/// (`a1 + b1 λ ≡ 0`, `a1² - a1 b1 + b1² = n`): the first vector of the basis of the GLV
/// decomposition (libsecp256k1's `a1` and `b1`; the scalar code holds `-b1`), as signs (`true`:
/// not negative) and magnitudes, the low limb first
const GENERATOR: [(bool, [u64; 4]); 2] = [
    (true, [0xe86c_90e4_9284_eb15, 0x3086_d221_a7d4_6bcd, 0, 0]),
    (false, [0x6f54_7fa9_0abf_e4c3, 0xe443_7ed6_010e_8828, 0, 0]),
];

/// The group order and the eigenvalue of the endomorphism, with the generator
pub(crate) fn endomorphism() -> Endomorphism {
    // the order: minus one, plus one (it is odd)
    let mut order = limbs(&-Scalar::ONE);
    order[0] += 1;
    Endomorphism::new(order, limbs(&-Scalar::MINUS_LAMBDA), GENERATOR)
}

/// A short non-zero vector `(a, b, c, d)` with `(a + b λ) r ≡ (c + d λ) s (mod n)`, every
/// coordinate within `WITNESS_COEFFICIENT_BITS` bits
pub fn decompose_4d(r: &Scalar, s: &Scalar) -> Option<[i128; 4]> {
    // t = r / s
    let mut t = *r;
    t *= s.invert_vartime();
    short_vector_4d(&endomorphism(), limbs(&t), WITNESS_COEFFICIENT_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_is_one() {
        assert!(endomorphism().has_generator());
    }
}
