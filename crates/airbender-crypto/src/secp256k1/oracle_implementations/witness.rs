//! The prover's side of the witnessed recovery (`recover_witnessed`): the key by the plain
//! recovery, and the coefficients as a short vector of the lattice of `r / s`
//! (`oracle_common::short_vector_4d`). Host only.

use super::super::context::{ECRECOVER_CONTEXT, WINDOW_A, WINDOW_G};
use super::super::field::FieldElement;
use super::super::hooks::{DefaultSecp256k1Hooks, RecoveryWitness, Secp256k1Hooks};
use super::super::points::Affine;
use super::super::recover::compute_from_point;
use super::super::recover_witnessed::WITNESS_COEFFICIENT_BITS;
use super::super::scalars::Scalar;
use crate::oracle_common::{short_vector_4d, Endomorphism};

/// The hooks of the prover's own recovery: everything computed, the scalar inverted in
/// variable time (a signature has no secret)
struct ProverHooks;

impl Secp256k1Hooks for ProverHooks {
    fn fe_sqrt_and_assign(&mut self, fe: &mut FieldElement) -> bool {
        DefaultSecp256k1Hooks.fe_sqrt_and_assign(fe)
    }

    fn fe_invert_and_assign(&mut self, fe: &mut FieldElement) {
        DefaultSecp256k1Hooks.fe_invert_and_assign(fe)
    }

    fn scalar_invert_and_assign(&mut self, scalar: &mut Scalar) {
        *scalar = scalar.invert_vartime();
    }
}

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
        &mut ProverHooks,
    )
    .ok()?;
    let mut key_x = [0u8; 32];
    let mut key_y = [0u8; 32];
    key.write_coordinates(&mut key_x, &mut key_y);
    Some(RecoveryWitness {
        key_x,
        key_y,
        coefficients: recovery_coefficients(r, s, message)?,
    })
}

#[derive(Clone, Copy, Default)]
struct Columns {
    occupied: u128,
    additions: u32,
}

impl Columns {
    fn record(&mut self, mut value: u128, width: usize) {
        let mut bit = 0;
        while value != 0 {
            let zeros = value.trailing_zeros();
            bit += zeros;
            value >>= zeros;
            self.occupied |= 1u128 << bit;
            self.additions += 1;
            value = (value + (1 << (width - 1))) >> width;
            bit += width as u32;
        }
    }

    fn cost(mut self, generator: &Scalar) -> u32 {
        for limb in generator.integer_limbs() {
            self.record(u128::from(limb), WINDOW_G);
        }
        // Approximate RV64 rows for doubling, a scheduled addition and
        // the saving when the first addition fuses with the doubling.
        519 * (128 - self.occupied.leading_zeros()) + 495 * self.additions
            - 217 * self.occupied.count_ones()
    }
}

fn recovery_coefficients(r: &Scalar, s: &Scalar, message: &Scalar) -> Option<[i128; 4]> {
    let inverse = s.invert_vartime();
    let mut t = *r;
    t *= inverse;
    let mut base = -*message;
    base *= inverse;
    let mut image = base;
    image *= -Scalar::MINUS_LAMBDA;
    let term = |mut x: Scalar, c: i128| {
        x *= Scalar::from_u128(c.unsigned_abs());
        if c < 0 {
            -x
        } else {
            x
        }
    };
    endomorphism().recovery_vector(t.integer_limbs(), WITNESS_COEFFICIENT_BITS, |v| {
        if v.iter()
            .any(|c| c.unsigned_abs() >= 1 << WITNESS_COEFFICIENT_BITS)
        {
            return (u32::MAX, false);
        }
        let mut cols = Columns::default();
        for c in v {
            cols.record(c.unsigned_abs(), WINDOW_A);
        }
        let mut g = term(base, v[0]);
        g += term(image, v[1]);
        let positive = cols.cost(&g);
        let negative = cols.cost(&-g);
        (positive.min(negative), negative < positive)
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
    let mut order = (-Scalar::ONE).integer_limbs();
    order[0] += 1;
    Endomorphism::new(order, (-Scalar::MINUS_LAMBDA).integer_limbs(), GENERATOR)
}

/// A short non-zero vector `(a, b, c, d)` with `(a + b λ) r ≡ (c + d λ) s (mod n)`, every
/// coordinate within `WITNESS_COEFFICIENT_BITS` bits
pub fn decompose_4d(r: &Scalar, s: &Scalar) -> Option<[i128; 4]> {
    // t = r / s
    let mut t = *r;
    t *= s.invert_vartime();
    short_vector_4d(&endomorphism(), t.integer_limbs(), WITNESS_COEFFICIENT_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generator_is_one() {
        assert!(endomorphism().has_generator());
    }
}
