//! Variable-time field inversion, off the guest: `ruint`'s modular inversion (the extended
//! Euclidean algorithm with Lehmer's steps on machine words) for prime fields with moduli of 4
//! and 6 limbs and, through the norm, for their quadratic extensions; the arkworks inversion
//! otherwise.
//!
//! On 20,000 elements (an Apple M-series core) it takes 0.59 µs in a 4-limb field and 1.02 µs
//! in the base field of bls12-381, against 0.86 µs for the safegcd of the secp256k1 field
//! (`secp256k1::field::mod_inv64`, which this module used before) and 5.4 µs for the
//! inversion of arkworks.

use ark_ff::{BigInteger, Field, PrimeField};
use ruint::Uint;

/// The inverse of `value` modulo `modulus`, little-endian words with `value < modulus`;
/// zero for zero (and for any other value with no inverse)
pub(crate) fn inverse_words<const BITS: usize, const LIMBS: usize>(
    value: [u64; LIMBS],
    modulus: [u64; LIMBS],
) -> [u64; LIMBS] {
    Uint::<BITS, LIMBS>::from_limbs(value)
        .inv_mod(Uint::from_limbs(modulus))
        .map_or([0; LIMBS], Uint::into_limbs)
}

/// The inverse in a prime field with a modulus of `LIMBS` limbs
fn inverse_by_limbs<F: PrimeField, const BITS: usize, const LIMBS: usize>(a: &F) -> Option<F> {
    let limbs = |integer: &F::BigInt| -> [u64; LIMBS] {
        integer.as_ref().try_into().expect("the limbs of the field")
    };
    let inverse = inverse_words::<BITS, LIMBS>(limbs(&a.into_bigint()), limbs(&F::MODULUS));
    let mut integer = F::BigInt::default();
    integer.as_mut().copy_from_slice(&inverse);
    // zero has no inverse, and nothing else of a field has none
    (!integer.is_zero())
        .then(|| F::from_bigint(integer))
        .flatten()
}

fn prime_field_inverse<F: PrimeField>(a: &F) -> Option<F> {
    match F::MODULUS.as_ref().len() {
        4 => inverse_by_limbs::<F, 256, 4>(a),
        6 => inverse_by_limbs::<F, 384, 6>(a),
        _ => a.inverse(),
    }
}

/// The inverse of `a`, `None` for zero
pub fn inverse<F: Field>(a: &F) -> Option<F> {
    let in_prime_field = |element: &F| {
        element
            .to_base_prime_field_elements()
            .next()
            .expect("an element has a coefficient")
    };
    match F::extension_degree() {
        1 => prime_field_inverse(&in_prime_field(a)).map(F::from_base_prime_field),
        // `1 / a` is the conjugate of `a` (its Frobenius image) over the norm, their product,
        // which is in the prime field
        2 => {
            let mut conjugate = *a;
            conjugate.frobenius_map_in_place(1);
            let norm = in_prime_field(&(*a * conjugate));
            let inverse = prime_field_inverse(&norm)?;
            Some(conjugate.mul_by_base_prime_field(&inverse))
        }
        _ => a.inverse(),
    }
}

#[cfg(test)]
mod tests {
    use super::{inverse, inverse_words};
    use ark_ff::Field;
    use ruint::Uint;

    fn check<F: Field>() {
        let c = F::from(0x9e37_79b9_7f4a_7c15u64);
        let mut x = F::from(12345u64);
        for special in [F::one(), -F::one(), F::from(2u64), -F::from(2u64)] {
            assert_eq!(inverse(&special), special.inverse());
        }
        for _ in 0..10_000 {
            x = x * c + F::from(7u64);
            // a product in an extension has no zero coefficient for long
            let element = x.square() + x;
            assert_eq!(inverse(&element), element.inverse());
        }
        assert_eq!(inverse(&F::zero()), None);
    }

    #[test]
    fn matches_arkworks() {
        check::<ark_bn254::Fq>();
        check::<ark_bn254::Fr>();
        check::<ark_bls12_381::Fr>();
        check::<ark_bls12_381::Fq>();
        check::<ark_bn254::Fq2>();
        check::<ark_bls12_381::Fq2>();
        // not a prime field or a quadratic extension of one: the arkworks inversion
        check::<ark_bn254::Fq6>();
    }

    /// Elements of a quadratic extension with a zero coefficient
    #[test]
    fn quadratic_extension_edges() {
        use ark_bn254::{Fq, Fq2};
        for (c0, c1) in [(5u64, 0u64), (0, 7), (1, 1)] {
            let element = Fq2::new(Fq::from(c0), Fq::from(c1));
            assert_eq!(inverse(&element), element.inverse());
            assert_eq!(inverse(&-element), (-element).inverse());
        }
    }

    /// The moduli of secp256k1, which fill their 256 bits: the cofactors of the algorithm
    /// wrap there
    #[test]
    fn inverses_modulo_the_secp256k1_moduli() {
        type U = Uint<256, 4>;
        const P: [u64; 4] = [0xFFFF_FFFE_FFFF_FC2F, u64::MAX, u64::MAX, u64::MAX];
        const N: [u64; 4] = [
            0xBFD2_5E8C_D036_4141,
            0xBAAE_DCE6_AF48_A03B,
            0xFFFF_FFFF_FFFF_FFFE,
            0xFFFF_FFFF_FFFF_FFFF,
        ];
        for modulus in [P, N] {
            let m = U::from_limbs(modulus);
            let mut x = U::from(0x1234_5678_9abc_def1u64);
            let mut values = std::vec![
                U::from(1u64),
                U::from(2u64),
                m - U::from(1u64),
                m - U::from(2u64),
                m >> 1,
                (m >> 1) + U::from(1u64),
                U::from(u64::MAX),
            ];
            for _ in 0..10_000 {
                x = x
                    .mul_mod(x, m)
                    .add_mod(U::from(0x9e37_79b9_7f4a_7c15u64), m);
                values.push(x);
            }
            for value in values {
                let inverse = U::from_limbs(inverse_words::<256, 4>(value.into_limbs(), modulus));
                assert!(inverse < m);
                assert_eq!(value.mul_mod(inverse, m), U::from(1u64), "{value} mod {m}");
            }
            assert_eq!(inverse_words::<256, 4>([0; 4], modulus), [0; 4]);
        }
    }
}
