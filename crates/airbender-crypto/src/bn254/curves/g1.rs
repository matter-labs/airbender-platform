#[cfg(bigint_delegation)]
use crate::ark_ff_delegation::BigInt as ScalarBigInt;
#[cfg(bigint_delegation)]
use crate::ark_ff_delegation::MontFp;
use ark_ec::{
    bn,
    models::{short_weierstrass::SWCurveConfig, CurveConfig},
    scalar_mul::glv::GLVConfig,
    short_weierstrass::{Affine, Projective},
    AffineRepr,
};
#[cfg(not(bigint_delegation))]
use ark_ff::BigInt as ScalarBigInt;
#[cfg(not(bigint_delegation))]
use ark_ff::MontFp;
use ark_ff::{AdditiveGroup, Field, PrimeField, Zero};
use ruint::aliases::U512;

use crate::{
    bn254::fields::{Fq, Fr},
    glv_decomposition::GLVConfigNoAllocator,
};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Config;

pub type G1Affine = Affine<Config>;

impl CurveConfig for Config {
    type BaseField = Fq;
    type ScalarField = Fr;

    /// COFACTOR = 1
    const COFACTOR: &'static [u64] = &[0x1];

    /// COFACTOR_INV = COFACTOR^{-1} mod r = 1
    const COFACTOR_INV: Fr = Fr::ONE;
}

impl SWCurveConfig for Config {
    /// COEFF_A = 0
    const COEFF_A: Fq = Fq::ZERO;

    /// COEFF_B = 3
    const COEFF_B: Fq = MontFp!("3");

    /// AFFINE_GENERATOR_COEFFS = (G1_GENERATOR_X, G1_GENERATOR_Y)
    const GENERATOR: G1Affine = G1Affine::new_unchecked(G1_GENERATOR_X, G1_GENERATOR_Y);

    #[inline(always)]
    fn mul_by_a(_: Self::BaseField) -> Self::BaseField {
        Self::BaseField::zero()
    }

    #[inline]
    fn mul_projective(
        p: &bn::G1Projective<super::Config>,
        scalar: &[u64],
    ) -> bn::G1Projective<super::Config> {
        let s = scalar_from_limbs(scalar);
        GLVConfig::glv_mul_projective(*p, s)
    }

    #[inline]
    fn mul_affine(base: &Affine<Self>, scalar: &[u64]) -> bn::G1Projective<super::Config> {
        Self::mul_projective(&base.into_group(), scalar)
    }

    #[inline]
    fn is_in_correct_subgroup_assuming_on_curve(_p: &G1Affine) -> bool {
        // G1 = E(Fq) so if the point is on the curve, it is also in the subgroup.
        true
    }
}

/// `a + b` on the in-place group law: arkworks' `Projective + Affine` moves every field
/// element by value, a copy per operation on the delegated field
pub fn add_affine(a: &G1Affine, b: &G1Affine) -> bn::G1Projective<super::Config> {
    crate::jacobian::add_affine(a, b)
}

/// `scalar * base` (little-endian limbs, any value below 2^256) in affine coordinates, with
/// the field divisions of `divider` (see `crate::affine_glv`)
pub fn mul_affine_with_divider<D: crate::affine_glv::Divider<Fq>>(
    base: &G1Affine,
    scalar: &[u64; 4],
    divider: &mut D,
) -> G1Affine {
    crate::affine_glv::glv_mul_affine::<Config, D>(base, scalar_from_limbs(scalar), divider)
}

/// `scalar * base` (little-endian limbs, any value below 2^256) with the hints of `oracle`:
/// the product is the oracle's, checked with its witness (`affine_glv::check_mul_witness`,
/// about two thirds of the group operations of the multiplication), or computed with hinted
/// divisions ([`mul_affine_with_divider`]) if the oracle has no witness.
///
/// # Panics
///
/// If the witness is wrong.
#[cfg(any(feature = "hinted_operations", test))]
pub fn mul_affine_with_oracle<O: airbender_oracle::MemoryOracle>(
    base: &G1Affine,
    scalar: &[u64; 4],
    oracle: &mut O,
) -> G1Affine {
    use crate::hints::{bn254_g1_mul_witness, Bn254FqDivider};

    let k = scalar_from_limbs(scalar);
    // the cases without a witness: the product is the point at infinity (the group has prime
    // order, so of no other point and scalar)
    if base.infinity || k.is_zero() {
        return G1Affine::identity();
    }
    let witness = bn254_g1_mul_witness(oracle, base, &k);
    let divider = &mut Bn254FqDivider::new(oracle);
    match witness {
        Some(witness) => {
            crate::affine_glv::check_mul_witness::<Config, _>(base, k, &witness, divider)
                .expect("the scalar multiplication witness is wrong")
        }
        None => crate::affine_glv::glv_mul_affine::<Config, _>(base, k, divider),
    }
}

/// `a + b` in affine coordinates, with the field division of `divider`
pub fn add_affine_with_divider<D: crate::affine_glv::Divider<Fq>>(
    a: &G1Affine,
    b: &G1Affine,
    divider: &mut D,
) -> G1Affine {
    crate::affine_glv::add_affine::<Config, D>(a, b, divider)
}

/// The scalar (little-endian limbs, any value below 2^256) as a field element, reduced modulo
/// the group order. On the delegated field this is one Montgomery multiplication by `R²`
/// (`x R^-1 R² = x R`, the Montgomery form of `x`, with the reduction of the multiplication:
/// `x R² < 2^256 r`, so the product is below `2r` and one conditional subtraction makes it
/// canonical), where `from_sign_and_limbs` would run arkworks' software multiplication.
#[inline(always)]
fn scalar_from_limbs(scalar: &[u64]) -> Fr {
    #[cfg(bigint_delegation)]
    if scalar.len() <= 4 {
        let mut repr = <Fr as PrimeField>::BigInt::default();
        repr.as_mut()[..scalar.len()].copy_from_slice(scalar);
        let mut s = Fr::new_unchecked(repr);
        s *= &Fr::new_unchecked(Fr::R2);
        return s;
    }
    Fr::from_sign_and_limbs(true, scalar)
}

impl GLVConfig for Config {
    const ENDO_COEFFS: &'static [Self::BaseField] = &[MontFp!(
        "21888242871839275220042445260109153167277707414472061641714758635765020556616"
    )];

    // 21888242871839275217838484774961031246154997185409878258781734729429964517155,
    // built from limbs so that it types as either scalar field implementation
    const LAMBDA: Self::ScalarField = Fr::from_sign_and_limbs(
        true,
        &[
            13315467537088212771,
            14715414200443454953,
            327476452638867716,
            3486998266802970665,
        ],
    );

    const SCALAR_DECOMP_COEFFS: [(bool, <Self::ScalarField as PrimeField>::BigInt); 4] = [
        // 147946756881789319000765030803803410728
        (
            false,
            ScalarBigInt([9372478919628755240, 8020209761171036668, 0, 0]),
        ),
        // 9931322734385697763
        (true, ScalarBigInt([9931322734385697763, 0, 0, 0])),
        (false, ScalarBigInt([9931322734385697763, 0, 0, 0])),
        // 147946756881789319010696353538189108491
        (
            false,
            ScalarBigInt([857057580304901387, 8020209761171036669, 0, 0]),
        ),
    ];

    fn endomorphism(p: &Projective<Self>) -> Projective<Self> {
        let mut res = (*p).clone();
        res.x *= Self::ENDO_COEFFS[0];
        res
    }
    fn endomorphism_affine(p: &Affine<Self>) -> Affine<Self> {
        let mut res = (*p).clone();
        res.x *= Self::ENDO_COEFFS[0];
        res
    }

    fn glv_mul_projective(p: Projective<Self>, k: Self::ScalarField) -> Projective<Self> {
        crate::glv_decomposition::glv_mul_projective_jsf::<Self>(p, k)
    }

    fn scalar_decomposition(
        k: Self::ScalarField,
    ) -> ((bool, Self::ScalarField), (bool, Self::ScalarField)) {
        Self::scalar_decomposition_no_allocator(k)
    }
}

impl GLVConfigNoAllocator for Config {
    const BETA_1: (bool, U512) = (
        false,
        U512::from_limbs([
            7440537858994729442,
            12177485554411886469,
            1601953548471081566,
            1485435879091901900,
            6023842690951505253,
            5534624963584316114,
            2,
            0,
        ]),
    );

    const BETA_2: (bool, U512) = (
        false,
        U512::from_limbs([
            10866705332225114937,
            3332646303595026058,
            10351474459561409124,
            7978627105577135858,
            15644699364383830999,
            2,
            0,
            0,
        ]),
    );
}

/// G1_GENERATOR_X = 1
pub const G1_GENERATOR_X: Fq = Fq::ONE;

/// G1_GENERATOR_Y = 2
pub const G1_GENERATOR_Y: Fq = MontFp!("2");

#[cfg(test)]
mod tests {
    use super::GLVConfigNoAllocator;
    use super::{Config, CurveConfig, GLVConfig, PrimeField};
    use proptest::{prop_assert_eq, proptest};
    type ScalarField = <Config as CurveConfig>::ScalarField;

    #[test]
    fn compare_scalar_decomposition() {
        proptest!(|(bytes: [u8; 32])| {
            let k = ScalarField::from_be_bytes_mod_order(&bytes);

            let (k1, k2) = Config::scalar_decomposition(k.clone());
            let (k1_ref, k2_ref) = Config::scalar_decomposition_ref(k);

            prop_assert_eq!(k1, k1_ref);
            prop_assert_eq!(k2, k2_ref);
        })
    }

    #[test]
    fn test_betas() {
        use ark_std::ops::Neg;
        use num_bigint::{BigInt, BigUint, Sign};
        use num_integer::Integer;
        use ruint::aliases::U512;

        let coeff_bigints: [BigInt; 4] = Config::SCALAR_DECOMP_COEFFS.map(|x| {
            BigInt::from_biguint(x.0.then_some(Sign::Plus).unwrap_or(Sign::Minus), x.1.into())
        });

        let [_, n12, _, n22] = coeff_bigints;

        let n = 512u64;
        let r = BigInt::from(<<Config as CurveConfig>::ScalarField>::MODULUS);

        let beta_1_ref = (n22 << n).div_rem(&r).0;

        let sign = Config::BETA_1
            .0
            .then_some(Sign::Plus)
            .unwrap_or(Sign::Minus);
        let data = BigUint::from_bytes_be(&Config::BETA_1.1.to_be_bytes::<{ U512::BYTES }>());
        let beta_1 = BigInt::from_biguint(sign, data);
        assert_eq!(beta_1, beta_1_ref);

        let beta_2_ref = ((n12 << n).neg()).div_rem(&r).0;

        let sign = Config::BETA_2
            .0
            .then_some(Sign::Plus)
            .unwrap_or(Sign::Minus);
        let data = BigUint::from_bytes_be(&Config::BETA_2.1.to_be_bytes::<{ U512::BYTES }>());
        let beta_2 = BigInt::from_biguint(sign, data);
        assert_eq!(beta_2, beta_2_ref);
    }
}

#[cfg(test)]
mod mul_tests {
    use super::{Config, G1Affine};
    use ark_ec::{models::short_weierstrass::SWCurveConfig, AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, PrimeField, UniformRand};

    type RefAffine = ark_bn254::G1Affine;

    fn to_ours(p: RefAffine) -> G1Affine {
        if p.infinity {
            return G1Affine::identity();
        }
        let x = crate::bn254::Fq::from_bigint(crate::BigInt(p.x.into_bigint().0)).unwrap();
        let y = crate::bn254::Fq::from_bigint(crate::BigInt(p.y.into_bigint().0)).unwrap();
        G1Affine::new_unchecked(x, y)
    }

    fn assert_same(ours: G1Affine, reference: RefAffine) {
        assert_eq!(ours.infinity, reference.infinity);
        if !ours.infinity {
            assert_eq!(ours.x.into_bigint().0, reference.x.into_bigint().0);
            assert_eq!(ours.y.into_bigint().0, reference.y.into_bigint().0);
        }
    }

    #[test]
    fn scalar_above_the_group_order_is_reduced() {
        // the ecmul precompile passes any 256-bit scalar: the reduction modulo r must match
        let limbs = [u64::MAX, u64::MAX - 5, 0x1234_5678_9abc_def0, u64::MAX >> 1];
        let reduced = ark_bn254::Fr::from_sign_and_limbs(true, &limbs)
            .into_bigint()
            .0;
        assert_ne!(limbs, reduced);
        assert_eq!(
            super::scalar_from_limbs(&limbs),
            super::Fr::from_sign_and_limbs(true, &limbs)
        );
        let p = G1Affine::generator();
        assert_eq!(
            Config::mul_affine(&p, &limbs),
            Config::mul_affine(&p, &reduced)
        );
    }

    #[test]
    fn scalar_multiplication_matches_the_reference() {
        use ark_std::test_rng;
        let mut rng = test_rng();
        let r = ark_bn254::Fr::MODULUS;
        let mut r_minus_1 = r;
        r_minus_1.sub_with_borrow(&ark_ff::BigInt::from(1u64));
        let mut r_plus_1 = r;
        r_plus_1.add_with_carry(&ark_ff::BigInt::from(1u64));
        let mut scalars: Vec<[u64; 4]> = vec![
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [2, 0, 0, 0],
            [3, 0, 0, 0],
            r_minus_1.0,
            r.0,
            r_plus_1.0,
            [u64::MAX; 4],
            [u64::MAX, u64::MAX, 0, 0],
        ];
        for _ in 0..40 {
            scalars.push(ark_bn254::Fr::rand(&mut rng).into_bigint().0);
            scalars.push([
                u64::rand(&mut rng),
                u64::rand(&mut rng),
                u64::rand(&mut rng),
                u64::rand(&mut rng),
            ]);
        }
        let mut points: Vec<RefAffine> = vec![RefAffine::identity(), RefAffine::generator()];
        for _ in 0..6 {
            points.push(RefAffine::rand(&mut rng));
        }
        for reference in &points {
            let ours = to_ours(*reference);
            for scalar in &scalars {
                let expected = ark_bn254::g1::Config::mul_affine(reference, scalar).into_affine();
                let got = Config::mul_affine(&ours, scalar).into_affine();
                assert_same(got, expected);
            }
        }
    }
}
