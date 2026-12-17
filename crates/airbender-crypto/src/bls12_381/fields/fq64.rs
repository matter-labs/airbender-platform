use ark_bls12_381::FqConfig as ArkConfig;
use ark_ff::{BigInt, Fp384, MontBackend, MontConfig};

pub type Fq = Fp384<MontBackend<FqConfig, 6>>;

pub struct FqConfig;

const PARAMS: crate::lazy_fp::Params<6> = crate::lazy_fp::Params::new(ArkConfig::MODULUS.0);

impl MontConfig<6> for FqConfig {
    const MODULUS: BigInt<6> = ArkConfig::MODULUS;
    const GENERATOR: Fq = Fq::new_unchecked(ArkConfig::GENERATOR.0);
    const TWO_ADIC_ROOT_OF_UNITY: Fq = Fq::new_unchecked(ArkConfig::TWO_ADIC_ROOT_OF_UNITY.0);
    const SMALL_SUBGROUP_BASE: Option<u32> = ArkConfig::SMALL_SUBGROUP_BASE;
    const SMALL_SUBGROUP_BASE_ADICITY: Option<u32> = ArkConfig::SMALL_SUBGROUP_BASE_ADICITY;
    const LARGE_SUBGROUP_ROOT_OF_UNITY: Option<Fq> = match ArkConfig::LARGE_SUBGROUP_ROOT_OF_UNITY {
        Some(root) => Some(Fq::new_unchecked(root.0)),
        None => None,
    };

    fn add_assign(a: &mut Fq, b: &Fq) {
        a.0 .0 = crate::lazy_fp::add_mod(&a.0 .0, &b.0 .0, &PARAMS);
    }

    fn sub_assign(a: &mut Fq, b: &Fq) {
        a.0 .0 = crate::lazy_fp::sub_mod(&a.0 .0, &b.0 .0, &PARAMS);
    }

    fn double_in_place(a: &mut Fq) {
        a.0 .0 = crate::lazy_fp::add_mod(&a.0 .0, &a.0 .0, &PARAMS);
    }

    fn neg_in_place(a: &mut Fq) {
        a.0 .0 = crate::lazy_fp::neg_mod(&a.0 .0, &PARAMS);
    }

    #[inline(never)]
    fn square_in_place(a: &mut Fq) {
        a.0 .0 = crate::lazy_fp::square6(&a.0 .0, &PARAMS);
    }

    #[inline(never)]
    fn mul_assign(a: &mut Fq, b: &Fq) {
        crate::lazy_fp::mul_assign6(&mut a.0 .0, &b.0 .0, &PARAMS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{AdditiveGroup, Field};

    #[test]
    fn product_matches_arkworks_montgomery_limbs() {
        let edges = [
            ark_bls12_381::Fq::ZERO,
            ark_bls12_381::Fq::ONE,
            -ark_bls12_381::Fq::ONE,
            ark_bls12_381::Fq::from(u64::MAX),
        ];
        for a in edges {
            for b in edges {
                let mut actual = Fq::new_unchecked(a.0);
                actual *= Fq::new_unchecked(b.0);
                assert_eq!(actual.0, (a * b).0);
            }
        }
    }
}
