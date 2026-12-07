use core::ops::{AddAssign, MulAssign};

use crate::k256::FieldBytes;
use cfg_if::cfg_if;

mod invert;

#[cfg(all(target_pointer_width = "64", not(bigint_delegation)))]
mod scalar64;

#[cfg(all(target_pointer_width = "32", not(bigint_delegation)))]
mod scalar32;

#[cfg(bigint_delegation)]
pub(crate) mod scalar32_delegation;

cfg_if! {
    if #[cfg(bigint_delegation)] {
        use scalar32_delegation::ScalarInner;
    } else if #[cfg(target_pointer_width = "32")] {
        use scalar32::ScalarInner;
    } else if #[cfg(target_pointer_width = "64")] {
        use scalar64::ScalarInner;
    }
}

const ORDER_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";

#[derive(Debug, Clone, Copy)]
pub struct Scalar(pub(crate) ScalarInner);

impl Scalar {
    pub const ZERO: Self = Self(ScalarInner::ZERO);
    pub const ONE: Self = Self(ScalarInner::ONE);
    #[cfg(test)]
    // TODO: Investigate the correct approach to avoid warning here
    #[allow(dead_code)]
    pub(crate) const ORDER: Self = Self(ScalarInner::ORDER);
    /// Minus the eigenvalue `λ` of the endomorphism `(x, y) -> (β x, y)`
    pub(crate) const MINUS_LAMBDA: Self = Self(ScalarInner::MINUS_LAMBDA);

    #[cfg(test)]
    pub(crate) const fn from_bytes_unchecked(bytes: &[u8; 32]) -> Self {
        Self(ScalarInner::from_be_bytes_unchecked(bytes))
    }

    pub fn from_signature(signature: &crate::k256::ecdsa::Signature) -> (Self, Self) {
        let (r, s) = signature.split_scalars();
        (Self::from_k256_scalar(*r), Self::from_k256_scalar(*s))
    }

    /// The scalar of a big-endian integer, `None` if it is not below the order
    pub fn from_be_bytes_checked(bytes: &[u8; 32]) -> Option<Self> {
        #[cfg(bigint_delegation)]
        {
            ScalarInner::from_be_bytes_checked(bytes).map(Self)
        }
        #[cfg(not(bigint_delegation))]
        {
            use crate::k256::elliptic_curve::PrimeField;

            Option::from(crate::k256::Scalar::from_repr((*bytes).into()))
                .map(Self::from_k256_scalar)
        }
    }

    /// A non-negative integer below `2^128` as a scalar: no reduction, and in the delegated
    /// representation one multiplication for the Montgomery form
    pub(crate) fn from_u128(x: u128) -> Self {
        let mut bytes = [0u8; 32];
        bytes[16..].copy_from_slice(&x.to_be_bytes());
        let inner = ScalarInner::from_be_bytes_unchecked(&bytes);
        #[cfg(bigint_delegation)]
        {
            Self(inner.to_representation())
        }
        #[cfg(not(bigint_delegation))]
        {
            Self(inner)
        }
    }

    /// A non-negative integer below `2^128` in the form `recover::wnaf` reads: the integer form
    /// of the representation (what `decompose_128` returns), which the delegated scalars use
    /// only for the digit recoding
    #[cfg(any(not(secp256k1_field_4x64), test))]
    pub(crate) fn wnaf_form_u128(x: u128) -> Self {
        let mut bytes = [0u8; 32];
        bytes[16..].copy_from_slice(&x.to_be_bytes());
        Self(ScalarInner::from_be_bytes_unchecked(&bytes))
    }

    /// The scalar of a big-endian integer, reduced modulo the order
    pub fn from_be_bytes_reduced(bytes: &[u8; 32]) -> Self {
        #[cfg(bigint_delegation)]
        {
            Self(ScalarInner::from_be_bytes(bytes))
        }
        #[cfg(not(bigint_delegation))]
        {
            use crate::k256::elliptic_curve::ops::Reduce;

            Self::from_k256_scalar(
                <crate::k256::Scalar as Reduce<crate::k256::U256>>::reduce_bytes(&(*bytes).into()),
            )
        }
    }

    pub fn to_repr(self) -> FieldBytes {
        self.0.to_be_bytes().into()
    }

    #[cfg(all(test, feature = "secp256k1-static-context"))]
    pub(crate) fn from_repr(bytes: FieldBytes) -> Self {
        let bytes: [u8; 32] = bytes.into();
        Self(ScalarInner::from_be_bytes(&bytes))
    }

    #[inline(always)]
    pub fn from_k256_scalar(s: crate::k256::Scalar) -> Self {
        Self(ScalarInner::from_k256_scalar(s))
    }

    pub fn decompose(self) -> (Self, Self) {
        let (k1, k2) = self.0.decompose();
        (Self(k1), Self(k2))
    }

    pub fn decompose_128(self) -> (Self, Self) {
        let (k1, k2) = self.0.decompose_128();
        (Self(k1), Self(k2))
    }

    pub fn bits(&self, offset: usize, count: usize) -> u32 {
        self.0.bits(offset, count)
    }

    /// The 64-bit little-endian limbs of the representation
    pub(crate) fn limbs(&self) -> [u64; 4] {
        self.0.limbs()
    }

    pub fn bits_var(&self, offset: usize, count: usize) -> u32 {
        self.0.bits_var(offset, count)
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Whether the scalar is one: in the delegated representation one comparison, otherwise a
    /// subtraction and a zero check
    pub fn is_one(&self) -> bool {
        #[cfg(bigint_delegation)]
        {
            self.0.is_one()
        }
        #[cfg(not(bigint_delegation))]
        {
            (*self - Self::ONE).is_zero()
        }
    }

    /// Whether the scalar is minus one: in the delegated representation one comparison, otherwise
    /// an addition and a zero check
    pub fn is_minus_one(&self) -> bool {
        #[cfg(bigint_delegation)]
        {
            self.0.is_minus_one()
        }
        #[cfg(not(bigint_delegation))]
        {
            (*self + Self::ONE).is_zero()
        }
    }

    pub fn negate_in_place(&mut self) {
        self.0.negate_in_place();
    }
}

impl MulAssign for Scalar {
    fn mul_assign(&mut self, rhs: Self) {
        self.0.mul_in_place(&rhs.0);
    }
}

impl MulAssign<&Scalar> for Scalar {
    fn mul_assign(&mut self, rhs: &Scalar) {
        self.0.mul_in_place(&rhs.0);
    }
}

impl AddAssign for Scalar {
    fn add_assign(&mut self, rhs: Self) {
        self.0.add_in_place(&rhs.0);
    }
}

impl AddAssign<&Scalar> for Scalar {
    fn add_assign(&mut self, rhs: &Scalar) {
        self.0.add_in_place(&rhs.0);
    }
}

#[cfg(test)]
impl proptest::arbitrary::Arbitrary for Scalar {
    type Parameters = ();

    fn arbitrary_with(_: Self::Parameters) -> Self::Strategy {
        use proptest::prelude::{any, Strategy};

        #[allow(clippy::redundant_closure)]
        any::<ScalarInner>().prop_map(|inner| Self(inner))
    }

    type Strategy = proptest::arbitrary::Mapped<ScalarInner, Self>;
}

#[cfg(test)]
impl PartialEq for Scalar {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[cfg(test)]
impl PartialOrd for Scalar {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.0.partial_cmp(&other.0)
    }
}

impl core::ops::Neg for Scalar {
    type Output = Self;

    fn neg(self) -> Self::Output {
        let mut x = self;
        x.0.negate_in_place();
        x
    }
}

#[cfg(test)]
impl core::ops::Mul for Scalar {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        let mut lhs = self;
        lhs.0.mul_in_place(&rhs.0);
        lhs
    }
}

impl core::ops::Add for Scalar {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        let mut lhs = self;
        lhs.0.add_in_place(&rhs.0);
        lhs
    }
}

impl core::ops::Sub for Scalar {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self + (-rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::Scalar;
    use proptest::{prop_assert, prop_assert_eq, proptest};

    #[test]
    fn test_zero() {
        // The delegation scalar compares representations, and keeps them canonical: `ORDER` is
        // not one of them.
        #[cfg(not(bigint_delegation))]
        {
            assert_eq!(Scalar::ZERO, Scalar::ORDER);
            assert!(Scalar::ORDER.is_zero());
        }
        assert!(Scalar::ZERO.is_zero());
        assert!(!Scalar::ONE.is_zero());
    }

    #[test]
    fn test_one_and_minus_one() {
        assert!(Scalar::ONE.is_one() && !Scalar::ONE.is_minus_one());
        assert!((-Scalar::ONE).is_minus_one() && !(-Scalar::ONE).is_one());
        assert!(!Scalar::ZERO.is_one() && !Scalar::ZERO.is_minus_one());
        proptest!(|(x: Scalar)| {
            prop_assert_eq!(x.is_one(), (x - Scalar::ONE).is_zero());
            prop_assert_eq!(x.is_minus_one(), (x + Scalar::ONE).is_zero());
            prop_assert_eq!(x.is_zero(), x == Scalar::ZERO);
        });
    }

    #[test]
    fn test_mul() {
        proptest!(|(x: Scalar, y: Scalar, z: Scalar)| {
            prop_assert_eq!(x * y, y * x);
            prop_assert_eq!((x * y) * z, x * (y * z));
            prop_assert_eq!(x * Scalar::ONE, x);
            prop_assert_eq!(x * Scalar::ZERO, Scalar::ZERO);

            prop_assert_eq!(x * (y + z), (x * y) + (x * z));
        })
    }

    #[test]
    fn test_add() {
        proptest!(|(x: Scalar, y: Scalar, z: Scalar)| {
            prop_assert_eq!(x + y, y + x);
            prop_assert_eq!(x + Scalar::ZERO, x);
            prop_assert_eq!(x + (y + z), (x + y) + z);
            prop_assert_eq!(x - x, Scalar::ZERO);
        })
    }

    #[test]
    fn test_decompose() {
        proptest!(|(k: Scalar)| {
            #[allow(unused_mut)]
            let (mut r1, mut r2) = k.decompose();
            let lambda = -Scalar::MINUS_LAMBDA;

            #[cfg(bigint_delegation)]
            {
                r1 = Scalar(r1.0.to_representation());
                r2 = Scalar(r2.0.to_representation());
            }

            prop_assert_eq!(r1 + r2 * lambda, k);

            #[cfg(bigint_delegation)]
            {
                r1 = Scalar(r1.0.to_integer());
                r2 = Scalar(r2.0.to_integer());
            }

            let bound = Scalar::from_bytes_unchecked(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            prop_assert!(r1 < bound || -r1 < bound);
            prop_assert!(r2 < bound || -r2 < bound);
        })
    }
}
