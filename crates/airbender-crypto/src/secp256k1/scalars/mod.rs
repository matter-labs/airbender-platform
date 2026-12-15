use core::ops::{AddAssign, MulAssign};

use cfg_if::cfg_if;
use k256::FieldBytes;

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

    pub fn from_signature(signature: &k256::ecdsa::Signature) -> (Self, Self) {
        let (r, s) = signature.split_scalars();
        (Self::from_k256_scalar(*r), Self::from_k256_scalar(*s))
    }

    /// The scalar of a big-endian integer, `None` if it is not below the order
    pub fn from_be_bytes_checked(bytes: &[u8; 32]) -> Option<Self> {
        #[cfg(any(bigint_delegation, target_pointer_width = "64"))]
        {
            ScalarInner::from_be_bytes_checked(bytes).map(Self)
        }
        #[cfg(not(any(bigint_delegation, target_pointer_width = "64")))]
        {
            use k256::elliptic_curve::PrimeField;

            Option::from(k256::Scalar::from_repr((*bytes).into())).map(Self::from_k256_scalar)
        }
    }

    /// A non-negative integer below `2^128` as a scalar: no reduction, and in the delegated
    /// representation one multiplication for the Montgomery form
    pub(crate) fn from_u128(x: u128) -> Self {
        #[cfg(all(target_pointer_width = "64", not(bigint_delegation)))]
        {
            Self(ScalarInner::from_u128(x))
        }
        #[cfg(not(all(target_pointer_width = "64", not(bigint_delegation))))]
        {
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
    }

    /// The scalar of the 64-bit limbs of an integer, least significant first, `None` if it is
    /// not below the order
    #[cfg(any(target_pointer_width = "64", test))]
    #[inline(always)]
    pub fn from_canonical_limbs(limbs: [u64; 4]) -> Option<Self> {
        #[cfg(any(bigint_delegation, target_pointer_width = "64"))]
        {
            ScalarInner::from_canonical_limbs(limbs).map(Self)
        }
        #[cfg(not(any(bigint_delegation, target_pointer_width = "64")))]
        {
            let mut bytes = [0u8; 32];
            for (i, limb) in limbs.iter().enumerate() {
                bytes[24 - 8 * i..32 - 8 * i].copy_from_slice(&limb.to_be_bytes());
            }
            Self::from_be_bytes_checked(&bytes)
        }
    }

    /// The 64-bit limbs of the scalar as an integer, least significant first: those of the
    /// representation, or what they stand for in the Montgomery form of the delegated scalars
    #[cfg(any(target_pointer_width = "64", test))]
    #[inline(always)]
    pub(crate) fn integer_limbs(&self) -> [u64; 4] {
        #[cfg(bigint_delegation)]
        {
            self.0.to_integer().limbs()
        }
        #[cfg(not(bigint_delegation))]
        {
            self.0.limbs()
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
        #[cfg(all(target_pointer_width = "64", not(bigint_delegation)))]
        {
            Self(ScalarInner::from_be_bytes_reduced(bytes))
        }
        #[cfg(not(any(bigint_delegation, target_pointer_width = "64")))]
        {
            use k256::elliptic_curve::ops::Reduce;

            Self::from_k256_scalar(<k256::Scalar as Reduce<k256::U256>>::reduce_bytes(
                &(*bytes).into(),
            ))
        }
    }

    pub fn to_repr(self) -> FieldBytes {
        self.0.to_be_bytes().into()
    }

    /// The scalar as a big-endian integer below the order
    pub fn to_be_bytes(self) -> [u8; 32] {
        self.0.to_be_bytes()
    }

    #[cfg(all(test, feature = "secp256k1-static-context"))]
    pub(crate) fn from_repr(bytes: FieldBytes) -> Self {
        let bytes: [u8; 32] = bytes.into();
        Self(ScalarInner::from_be_bytes(&bytes))
    }

    #[inline(always)]
    pub fn from_k256_scalar(s: k256::Scalar) -> Self {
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

    /// The scalar on limbs against the scalar of `k256`: the constructors from bytes and from
    /// limbs, at the bounds of their range and on any bytes, and the arithmetic
    #[cfg(all(target_pointer_width = "64", not(bigint_delegation)))]
    #[test]
    fn matches_k256() {
        use k256::elliptic_curve::{ops::Reduce, PrimeField};
        use k256::{Scalar as Reference, U256};

        fn bytes_of(scalar: Reference) -> [u8; 32] {
            scalar.to_repr().into()
        }

        fn check(a: [u8; 32], b: [u8; 32]) {
            let canonical = Option::<Reference>::from(Reference::from_repr(a.into()));
            assert_eq!(
                Scalar::from_be_bytes_checked(&a).map(Scalar::to_be_bytes),
                canonical.map(bytes_of)
            );
            let limbs: [u64; 4] = core::array::from_fn(|i| {
                u64::from_be_bytes(a[24 - 8 * i..32 - 8 * i].try_into().unwrap())
            });
            assert_eq!(
                Scalar::from_canonical_limbs(limbs).map(Scalar::to_be_bytes),
                canonical.map(bytes_of)
            );

            let (x, y) = (
                Scalar::from_be_bytes_reduced(&a),
                Scalar::from_be_bytes_reduced(&b),
            );
            let (rx, ry) = (
                <Reference as Reduce<U256>>::reduce_bytes(&a.into()),
                <Reference as Reduce<U256>>::reduce_bytes(&b.into()),
            );
            assert_eq!(x.to_be_bytes(), bytes_of(rx));
            assert_eq!(x.limbs(), U256::from(rx).to_words());
            assert_eq!(Scalar::from_k256_scalar(rx).to_be_bytes(), bytes_of(rx));
            assert_eq!((x + y).to_be_bytes(), bytes_of(rx + ry));
            assert_eq!((x - y).to_be_bytes(), bytes_of(rx - ry));
            assert_eq!((-x).to_be_bytes(), bytes_of(-rx));
            assert_eq!((x * y).to_be_bytes(), bytes_of(rx * ry));
            assert_eq!(x.is_zero(), rx == Reference::ZERO);
            // the unreduced limbs of the order and above are the residues they stand for
            let unreduced = Scalar(super::ScalarInner::from_be_bytes_unchecked(&a));
            assert_eq!(unreduced.is_zero(), rx == Reference::ZERO);
            assert_eq!(unreduced, x);
            assert_eq!((unreduced * y).to_be_bytes(), bytes_of(rx * ry));
        }

        let order = Scalar::ORDER.to_be_bytes();
        let mut below_order = order;
        below_order[31] -= 1;
        let mut above_order = order;
        above_order[31] += 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut low_limbs = [0xff; 32];
        low_limbs[..8].fill(0);
        let bounds = [
            [0; 32],
            one,
            below_order,
            order,
            above_order,
            low_limbs,
            [0xff; 32],
        ];
        for a in bounds {
            for b in bounds {
                check(a, b);
            }
        }
        proptest!(|(a: [u8; 32], b: [u8; 32], high: u8)| {
            check(a, b);
            // near the order, where the conditional subtractions decide
            let mut near = order;
            near[16..].copy_from_slice(&a[16..]);
            near[15] = near[15].wrapping_add(high % 3).wrapping_sub(1);
            check(near, b);
            check(b, near);
        });
    }
}
