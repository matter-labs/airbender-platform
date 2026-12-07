use crate::k256::FieldBytes;
use cfg_if::cfg_if;
use core::ops::{AddAssign, MulAssign, SubAssign};

#[cfg(any(target_arch = "riscv32", test, bigint_delegation))]
mod field_10x26;
#[cfg(any(target_arch = "riscv32", test, bigint_delegation))]
mod mod_inv32;

// With the 4x64 field this one computes the constants only, at compile time, and without that
// field it is built for the tests alone
// TODO: Investigate the correct approach to avoid warning here
#[allow(dead_code)]
#[cfg(any(secp256k1_field_4x64, test))]
mod field_5x52;
// Also under `field_inverse`, on every 64-bit target
#[cfg(any(target_pointer_width = "64", test))]
pub(crate) mod mod_inv64;

#[cfg(bigint_delegation)]
mod field_8x32;

// Without `secp256k1_field_4x64` it is built for its own tests alone
// TODO: Investigate the correct approach to avoid warning here
#[cfg_attr(not(secp256k1_field_4x64), allow(dead_code))]
#[cfg(any(secp256k1_field_4x64, test))]
mod field_4x64;

// The representations with lazy reduction, with their magnitudes checked: debug builds. With the
// 4x64 field it wraps the constants only.
// TODO: Investigate the correct approach to avoid warning here
#[cfg_attr(secp256k1_field_4x64, allow(dead_code))]
#[cfg(all(debug_assertions, not(bigint_delegation)))]
mod field_impl;

// The element of the computations (`FieldElementImpl`), of the constants computed at compile
// time (`FieldElementImplConst`, a portable representation with `const` arithmetic) and of the
// precomputed tables (`FieldStorageImpl`). See `build.rs` for the cfgs.
cfg_if! {
    if #[cfg(bigint_delegation)] {
        // The stored form is the delegated element itself (Montgomery form, 32-byte aligned),
        // so precomputed tables are used in place, without a conversion or a copy
        use field_10x26::FieldElement10x26 as FieldElementImplConst;
        use field_8x32::{FieldElement8x32 as FieldElementImpl, FieldElement8x32 as FieldStorageImpl};
    } else if #[cfg(secp256k1_field_4x64)] {
        // The stored form is the element itself here too (canonical), and the constants are
        // repacked from the portable representation
        #[cfg(debug_assertions)]
        use field_impl::FieldElementImpl as FieldElementImplConst;
        #[cfg(not(debug_assertions))]
        use field_5x52::FieldElement5x52 as FieldElementImplConst;
        use field_4x64::{FieldElement4x64 as FieldElementImpl, FieldElement4x64 as FieldStorageImpl};
    } else if #[cfg(debug_assertions)] {
        use field_impl::{FieldElementImpl as FieldElementImplConst, FieldElementImpl, FieldStorageImpl};
    } else {
        use field_10x26::{FieldElement10x26 as FieldElementImplConst, FieldElement10x26 as FieldElementImpl, FieldStorage10x26 as FieldStorageImpl};
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FieldElementConst(pub(crate) FieldElementImplConst);

impl FieldElementConst {
    pub const ZERO: Self = Self(FieldElementImplConst::ZERO);
    pub const ONE: Self = Self(FieldElementImplConst::ONE);

    pub const fn from_bytes_unchecked(bytes: &[u8; 32]) -> Self {
        Self(FieldElementImplConst::from_bytes_unchecked(bytes))
    }

    pub const fn mul(&self, rhs: &Self) -> Self {
        Self(self.0.mul(&rhs.0))
    }

    pub const fn mul_int(&self, rhs: u32) -> Self {
        Self(self.0.mul_int(rhs))
    }

    pub const fn square(&self) -> Self {
        Self(self.0.square())
    }

    pub const fn add(&self, rhs: &Self) -> Self {
        Self(self.0.add(&rhs.0))
    }

    pub const fn invert(&self) -> Self {
        let x2 = self.pow2k(1).mul(self);
        let x3 = x2.pow2k(1).mul(self);
        let x6 = x3.pow2k(3).mul(&x3);
        let x9 = x6.pow2k(3).mul(&x3);
        let x11 = x9.pow2k(2).mul(&x2);
        let x22 = x11.pow2k(11).mul(&x11);
        let x44 = x22.pow2k(22).mul(&x22);
        let x88 = x44.pow2k(44).mul(&x44);
        let x176 = x88.pow2k(88).mul(&x88);
        let x220 = x176.pow2k(44).mul(&x44);
        let x223 = x220.pow2k(3).mul(&x3);

        x223.pow2k(23)
            .mul(&x22)
            .pow2k(5)
            .mul(self)
            .pow2k(3)
            .mul(&x2)
            .pow2k(2)
            .mul(self)
    }

    pub const fn negate(&self, magnitude: u32) -> Self {
        Self(self.0.negate(magnitude))
    }

    pub const fn normalize(&self) -> Self {
        Self(self.0.normalize())
    }

    /// NOTE: `self` should be normalized
    pub(crate) const fn to_storage(self) -> FieldStorage {
        // Storage is read into the runtime element as is, and the delegation-based one
        // is in Montgomery form
        #[cfg(bigint_delegation)]
        {
            // 2^256 mod p
            const R: FieldElementConst = FieldElementConst::from_bytes_unchecked(&[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                0, 0, 0x03, 0xd1,
            ]);
            FieldStorage(FieldStorageImpl::from_storage_10x26(
                self.mul(&R).normalize().0.to_storage(),
            ))
        }

        // The words of the canonical integer are the limbs of the element
        #[cfg(secp256k1_field_4x64)]
        {
            FieldStorage(FieldStorageImpl::from_storage_5x52(
                self.0.to_storage_5x52(),
            ))
        }

        #[cfg(not(secp256k1_weak_field))]
        FieldStorage(self.0.to_storage())
    }

    pub const fn normalizes_to_zero(&self) -> bool {
        self.0.normalizes_to_zero()
    }

    /// Whether the element is zero
    pub const fn is_zero(&self) -> bool {
        self.0.normalizes_to_zero()
    }

    #[inline(always)]
    const fn pow2k(&self, k: usize) -> Self {
        use const_for::const_for;
        let mut x = *self;
        const_for!(_ in 0..k => {
            x = x.square();
        });

        x
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct FieldElement(pub(crate) FieldElementImpl);

impl FieldElement {
    pub const ZERO: Self = Self(FieldElementImpl::ZERO);
    pub const ONE: Self = Self(FieldElementImpl::ONE);
    // 0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee
    pub const BETA: Self = Self(FieldElementImpl::BETA);

    #[cfg(test)]
    pub(crate) const fn from_bytes_unchecked(bytes: &[u8; 32]) -> Self {
        Self(FieldElementImpl::from_bytes_unchecked(bytes))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        FieldElementImpl::from_bytes(bytes).map(Self)
    }

    #[inline(always)]
    pub fn mul_in_place(&mut self, rhs: &Self) {
        self.0.mul_in_place(&rhs.0);
    }

    #[inline(always)]
    pub fn mul_int_in_place(&mut self, rhs: u32) {
        self.0.mul_int_in_place(rhs);
    }

    #[inline(always)]
    pub fn square_in_place(&mut self) {
        self.0.square_in_place();
    }

    #[inline(always)]
    pub fn add_in_place(&mut self, rhs: &Self) {
        self.0.add_in_place(&rhs.0);
    }

    #[inline(always)]
    pub fn double_in_place(&mut self) {
        self.0.double_in_place();
    }

    #[inline(always)]
    pub fn sub_in_place(&mut self, rhs: &Self) {
        self.0.sub_in_place(&rhs.0);
    }

    /// `self -= rhs` for a `rhs` of magnitude at most `magnitude` (1 for a product, a normalized
    /// value or a decoded one; a sum adds the magnitudes of its terms, a negation one): the
    /// representations with magnitudes skip the normalization of `rhs` that `sub_in_place` does,
    /// and the result has the magnitude of `self` plus `magnitude + 1`. The inputs of a
    /// multiplication must stay within magnitude 8.
    #[cfg(not(secp256k1_weak_field))]
    #[inline(always)]
    pub fn sub_in_place_magnitude(&mut self, rhs: &Self, magnitude: u32) {
        self.0.sub_in_place_magnitude(&rhs.0, magnitude);
    }

    /// Brings the magnitude back to 1 between the operations, cheaper than the full
    /// normalization (which the comparisons and the byte encodings do themselves)
    #[cfg(not(secp256k1_weak_field))]
    #[inline(always)]
    pub fn normalize_weak_in_place(&mut self) {
        self.0.normalize_weak_in_place();
    }

    /// Computes `self = self - first - second`, in one pass
    #[cfg(secp256k1_field_4x64)]
    #[inline(always)]
    pub(crate) fn sub_two_in_place(&mut self, first: &Self, second: &Self) {
        self.0.sub_two_in_place(&first.0, &second.0);
    }

    /// Computes `self = minuend - self`
    #[cfg(secp256k1_weak_field)]
    #[inline(always)]
    pub(crate) fn sub_and_negate_in_place(&mut self, minuend: &Self) {
        self.0.sub_and_negate_in_place(&minuend.0);
    }

    #[cfg(secp256k1_weak_field)]
    #[inline(always)]
    pub(crate) fn triple_in_place(&mut self) {
        self.0.triple_in_place();
    }

    /// `*self = *src`, cheaper for the delegation-based field
    #[cfg(secp256k1_weak_field)]
    #[inline(always)]
    pub(crate) fn copy_from(&mut self, src: &Self) {
        self.0.copy_from(&src.0);
    }

    /// Initializes `dst` with a copy of `src`, cheaper for the delegation-based field
    #[cfg(secp256k1_weak_field)]
    #[inline(always)]
    pub(crate) fn write_copy<'a>(
        dst: &'a mut core::mem::MaybeUninit<Self>,
        src: &Self,
    ) -> &'a mut Self {
        // SAFETY: `Self` is a wrapper of the implementation with the same layout, and
        // the implementation initializes all of it
        unsafe {
            let dst = &mut *(dst as *mut core::mem::MaybeUninit<Self>)
                .cast::<core::mem::MaybeUninit<FieldElementImpl>>();
            &mut *(FieldElementImpl::write_copy(dst, &src.0) as *mut FieldElementImpl)
                .cast::<Self>()
        }
    }

    /// The element of little-endian limbs, any 256-bit integer: a representative of its
    /// residue, which may be the one above the modulus
    #[cfg(secp256k1_field_4x64)]
    #[inline(always)]
    pub(crate) fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(FieldElementImpl::from_limbs(limbs))
    }

    /// The element of the little-endian limbs of a canonical integer, `None` for the modulus or
    /// above: the element is those limbs
    #[cfg(secp256k1_field_4x64)]
    #[inline(always)]
    pub(crate) fn from_canonical_limbs(limbs: [u64; 4]) -> Option<Self> {
        FieldElementImpl::from_canonical_limbs(limbs).map(Self)
    }

    /// The little-endian limbs of the canonical integer
    #[cfg(secp256k1_field_4x64)]
    #[inline(always)]
    pub(crate) fn to_canonical_limbs(self) -> [u64; 4] {
        self.0.to_canonical_limbs()
    }

    /// Whether the elements are equal (modulo `p`): one comparison of the limbs for elements
    /// that are the same representative, as a computed value and the one it is checked against
    /// are
    #[cfg(secp256k1_field_4x64)]
    #[inline(always)]
    pub(crate) fn is_equal(&self, other: &Self) -> bool {
        self.0.is_equal(&other.0)
    }

    #[inline(always)]
    pub fn add_int_in_place(&mut self, rhs: u32) {
        self.0.add_int_in_place(rhs);
    }

    pub fn invert_in_place(&mut self) {
        self.0.invert_in_place()
    }

    pub fn sqrt_in_place_unchecked(&mut self) {
        let x1 = *self;

        self.pow2k_in_place(1);
        *self *= x1;
        let x2 = *self;

        self.pow2k_in_place(1);
        *self *= x1;
        let x3 = *self;

        self.pow2k_in_place(3);
        *self *= x3;

        self.pow2k_in_place(3);
        *self *= x3;

        self.pow2k_in_place(2);
        *self *= x2;
        let x11 = *self;

        self.pow2k_in_place(11);
        *self *= x11;
        let x22 = *self;

        self.pow2k_in_place(22);
        *self *= x22;
        let x44 = *self;

        self.pow2k_in_place(44);
        *self *= x44;
        let x88 = *self;

        self.pow2k_in_place(88);
        *self *= x88;

        self.pow2k_in_place(44);
        *self *= x44;

        self.pow2k_in_place(3);
        *self *= x3;

        self.pow2k_in_place(23);
        *self *= x22;
        self.pow2k_in_place(6);
        *self *= x2;
        self.pow2k_in_place(2);
    }

    pub fn sqrt_in_place(&mut self) -> bool {
        let original = *self;
        self.sqrt_in_place_unchecked();

        let mut is_root = *self;
        is_root.square_in_place();
        is_root.negate_in_place(1);
        is_root.add_in_place(&original);

        is_root.is_zero()
    }
    #[inline(always)]
    pub fn negate_in_place(&mut self, magnitude: u32) {
        self.0.negate_in_place(magnitude);
    }

    #[inline(always)]
    pub fn normalize_in_place(&mut self) {
        self.0.normalize_in_place();
    }

    #[inline(always)]
    pub fn is_odd(&self) -> bool {
        self.0.is_odd()
    }

    #[inline(always)]
    pub fn normalizes_to_zero(&self) -> bool {
        self.0.normalizes_to_zero()
    }

    /// Whether the element is zero
    #[inline(always)]
    pub fn is_zero(&self) -> bool {
        self.0.normalizes_to_zero()
    }

    /// Whether the element is one: one comparison where one has a single representative,
    /// otherwise a subtraction that normalizes to zero
    #[inline(always)]
    pub fn is_one(&self) -> bool {
        #[cfg(secp256k1_weak_field)]
        {
            self.0.is_one()
        }
        #[cfg(not(secp256k1_weak_field))]
        {
            let mut difference = *self;
            difference.sub_in_place(&Self::ONE);
            difference.normalizes_to_zero()
        }
    }

    /// Whether the element is minus one: one comparison where minus one has a single
    /// representative, otherwise an addition that normalizes to zero
    #[inline(always)]
    pub fn is_minus_one(&self) -> bool {
        #[cfg(secp256k1_weak_field)]
        {
            self.0.is_minus_one()
        }
        #[cfg(not(secp256k1_weak_field))]
        {
            let mut sum = *self;
            sum.add_in_place(&Self::ONE);
            sum.normalizes_to_zero()
        }
    }

    #[inline(always)]
    fn pow2k_in_place(&mut self, k: usize) {
        for _ in 0..k {
            self.square_in_place();
        }
    }

    pub fn to_bytes(mut self) -> FieldBytes {
        self.normalize_in_place();
        self.0.to_bytes()
    }

    /// The canonical big-endian bytes of the element into `bytes`
    #[inline(always)]
    pub fn write_bytes(self, bytes: &mut [u8; 32]) {
        #[cfg(secp256k1_weak_field)]
        {
            self.0.write_bytes(bytes);
        }
        #[cfg(not(secp256k1_weak_field))]
        {
            bytes.copy_from_slice(&self.to_bytes());
        }
    }

    #[cfg(test)]
    pub(crate) fn to_storage(mut self) -> FieldStorage {
        self.normalize_in_place();
        FieldStorage(self.0.to_storage())
    }
}

impl MulAssign for FieldElement {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        self.mul_in_place(&rhs);
    }
}

impl MulAssign<&FieldElement> for FieldElement {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: &Self) {
        self.mul_in_place(rhs);
    }
}

impl MulAssign<u32> for FieldElement {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: u32) {
        self.mul_int_in_place(rhs);
    }
}

impl AddAssign for FieldElement {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        self.add_in_place(&rhs);
    }
}

impl AddAssign<u32> for FieldElement {
    #[inline(always)]
    fn add_assign(&mut self, rhs: u32) {
        self.add_int_in_place(rhs);
    }
}

impl SubAssign for FieldElement {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        self.sub_in_place(&rhs);
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub(crate) struct FieldStorage(FieldStorageImpl);

impl FieldStorage {
    pub(crate) const DEFAULT: Self = Self(FieldStorageImpl::DEFAULT);

    pub(crate) fn to_field_elem(self) -> FieldElement {
        FieldElement(self.0.to_field_elem())
    }

    /// The stored element in place: the storage is the element itself
    #[cfg(secp256k1_weak_field)]
    #[inline(always)]
    pub(crate) fn as_field_elem(&self) -> &FieldElement {
        // SAFETY: both are `repr(transparent)` wrappers of the same type (see the selection of
        // `FieldElementImpl` and `FieldStorageImpl`)
        unsafe { &*(self as *const Self).cast::<FieldElement>() }
    }
}

#[cfg(test)]
impl proptest::arbitrary::Arbitrary for FieldElementConst {
    type Parameters = ();

    fn arbitrary_with(_: Self::Parameters) -> Self::Strategy {
        use proptest::prelude::{any, Strategy};

        any::<FieldElementImplConst>().prop_map(Self)
    }

    type Strategy = proptest::arbitrary::Mapped<FieldElementImplConst, Self>;
}

#[cfg(test)]
impl PartialEq for FieldElementConst {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[cfg(test)]
impl proptest::arbitrary::Arbitrary for FieldElement {
    type Parameters = ();

    fn arbitrary_with(_: Self::Parameters) -> Self::Strategy {
        use proptest::prelude::{any, Strategy};

        any::<FieldElementImpl>().prop_map(Self)
    }

    type Strategy = proptest::arbitrary::Mapped<FieldElementImpl, Self>;
}

#[cfg(test)]
impl PartialEq for FieldElement {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldElement, FieldElementConst};
    use proptest::{prop_assert, prop_assert_eq, proptest};

    #[test]
    fn zero_one_and_minus_one() {
        let mut minus_one = FieldElement::ONE;
        minus_one.negate_in_place(1);
        assert!(FieldElement::ZERO.is_zero() && !FieldElement::ONE.is_zero());
        assert!(FieldElement::ONE.is_one() && !FieldElement::ONE.is_minus_one());
        assert!(minus_one.is_minus_one() && !minus_one.is_one());
        proptest!(|(x: FieldElement)| {
            let mut difference = x;
            difference.sub_in_place(&FieldElement::ONE);
            prop_assert_eq!(x.is_one(), difference.normalizes_to_zero());
            let mut sum = x;
            sum.add_in_place(&FieldElement::ONE);
            prop_assert_eq!(x.is_minus_one(), sum.normalizes_to_zero());
            prop_assert_eq!(x.is_zero(), x.normalizes_to_zero());
        })
    }

    #[test]
    fn storage_round_trip() {
        proptest!(|(x: FieldElement)| {
             prop_assert_eq!(x.to_storage().to_field_elem(), x);
        })
    }

    #[test]
    fn to_bytes_round_trip() {
        proptest!(|(x: FieldElement)| {
            let bytes: [u8; 32] = x.to_bytes().into();
            prop_assert_eq!(
                FieldElement::from_bytes(&bytes),
                Some(x)
            )
        });
    }

    #[test]
    fn from_bytes_round_trip() {
        proptest!(|(bytes: [u8; 32])| {
            prop_assert_eq!(
                &*FieldElement::from_bytes(&bytes).unwrap().to_bytes(),
                bytes
            )
        })
    }

    #[test]
    fn test_mul() {
        proptest!(|(x: FieldElement, y: FieldElement, z: FieldElement)| {
            let mut a = x;
            let mut b = y;
            a.mul_in_place(&y);
            b.mul_in_place(&x);
            prop_assert_eq!(a, b);

            a = x;
            b = y;
            a.mul_in_place(&y);
            a.mul_in_place(&z);
            b.mul_in_place(&z);
            b.mul_in_place(&x);
            prop_assert_eq!(a, b);

            a = x;
            a.mul_in_place(&FieldElement::ONE);
            prop_assert_eq!(a, x);

            a.mul_in_place(&FieldElement::ZERO);
            prop_assert_eq!(a, FieldElement::ZERO);

            a = y;
            a.add_in_place(&z);
            a.mul_in_place(&x);

            b = x;
            let mut c = x;
            b.mul_in_place(&y);
            c.mul_in_place(&z);
            b.add_in_place(&c);
            prop_assert_eq!(a, b);
        });
    }

    #[test]
    fn test_mul_const() {
        proptest!(|(x: FieldElementConst, y: FieldElementConst, z: FieldElementConst)| {
            prop_assert_eq!(x.mul(&y), y.mul(&x));
            prop_assert_eq!(x.mul(&y).mul(&z), x.mul(&y.mul(&z)));
            prop_assert_eq!(x.mul(&FieldElementConst::ONE), x);
            prop_assert_eq!(x.mul(&FieldElementConst::ZERO), FieldElementConst::ZERO);

            prop_assert_eq!(x.mul(&y.add(&z)), x.mul(&y).add(&x.mul(&z)));
        });
    }

    #[test]
    fn test_invert() {
        proptest!(|(x: FieldElement)| {
            let mut a = x;
            a.invert_in_place();
            a.invert_in_place();
            prop_assert_eq!(a, x);

            a.invert_in_place();
            a.mul_in_place(&x);
            if x.normalizes_to_zero() {
                prop_assert_eq!(a, FieldElement::ZERO);
            } else {
                prop_assert_eq!(a, FieldElement::ONE);
            }
        })
    }

    #[test]
    fn test_invert_const() {
        proptest!(|(x: FieldElementConst)| {
            prop_assert_eq!(x.invert().invert(), x);

            if x.normalizes_to_zero() {
                prop_assert_eq!(x.invert().mul(&x), FieldElementConst::ZERO);
            } else {
                prop_assert_eq!(x.invert().mul(&x), FieldElementConst::ONE);
            }
        })
    }

    #[test]
    fn test_add() {
        proptest!(|(x: FieldElement, y: FieldElement, z: FieldElement)| {
            let mut a = x;
            let mut b = y;
            a.add_in_place(&y);
            b.add_in_place(&x);
            prop_assert_eq!(a, b);

            a = x;
            a.add_in_place(&FieldElement::ZERO);
            prop_assert_eq!(a, x);

            b = y;
            a.add_in_place(&y);
            a.add_in_place(&z);
            b.add_in_place(&z);
            b.add_in_place(&x);
            prop_assert_eq!(a, b);

            a = x;
            a.negate_in_place(1);
            a.add_in_place(&x);
            prop_assert_eq!(a, FieldElement::ZERO);

            a = x;
            a.sub_in_place(&x);
            prop_assert_eq!(a, FieldElement::ZERO);
        });
    }

    #[test]
    fn test_add_const() {
        proptest!(|(x: FieldElementConst, y: FieldElementConst, z: FieldElementConst)| {
            prop_assert_eq!(x.add(&y), y.add(&x));
            prop_assert_eq!(x.add(&FieldElementConst::ZERO), x);
            prop_assert_eq!(x.add(&y).add(&z), x.add(&y.add(&z)));
            prop_assert_eq!(x.add(&x.negate(1)), FieldElementConst::ZERO);
        });
    }

    #[test]
    fn test_square() {
        proptest!(|(x: FieldElement)| {
            let mut x_neg = x;
            x_neg.negate_in_place(1);

            let mut a = x;
            let mut b = x;
            a.square_in_place();
            b.mul_in_place(&x);
            prop_assert_eq!(a, b);

            a = x;
            a.square_in_place();
            a.sqrt_in_place();

            prop_assert!(a == x || a == x_neg);

            a = x;
            a.sqrt_in_place();
            a.square_in_place();

            prop_assert!(a == x || a == x_neg)
        });
    }

    #[test]
    fn test_square_const() {
        proptest!(|(x: FieldElementConst)| {
            prop_assert_eq!(x.square(), x.mul(&x));
        })
    }
}
