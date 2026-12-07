use crate::k256::{elliptic_curve::subtle::Choice, CompressedPoint, EncodedPoint, FieldBytes};
use crate::secp256k1::field::{FieldElement, FieldElementConst};
use crate::secp256k1::hooks::Secp256k1Hooks;

use super::{jacobian::JacobianConst, AffineStorage, Jacobian};

#[derive(Debug, Clone, Copy)]
pub(crate) struct AffineConst {
    pub(crate) x: FieldElementConst,
    pub(crate) y: FieldElementConst,
    pub(crate) infinity: bool,
}

impl AffineConst {
    pub(crate) const INFINITY: Self = Self {
        x: FieldElementConst::ZERO,
        y: FieldElementConst::ZERO,
        infinity: true,
    };

    pub(crate) const GENERATOR: Self = Self {
        x: FieldElementConst::from_bytes_unchecked(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]),
        y: FieldElementConst::from_bytes_unchecked(&[
            0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11,
            0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f,
            0xfb, 0x10, 0xd4, 0xb8,
        ]),
        infinity: false,
    };

    #[cfg(debug_assertions)]
    // TODO: Investigate the correct approach to avoid warning here
    #[allow(dead_code)]
    const X_MAGNITUDE_MAX: u32 = 4;
    #[cfg(debug_assertions)]
    // TODO: Investigate the correct approach to avoid warning here
    #[allow(dead_code)]
    const Y_MAGNITUDE_MAX: u32 = 4;

    #[inline(always)]
    pub(crate) const fn assert_verify(&self) {
        #[cfg(all(debug_assertions, not(bigint_delegation)))]
        {
            debug_assert!(self.x.0.magnitude <= Self::X_MAGNITUDE_MAX);
            debug_assert!(self.y.0.magnitude <= Self::Y_MAGNITUDE_MAX);
        }
    }

    pub(crate) const fn is_infinity(&self) -> bool {
        self.infinity || (self.x.is_zero() && self.y.is_zero())
    }

    #[allow(unused_mut)]
    pub(crate) const fn to_storage(mut self) -> AffineStorage {
        debug_assert!(!self.is_infinity());

        AffineStorage {
            x: self.x.normalize().to_storage(),
            y: self.y.normalize().to_storage(),
        }
    }

    pub(crate) const fn to_jacobian(self) -> JacobianConst {
        if self.is_infinity() {
            return JacobianConst::INFINITY;
        }
        JacobianConst {
            x: self.x,
            y: self.y,
            z: FieldElementConst::ONE,
        }
    }
}

#[cfg(test)]
impl PartialEq for AffineConst {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y && self.infinity == other.infinity
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Affine {
    pub(crate) x: FieldElement,
    pub(crate) y: FieldElement,
    pub(crate) infinity: bool,
}

impl Affine {
    pub(crate) const DEFAULT: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ZERO,
        infinity: false,
    };

    pub(crate) const INFINITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ZERO,
        infinity: true,
    };

    #[cfg(test)]
    pub(crate) const GENERATOR: Self = Self {
        x: FieldElement::from_bytes_unchecked(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]),
        y: FieldElement::from_bytes_unchecked(&[
            0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11,
            0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f,
            0xfb, 0x10, 0xd4, 0xb8,
        ]),
        infinity: false,
    };

    #[cfg(all(debug_assertions, not(secp256k1_weak_field)))]
    const X_MAGNITUDE_MAX: u32 = 4;
    #[cfg(all(debug_assertions, not(secp256k1_weak_field)))]
    const Y_MAGNITUDE_MAX: u32 = 4;

    #[inline(always)]
    pub(crate) const fn assert_verify(&self) {
        #[cfg(all(debug_assertions, not(secp256k1_weak_field)))]
        {
            debug_assert!(self.x.0.magnitude <= Self::X_MAGNITUDE_MAX);
            debug_assert!(self.y.0.magnitude <= Self::Y_MAGNITUDE_MAX);
        }
    }

    pub fn is_infinity(&self) -> bool {
        self.infinity || (self.x.is_zero() && self.y.is_zero())
    }

    /// Parse canonical finite coordinates and validate the curve equation.
    // Its only caller, `verify_prehash_with_hooks`, needs the static context
    #[cfg(feature = "secp256k1-static-context")]
    pub(crate) fn from_coordinates(bytes: &[u8; 64]) -> Option<Self> {
        let x = FieldElement::from_bytes(bytes[..32].try_into().unwrap())?;
        let y = FieldElement::from_bytes(bytes[32..].try_into().unwrap())?;
        let mut yy = y;
        yy.square_in_place();
        let mut xxx = x;
        xxx.square_in_place();
        xxx.mul_in_place(&x);
        xxx.add_int_in_place(7);
        yy.sub_in_place(&xxx);
        if !yy.normalizes_to_zero() {
            return None;
        }
        Some(Self {
            x,
            y,
            infinity: false,
        })
    }

    pub fn decompress(x_bytes: &FieldBytes, y_is_odd: bool) -> Option<Self> {
        Self::decompress_with_hooks(
            x_bytes,
            y_is_odd,
            &mut crate::secp256k1::hooks::DefaultSecp256k1Hooks,
        )
    }

    #[cfg(all(test, feature = "secp256k1-static-context"))]
    pub(crate) fn set_xo_for_tests(&mut self, x: &FieldElement, y_is_odd: bool) -> bool {
        self.set_xo(x, y_is_odd)
    }

    #[cfg(test)]
    fn set_xo(&mut self, x: &FieldElement, y_is_odd: bool) -> bool {
        self.set_xo_with_hooks(
            x,
            y_is_odd,
            &mut crate::secp256k1::hooks::DefaultSecp256k1Hooks,
        )
    }

    pub fn decompress_with_hooks<H: Secp256k1Hooks>(
        x_bytes: &FieldBytes,
        y_is_odd: bool,
        hooks: &mut H,
    ) -> Option<Self> {
        #[allow(deprecated)]
        let len = x_bytes.len();
        debug_assert!(len == 32);

        #[allow(deprecated)]
        x_bytes.as_slice().try_into().ok().and_then(|x| {
            let x = FieldElement::from_bytes(x)?;
            let mut ret = Affine::DEFAULT;
            if ret.set_xo_with_hooks(&x, y_is_odd, hooks) {
                Some(ret)
            } else {
                None
            }
        })
    }

    /// The point of the curve with the coordinate `x` and the `y` of the given parity, if any
    pub fn lift_x_with_hooks<H: Secp256k1Hooks>(
        x: &FieldElement,
        y_is_odd: bool,
        hooks: &mut H,
    ) -> Option<Self> {
        let mut ret = Affine::DEFAULT;
        ret.set_xo_with_hooks(x, y_is_odd, hooks).then_some(ret)
    }

    /// The coordinates `x` and `y` as big-endian bytes, of a point that is not the point at
    /// infinity
    pub fn write_coordinates(&self, x: &mut [u8; 32], y: &mut [u8; 32]) {
        debug_assert!(!self.infinity);
        self.x.write_bytes(x);
        self.y.write_bytes(y);
    }

    fn set_xo_with_hooks<H: Secp256k1Hooks>(
        &mut self,
        x: &FieldElement,
        y_is_odd: bool,
        hooks: &mut H,
    ) -> bool {
        self.y = *x;
        self.y.square_in_place();
        self.y *= x;
        self.y += 7;

        let ret = hooks.fe_sqrt_and_assign(&mut self.y);
        self.y.normalize_in_place();

        if self.y.is_odd() != y_is_odd {
            self.y.negate_in_place(1);
            // back to magnitude 1 (a negation gives 2): the affine recovery takes the point as
            // a table entry of magnitude 1 and negates it again
            #[cfg(not(secp256k1_weak_field))]
            self.y.normalize_weak_in_place();
        }

        self.x = *x;
        self.infinity = false;

        ret
    }

    pub fn normalize_in_place(&mut self) {
        self.x.normalize_in_place();
        self.y.normalize_in_place();
    }

    pub(crate) fn set_gej_zinv(&mut self, a: &Jacobian, z: &FieldElement) {
        a.assert_verify();

        if a.is_infinity() {
            *self = Self::INFINITY;
        } else {
            self.set_ge_zinv(
                &Affine {
                    x: a.x,
                    y: a.y,
                    infinity: false,
                },
                z,
            );
        }
    }

    pub(crate) fn set_ge_zinv(&mut self, a: &Affine, z: &FieldElement) {
        a.assert_verify();

        let mut z2 = *z;
        z2.square_in_place();

        let mut z3 = z2;
        z3 *= z;

        self.x = a.x;
        self.x *= z2;

        self.y = a.y;
        self.y *= z3;

        self.infinity = a.infinity;
    }

    pub fn to_jacobian(self) -> Jacobian {
        if self.is_infinity() {
            return Jacobian::INFINITY;
        }
        Jacobian {
            x: self.x,
            y: self.y,
            z: FieldElement::ONE,
        }
    }

    pub fn to_encoded_point(self, compress: bool) -> EncodedPoint {
        use crate::k256::elliptic_curve::subtle::ConditionallySelectable;

        EncodedPoint::conditional_select(
            &EncodedPoint::from_affine_coordinates(
                &self.x.to_bytes(),
                &self.y.to_bytes(),
                compress,
            ),
            &EncodedPoint::identity(),
            Choice::from(self.is_infinity() as u8),
        )
    }

    pub fn to_bytes(self) -> CompressedPoint {
        let encoded = self.to_encoded_point(true);
        let mut result = CompressedPoint::default();
        result[..encoded.len()].copy_from_slice(encoded.as_bytes());
        result
    }
}

#[cfg(test)]
impl PartialEq for Affine {
    fn eq(&self, other: &Self) -> bool {
        self.x == other.x && self.y == other.y && self.infinity == other.infinity
    }
}

#[cfg(test)]
impl proptest::arbitrary::Arbitrary for Affine {
    type Parameters = ();

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        use proptest::prelude::{any, Strategy};

        any::<FieldElement>().prop_map(|x| {
            let mut ret = Affine::DEFAULT;
            ret.set_xo(&x, true);

            ret
        })
    }

    type Strategy = proptest::arbitrary::Mapped<FieldElement, Self>;
}

#[cfg(test)]
mod tests {
    use super::Affine;

    use proptest::{prop_assert_eq, proptest};

    #[test]
    fn test_set_xo() {
        let g = Affine::GENERATOR;
        let x = g.x;
        let y_is_odd = false;
        let mut a = Affine::DEFAULT;
        a.set_xo(&x, y_is_odd);
        assert_eq!(a, g);
    }

    #[test]
    fn jacobian_round_trip() {
        proptest!(|(x: Affine)| {
            prop_assert_eq!(x.to_jacobian().to_affine(), x);
        });
    }
}
