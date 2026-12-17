//! GLV scalar multiplication in affine coordinates, for short Weierstrass curves with `a = 0`
//! (bn254 and bls12-381 G1) and a cheap field division: a [`Divider`] that takes the quotient
//! as a hint and checks it with one multiplication.
//!
//! An affine addition or doubling is its slope `λ` (a division), then `x3 = λ² - x1 - x2` and
//! `y3 = λ (x1 - x3) - y1`: one squaring and one multiplication besides the division, where the
//! Jacobian formulas take 7 multiplications for a doubling and 11 to 16 for an addition. The
//! scalar is split by the endomorphism in two halves of 128 bits (as in
//! `glv_decomposition`), each in a windowed non-adjacent form over the odd multiples of `P`,
//! whose images under the endomorphism cost a multiplication each.
//!
//! A doubling followed by an addition, `2 r + p`, is computed as `(r + p) + r` without the `y`
//! of the intermediate point: with `λ1` the slope of `r + p` and `x_t` the `x` of that sum, the
//! slope of the second addition is `-(λ1 + 2 y_r / (x_t - x_r))`. That is two divisions, two
//! squarings and one multiplication.
//!
//! All the formulas are complete here: the inputs of the precompiles are chosen by their
//! callers. Every division has its denominator tested, and a zero sends the step to the case it
//! stands for (a doubling, or the point at infinity).

use core::mem::MaybeUninit;

use ark_ec::{
    scalar_mul::glv::GLVConfig,
    short_weierstrass::{Affine, SWCurveConfig},
};
use ark_ff::{Field, PrimeField, Zero};

use crate::extension_tower::{fp_init, fp_tmp, CopyAssign};
use crate::glv_decomposition::{glv_halves, GLVConfigNoAllocator};

/// A field division
pub trait Divider<F> {
    /// `fraction[0] / fraction[1]` into `quotient`, for a non-zero denominator. The numerator
    /// and the denominator are adjacent in memory, so that an oracle reads them as one operand.
    /// The fraction is scratch space of the divider (e.g. for the check of a hinted quotient):
    /// its value is unspecified afterwards.
    fn divide<'a>(&mut self, fraction: &mut [F; 2], quotient: &'a mut MaybeUninit<F>) -> &'a mut F;
}

/// The check of a division from a hint, on the field's own product (the lazy reduction of a
/// base field where the build has it), for a [`Divider`] outside this crate
pub trait QuotientCheck: Sized {
    /// Whether `self * fraction[1] = fraction[0]`. A non-zero denominator has one such element,
    /// the quotient. The denominator is overwritten.
    fn is_quotient_of(&self, fraction: &mut [Self; 2]) -> bool;
}

impl<F: Field + CopyAssign> QuotientCheck for F {
    #[inline(always)]
    fn is_quotient_of(&self, fraction: &mut [Self; 2]) -> bool {
        let [numerator, denominator] = fraction;
        denominator.mul_assign_inline(self);
        *denominator == *numerator
    }
}

/// Divides by the inverse that the field computes
pub struct InvertingDivider;

impl<F: Field> Divider<F> for InvertingDivider {
    fn divide<'a>(&mut self, fraction: &mut [F; 2], quotient: &'a mut MaybeUninit<F>) -> &'a mut F {
        let inverse = fraction[1].inverse().expect("the denominator is not zero");
        quotient.write(fraction[0] * inverse)
    }
}

/// A numerator and a denominator, adjacent as [`Divider::divide`] takes them
struct Fraction<F>([MaybeUninit<F>; 2]);

impl<F: CopyAssign> Fraction<F> {
    #[inline(always)]
    fn uninit() -> Self {
        Self([const { MaybeUninit::uninit() }; 2])
    }

    /// Initializes the fraction with copies of a numerator and a denominator, to be changed
    /// in place
    #[inline(always)]
    fn set(&mut self, numerator: &F, denominator: &F) -> (&mut F, &mut F) {
        let [n, d] = &mut self.0;
        (fp_init(n, numerator), fp_init(d, denominator))
    }

    /// The quotient into `quotient`. The parts are to be set again before the next division:
    /// the divider may overwrite them.
    ///
    /// # Safety
    /// Both parts must be initialized, and the denominator must not be zero.
    #[inline(always)]
    unsafe fn divide<'a, D: Divider<F>>(
        &mut self,
        quotient: &'a mut MaybeUninit<F>,
        divider: &mut D,
    ) -> &'a mut F {
        // SAFETY: `MaybeUninit<T>` has the layout of `T`, and the parts are initialized
        let fraction = unsafe { &mut *(&mut self.0 as *mut [MaybeUninit<F>; 2]).cast() };
        divider.divide(fraction, quotient)
    }
}

/// An affine point that operations update in place
struct Point<F> {
    x: F,
    y: F,
    infinity: bool,
}

/// A point to add: its coordinates, and whether it is to be negated first
#[derive(Clone, Copy)]
struct Addend<'a, F> {
    x: &'a F,
    y: &'a F,
    negate: bool,
}

impl<F: Field + CopyAssign> Point<F> {
    #[inline(always)]
    fn init_infinity(slot: &mut MaybeUninit<Self>) -> &mut Self {
        // SAFETY: all fields are written before the value is used
        unsafe {
            let p = slot.as_mut_ptr();
            F::init_copy(&raw mut (*p).x, &F::ZERO);
            F::init_copy(&raw mut (*p).y, &F::ZERO);
            (&raw mut (*p).infinity).write(true);
            slot.assume_init_mut()
        }
    }

    #[inline(always)]
    fn set(&mut self, p: Addend<F>) {
        self.x.copy_assign(p.x);
        self.y.copy_assign(p.y);
        if p.negate {
            self.y.neg_in_place_inline();
        }
        self.infinity = false;
    }

    /// The rest of an addition of a point with the coordinate `x2` (a doubling if `None`),
    /// given the slope: `x3 = slope² - x1 - x2`, `y3 = slope (x1 - x3) - y1`
    #[inline(always)]
    fn apply_slope(&mut self, slope: &F, x2: Option<&F>) {
        fp_tmp!(x3 = slope);
        x3.mul_assign_inline(slope);
        x3.sub_assign_inline(&self.x);
        x3.sub_assign_inline(x2.unwrap_or(&self.x));

        self.x.sub_assign_inline(&*x3);
        self.x.mul_assign_inline(slope);
        self.x.sub_assign_inline(&self.y);
        self.y.copy_assign(&self.x);
        self.x.copy_assign(x3);
    }

    /// `self = 2 self`
    #[cfg_attr(earthbender_carry_ops, inline(never))]
    fn double<D: Divider<F>>(&mut self, divider: &mut D) {
        self.double_step(divider);
    }

    #[cfg_attr(earthbender_carry_ops, inline(always))]
    fn double_step<D: Divider<F>>(&mut self, divider: &mut D) {
        if self.infinity {
            return;
        }
        // the slope is 3 x² / 2 y
        let mut fraction = Fraction::uninit();
        let (numerator, denominator) = fraction.set(&self.x, &self.y);
        numerator.mul_assign_inline(&self.x);
        fp_tmp!(square = &*numerator);
        numerator.double_in_place_inline();
        numerator.add_assign_inline(&*square);
        denominator.double_in_place_inline();
        if denominator.is_zero() {
            // a point of order 2
            self.infinity = true;
            return;
        }
        let mut slope = MaybeUninit::uninit();
        // SAFETY: both parts were set, and the denominator is not zero
        let slope = unsafe { fraction.divide(&mut slope, divider) };
        self.apply_slope(slope, None);
    }

    /// The slope of `self + p` in `fraction`. Returns whether the denominator is not zero,
    /// i.e. whether `p` is neither `self` nor `-self`, and otherwise whether it is `self`.
    #[inline(always)]
    fn slope_of_sum(&self, fraction: &mut Fraction<F>, p: Addend<F>) -> (bool, bool) {
        let (numerator, denominator) = if p.negate {
            // (-y - y_r) / (x - x_r) = (y + y_r) / (x_r - x)
            let (numerator, denominator) = fraction.set(p.y, &self.x);
            numerator.add_assign_inline(&self.y);
            denominator.sub_assign_inline(p.x);
            (numerator, denominator)
        } else {
            let (numerator, denominator) = fraction.set(p.y, p.x);
            numerator.sub_assign_inline(&self.y);
            denominator.sub_assign_inline(&self.x);
            (numerator, denominator)
        };
        if denominator.is_zero() {
            (false, numerator.is_zero())
        } else {
            (true, false)
        }
    }

    /// `self = self + p`
    #[cfg_attr(earthbender_carry_ops, inline(never))]
    fn add<D: Divider<F>>(&mut self, p: Addend<F>, divider: &mut D) {
        self.add_step(p, divider);
    }

    #[cfg_attr(earthbender_carry_ops, inline(always))]
    fn add_step<D: Divider<F>>(&mut self, p: Addend<F>, divider: &mut D) {
        if self.infinity {
            self.set(p);
            return;
        }
        let mut fraction = Fraction::uninit();
        let (distinct, same) = self.slope_of_sum(&mut fraction, p);
        if !distinct {
            if same {
                self.double(divider);
            } else {
                self.infinity = true;
            }
            return;
        }
        let mut slope = MaybeUninit::uninit();
        // SAFETY: both parts were set, and the denominator is not zero
        let slope = unsafe { fraction.divide(&mut slope, divider) };
        self.apply_slope(slope, Some(p.x));
    }

    /// `self = 2 self + p`: `(self + p) + self` without the `y` coordinate of `self + p` (see
    /// the module documentation). The cases it does not cover (`p` is `self` or `-self`, or
    /// `self + p` is `self` or `-self`) are a doubling and an addition.
    #[cfg_attr(earthbender_carry_ops, inline(never))]
    fn double_and_add<D: Divider<F>>(&mut self, p: Addend<F>, divider: &mut D) {
        self.double_and_add_step(p, divider);
    }

    #[cfg_attr(earthbender_carry_ops, inline(always))]
    fn double_and_add_step<D: Divider<F>>(&mut self, p: Addend<F>, divider: &mut D) {
        if self.infinity {
            self.set(p);
            return;
        }
        let mut fraction = Fraction::uninit();
        let (distinct, _) = self.slope_of_sum(&mut fraction, p);
        if !distinct {
            self.double(divider);
            self.add(p, divider);
            return;
        }
        let mut slope = MaybeUninit::uninit();
        // SAFETY: both parts were set, and the denominator is not zero
        let slope = unsafe { fraction.divide(&mut slope, divider) };

        // x_t = slope² - x_r - x, the coordinate of self + p
        fp_tmp!(x_t = &*slope);
        x_t.mul_assign_inline(&*slope);
        x_t.sub_assign_inline(&self.x);
        x_t.sub_assign_inline(p.x);

        // the slope of (self + p) + self is -(slope + 2 y_r / (x_t - x_r))
        let (numerator, denominator) = fraction.set(&self.y, x_t);
        numerator.double_in_place_inline();
        denominator.sub_assign_inline(&self.x);
        if denominator.is_zero() {
            self.double(divider);
            self.add(p, divider);
            return;
        }
        let mut negated_slope = MaybeUninit::uninit();
        // SAFETY: both parts were set, and the denominator is not zero
        let negated_slope = unsafe { fraction.divide(&mut negated_slope, divider) };
        negated_slope.add_assign_inline(&*slope);

        // x3 = slope_2² - x_r - x_t, y3 = slope_2 (x_r - x3) - y_r = -slope_2 (x3 - x_r) - y_r
        fp_tmp!(x3 = &*negated_slope);
        x3.mul_assign_inline(&*negated_slope);
        x3.sub_assign_inline(&self.x);
        x3.sub_assign_inline(&*x_t);

        x_t.copy_assign(x3);
        x_t.sub_assign_inline(&self.x);
        x_t.mul_assign_inline(&*negated_slope);
        x_t.sub_assign_inline(&self.y);
        self.y.copy_assign(x_t);
        self.x.copy_assign(x3);
    }
}

/// Width of the windows of the non-adjacent forms of the halves of the scalar: with the 128
/// bits of a half, `2 * 128 / (w + 1)` additions in the loop and `2^(w - 2)` group operations
/// for the table are the fewest at `w = 5`
const WINDOW: usize = 5;
/// Odd multiples in the table: `1, 3, ..., 2^(WINDOW - 1) - 1`
const TABLE_SIZE: usize = 1 << (WINDOW - 2);
/// Digits of the non-adjacent form of a half: it is below `2^128`, and a carry can take one
/// more
const DIGITS: usize = 129;

/// The non-adjacent form of `k` with the window `W`: digits from the lowest, zero or odd with a
/// magnitude below `2^(W - 1)`, with at least `W - 1` zeros after a non-zero one, into
/// `digits`, which must be zeros. `k` must be below `2^(N - 1)`: the last digit is for the
/// carry. Returns the position after the highest non-zero one.
fn wnaf<const N: usize, const W: usize>(digits: &mut [i8; N], k: u128) -> usize {
    const { assert!(N <= DIGITS && 2 <= W && W <= 8) };
    debug_assert!(N == DIGITS || k >> (N - 1) == 0);
    // as 32-bit words, with zeros above: a bit test is one shift on a 32-bit target, and a
    // window is read from a pair of words
    let mut words = [0u32; 6];
    for (i, word) in words.iter_mut().take(4).enumerate() {
        *word = (k >> (32 * i)) as u32;
    }
    let mut len = 0;
    let mut carry = 0u32;
    let mut bit = 0;
    while bit < N {
        if (words[bit >> 5] >> (bit & 31)) & 1 == carry {
            bit += 1;
            continue;
        }
        let pair = words[bit >> 5] as u64 | ((words[(bit >> 5) + 1] as u64) << 32);
        let window = ((pair >> (bit & 31)) as u32 & ((1 << W) - 1)) + carry;
        carry = window >> (W - 1);
        digits[bit] = (window as i32 - ((carry as i32) << W)) as i8;
        len = bit + 1;
        bit += W;
    }
    debug_assert_eq!(carry, 0);
    len
}

/// The odd multiples `1, 3, ...` of a point `P`, and the `x` coordinates of their images under
/// the endomorphism (`φ(x, y) = (β x, y)`)
struct Table<F, const SIZE: usize> {
    multiples: [Point<F>; SIZE],
    images: [F; SIZE],
}

impl<F: Field + CopyAssign, const SIZE: usize> Table<F, SIZE> {
    /// Initializes `slot` with the table of `(x, y)`, which is not the point at infinity
    fn init<'a, D: Divider<F>>(
        slot: &'a mut MaybeUninit<Self>,
        x: &F,
        y: &F,
        beta: &F,
        divider: &mut D,
    ) -> &'a Self {
        let this = slot.as_mut_ptr();
        let p = Addend {
            x,
            y,
            negate: false,
        };
        let mut doubled = MaybeUninit::uninit();
        let doubled = Point::init_infinity(&mut doubled);
        doubled.set(p);
        doubled.double(divider);
        // SAFETY: the places of the multiples and of the images are inside the table, written
        // one after another before they are read, and all of them before the table is
        let mut previous: &Point<F> = unsafe {
            let first = Point::init_infinity(&mut *(&raw mut (*this).multiples[0]).cast());
            first.set(p);
            first
        };
        for i in 0..SIZE {
            if i > 0 {
                // SAFETY: as above
                let multiple =
                    unsafe { Point::init_infinity(&mut *(&raw mut (*this).multiples[i]).cast()) };
                if !previous.infinity {
                    multiple.set(Addend {
                        x: &previous.x,
                        y: &previous.y,
                        negate: false,
                    });
                }
                if !doubled.infinity {
                    multiple.add(
                        Addend {
                            x: &doubled.x,
                            y: &doubled.y,
                            negate: false,
                        },
                        divider,
                    );
                }
                previous = multiple;
            }
            // SAFETY: as above
            let image = unsafe { fp_init(&mut *(&raw mut (*this).images[i]).cast(), beta) };
            image.mul_assign_inline(&previous.x);
        }
        // SAFETY: all the multiples and the images were written
        unsafe { slot.assume_init_ref() }
    }

    /// The point of a non-zero digit, or its image under the endomorphism, negated if `negate`
    /// (the sign of the half of the scalar); `None` for the point at infinity
    #[inline(always)]
    fn addend(&self, digit: i8, image: bool, negate: bool) -> Option<Addend<'_, F>> {
        debug_assert!(digit & 1 == 1);
        let index = (digit.unsigned_abs() as usize - 1) / 2;
        let multiple = &self.multiples[index];
        (!multiple.infinity).then_some(Addend {
            x: if image {
                &self.images[index]
            } else {
                &multiple.x
            },
            y: &multiple.y,
            negate: negate ^ (digit < 0),
        })
    }
}

/// `k p` with the divisions of `divider`
pub(crate) fn glv_mul_affine<C, D>(p: &Affine<C>, k: C::ScalarField, divider: &mut D) -> Affine<C>
where
    C: SWCurveConfig + GLVConfig + GLVConfigNoAllocator,
    C::BaseField: CopyAssign,
    D: Divider<C::BaseField>,
{
    debug_assert!(C::COEFF_A.is_zero());
    if p.infinity {
        return *p;
    }
    let Some(((positive_1, k1), (positive_2, k2))) = glv_halves::<C>(k) else {
        // the decomposition keeps both halves below 2^128 for the supported curves; the
        // Jacobian double-and-add is the fallback should one not fit
        use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
        return p.into_group().mul_bigint(k.into_bigint()).into_affine();
    };
    let mut digits_1 = [0i8; DIGITS];
    let mut digits_2 = [0i8; DIGITS];
    let len =
        wnaf::<DIGITS, WINDOW>(&mut digits_1, k1).max(wnaf::<DIGITS, WINDOW>(&mut digits_2, k2));
    if len == 0 {
        return Affine::identity();
    }

    let mut table = MaybeUninit::uninit();
    let table = Table::<_, TABLE_SIZE>::init(&mut table, &p.x, &p.y, &C::ENDO_COEFFS[0], divider);

    let mut slot = MaybeUninit::uninit();
    let r = Point::init_infinity(&mut slot);
    for i in (0..len).rev() {
        // zero digits are the most of them
        let first = match digits_1[i] {
            0 => None,
            digit => table.addend(digit, false, !positive_1),
        };
        let second = match digits_2[i] {
            0 => None,
            digit => table.addend(digit, true, !positive_2),
        };
        // the first addition after a doubling goes together with it
        match (first, second) {
            (None, None) => r.double(divider),
            (Some(addend), None) | (None, Some(addend)) => r.double_and_add(addend, divider),
            (Some(first), Some(second)) => {
                r.double_and_add(first, divider);
                r.add(second, divider);
            }
        }
    }

    if r.infinity {
        Affine::identity()
    } else {
        Affine::new_unchecked(r.x, r.y)
    }
}

/// `k p + l q` with the divisions of `divider`: the doublings are shared between the two
/// multiplications
pub(crate) fn glv_mul_two_affine<C, D>(
    p: &Affine<C>,
    k: C::ScalarField,
    q: &Affine<C>,
    l: C::ScalarField,
    divider: &mut D,
) -> Affine<C>
where
    C: SWCurveConfig + GLVConfig + GLVConfigNoAllocator,
    C::BaseField: CopyAssign,
    D: Divider<C::BaseField>,
{
    debug_assert!(C::COEFF_A.is_zero());
    if p.infinity {
        return glv_mul_affine(q, l, divider);
    }
    if q.infinity {
        return glv_mul_affine(p, k, divider);
    }
    let (Some(halves_p), Some(halves_q)) = (glv_halves::<C>(k), glv_halves::<C>(l)) else {
        // see `glv_mul_affine`
        use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
        let sum =
            p.into_group().mul_bigint(k.into_bigint()) + q.into_group().mul_bigint(l.into_bigint());
        return sum.into_affine();
    };
    let mut digits = [[0i8; DIGITS]; 4];
    let [digits_p1, digits_p2, digits_q1, digits_q2] = &mut digits;
    let wnaf = wnaf::<DIGITS, WINDOW>;
    let len = wnaf(digits_p1, halves_p.0 .1)
        .max(wnaf(digits_p2, halves_p.1 .1))
        .max(wnaf(digits_q1, halves_q.0 .1))
        .max(wnaf(digits_q2, halves_q.1 .1));
    if len == 0 {
        return Affine::identity();
    }
    let beta = &C::ENDO_COEFFS[0];
    let mut table_p = MaybeUninit::uninit();
    let table_p = Table::<_, TABLE_SIZE>::init(&mut table_p, &p.x, &p.y, beta, divider);
    let mut table_q = MaybeUninit::uninit();
    let table_q = Table::<_, TABLE_SIZE>::init(&mut table_q, &q.x, &q.y, beta, divider);

    let mut slot = MaybeUninit::uninit();
    let r = Point::init_infinity(&mut slot);
    for i in (0..len).rev() {
        // the first addition after a doubling goes together with it
        let mut doubled = false;
        let streams = [
            (table_p, digits_p1[i], false, !halves_p.0 .0),
            (table_p, digits_p2[i], true, !halves_p.1 .0),
            (table_q, digits_q1[i], false, !halves_q.0 .0),
            (table_q, digits_q2[i], true, !halves_q.1 .0),
        ];
        for (table, digit, image, negate) in streams {
            if digit == 0 {
                continue;
            }
            let Some(addend) = table.addend(digit, image, negate) else {
                continue;
            };
            if doubled {
                r.add(addend, divider);
            } else {
                r.double_and_add(addend, divider);
                doubled = true;
            }
        }
        if !doubled {
            r.double(divider);
        }
    }

    if r.infinity {
        Affine::identity()
    } else {
        Affine::new_unchecked(r.x, r.y)
    }
}

/// The bits a coefficient of a [`MulWitness`] may have in absolute value. A short vector of the
/// lattice has coordinates of about a quarter of the bits of the group order (64 for the 254
/// and 255 bits of bn254 and bls12-381), and the lattice reduction of the host returns one
/// within a few bits of that, so the bound never rejects an honest witness; the digits of the
/// check cover all of its bits, so a coefficient within it is computed with as it is checked.
pub const WITNESS_COEFFICIENT_BITS: usize = 80;

/// Digits of the non-adjacent form of a witnessed coefficient: its bits, and one for a carry
#[cfg(any(feature = "hinted_operations", test))]
const WITNESS_DIGITS: usize = WITNESS_COEFFICIENT_BITS + 1;
/// Width of the windows of the non-adjacent forms of the witnessed coefficients. Their 64 bits
/// are half of those of a half of a scalar, over two tables: an entry of a table (an addition
/// and its image) costs more than the addition a wider window saves in the loop, most of
/// which go together with a doubling, so the narrower window is the cheaper one here.
#[cfg(any(feature = "hinted_operations", test))]
const WITNESS_WINDOW: usize = 4;
#[cfg(any(feature = "hinted_operations", test))]
const WITNESS_TABLE_SIZE: usize = 1 << (WITNESS_WINDOW - 2);

/// Each byte of a column holds a table index, the stream, and the sign.
/// The high marker keeps the first positive multiple of P distinct from zero.
/// Coefficients were checked to fit 80 bits, leaving room for the carry.
#[cfg(any(feature = "hinted_operations", test))]
#[inline(always)]
fn record_column(
    columns: &mut [u32; WITNESS_DIGITS],
    mut k: u128,
    stream: u32,
    negate: bool,
) -> usize {
    const { assert!(WITNESS_WINDOW == 4 && WITNESS_COEFFICIENT_BITS < 127) }
    let mut bit = 0;
    let mut len = 0;
    while k != 0 {
        if k & 1 == 0 {
            k >>= 1;
            bit += 1;
        } else {
            let low = k as u32 & 15;
            let negative = low >= 8;
            let magnitude = if negative { 16 - low } else { low };
            let sign = (negative ^ negate) as u32;
            let entry = 32 | sign << 4 | stream << 2 | magnitude >> 1;
            columns[bit] = (columns[bit] << 8) | entry;
            len = bit + 1;
            // low >= 8 selects low - 16, carrying one into the next window.
            k = (k >> 4) + u128::from(negative);
            bit += 4;
        }
    }
    len
}

/// The witness of a scalar multiplication `Q = k P` on a curve of prime order with the
/// endomorphism `φ` of eigenvalue `λ`: the product `(x, y)`, and coefficients `(a, b, c, d)`
/// with `(a + b λ) k = c + d λ` modulo the group order and `a + b λ` not zero. Then
/// `c P + d φ(P) - a Q - b φ(Q) = (a + b λ)(k P - Q)`, which is the point at infinity for the
/// product only: `check_mul_witness` computes that sum, of four scalars of a quarter of the
/// length of `k` over shared doublings, instead of `k P`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MulWitness<F> {
    pub x: F,
    pub y: F,
    pub coefficients: [i128; 4],
}

/// `k p` as `witness` has it, if the witness is right: `None` otherwise. `p` is a point of the
/// curve other than the point at infinity, and `k` is not zero.
///
/// The checks, for a curve whose points are a group of prime order `r` (cofactor 1, required
/// at compile time), so that `φ` multiplies every point by `λ`:
///
/// 1. `(x, y)` is a point `Q` of the curve, hence of the group.
/// 2. Every coefficient is within [`WITNESS_COEFFICIENT_BITS`] bits, the bits step 5 computes
///    with.
/// 3. `a + b λ` is not zero modulo `r`.
/// 4. `(a + b λ) k = c + d λ` modulo `r`.
/// 5. `c P + d φ(P) - a Q - b φ(Q)` is the point at infinity.
///
/// By 4 the sum of 5 is `(a + b λ)(k P - Q)`; by 3 and the prime order it is the point at
/// infinity only if `Q = k P`.
#[cfg(any(feature = "hinted_operations", test))]
pub(crate) fn check_mul_witness<C, D>(
    p: &Affine<C>,
    k: C::ScalarField,
    witness: &MulWitness<C::BaseField>,
    divider: &mut D,
) -> Option<Affine<C>>
where
    C: SWCurveConfig + GLVConfig,
    C::BaseField: CopyAssign,
    D: Divider<C::BaseField>,
{
    // on-curve is in-group only then, and `φ` is the multiplication by `λ` on that group only
    const { assert!(C::COFACTOR.len() == 1 && C::COFACTOR[0] == 1) };
    debug_assert!(C::COEFF_A.is_zero());
    debug_assert!(!p.infinity && !k.is_zero());

    // 1: y² = x³ + b
    fp_tmp!(lhs = &witness.y);
    lhs.mul_assign_inline(&witness.y);
    fp_tmp!(rhs = &witness.x);
    rhs.mul_assign_inline(&witness.x);
    rhs.mul_assign_inline(&witness.x);
    *rhs += &C::COEFF_B;
    if *lhs != *rhs {
        return None;
    }

    // 2
    let bound = 1i128 << WITNESS_COEFFICIENT_BITS;
    if witness
        .coefficients
        .iter()
        .any(|coefficient| !(-bound < *coefficient && *coefficient < bound))
    {
        return None;
    }

    // 3 and 4
    let scalar = |coefficient: i128| {
        let magnitude = C::ScalarField::from(coefficient.unsigned_abs());
        if coefficient < 0 {
            -magnitude
        } else {
            magnitude
        }
    };
    let [a, b, c, d] = witness.coefficients;
    let mut multiplier = scalar(b);
    multiplier *= &C::LAMBDA;
    multiplier += &scalar(a);
    if multiplier.is_zero() {
        return None;
    }
    let mut product = scalar(d);
    product *= &C::LAMBDA;
    product += &scalar(c);
    multiplier *= &k;
    if multiplier != product {
        return None;
    }

    // 5: the streams of `c`, `d` over the table of `P` and of `-a`, `-b` over that of `Q`
    let mut columns = [0u32; WITNESS_DIGITS];
    let mut len = 0;
    // Prepending in reverse order preserves the division advice sequence.
    for (stream, coefficient, negate) in [(3, b, b > 0), (2, a, a > 0), (1, d, d < 0), (0, c, c < 0)] {
        len = len.max(record_column(&mut columns, coefficient.unsigned_abs(), stream, negate));
    }
    let beta = &C::ENDO_COEFFS[0];
    let mut table_p = MaybeUninit::uninit();
    let table_p = Table::<_, WITNESS_TABLE_SIZE>::init(&mut table_p, &p.x, &p.y, beta, divider);
    let mut table_q = MaybeUninit::uninit();
    let table_q =
        Table::<_, WITNESS_TABLE_SIZE>::init(&mut table_q, &witness.x, &witness.y, beta, divider);

    let mut slot = MaybeUninit::uninit();
    let r = Point::init_infinity(&mut slot);
    for &column in columns[..len].iter().rev() {
        let mut active = column;
        let mut doubled = false;
        while active != 0 {
            let table = if active & 8 == 0 { table_p } else { table_q };
            let index = active as usize & 3;
            let point = &table.multiples[index];
            let addend = Addend {
                x: if active & 4 == 0 { &point.x } else { &table.images[index] },
                y: &point.y,
                negate: active & 16 != 0,
            };
            active >>= 8;
            if point.infinity {
                continue;
            }
            if doubled {
                r.add_step(addend, divider);
            } else {
                r.double_and_add_step(addend, divider);
                doubled = true;
            }
        }
        if !doubled {
            r.double_step(divider);
        }
    }

    r.infinity
        .then(|| Affine::new_unchecked(witness.x, witness.y))
}

/// `k p` for a small `k`, by double-and-add, with the divisions of `divider`
pub(crate) fn mul_u64_affine<C, D>(p: &Affine<C>, k: u64, divider: &mut D) -> Affine<C>
where
    C: SWCurveConfig,
    C::BaseField: CopyAssign,
    D: Divider<C::BaseField>,
{
    debug_assert!(C::COEFF_A.is_zero());
    if p.infinity || k == 0 {
        return Affine::identity();
    }
    let addend = Addend {
        x: &p.x,
        y: &p.y,
        negate: false,
    };
    let mut slot = MaybeUninit::uninit();
    let r = Point::init_infinity(&mut slot);
    for i in (0..64 - k.leading_zeros()).rev() {
        if (k >> i) & 1 == 1 {
            r.double_and_add(addend, divider);
        } else {
            r.double(divider);
        }
    }
    if r.infinity {
        Affine::identity()
    } else {
        Affine::new_unchecked(r.x, r.y)
    }
}

/// `a + b` with the division of `divider`
pub(crate) fn add_affine<C, D>(a: &Affine<C>, b: &Affine<C>, divider: &mut D) -> Affine<C>
where
    C: SWCurveConfig,
    C::BaseField: CopyAssign,
    D: Divider<C::BaseField>,
{
    debug_assert!(C::COEFF_A.is_zero());
    if a.infinity {
        return *b;
    }
    if b.infinity {
        return *a;
    }
    let mut slot = MaybeUninit::uninit();
    let r = Point::init_infinity(&mut slot);
    r.set(Addend {
        x: &a.x,
        y: &a.y,
        negate: false,
    });
    r.add(
        Addend {
            x: &b.x,
            y: &b.y,
            negate: false,
        },
        divider,
    );
    if r.infinity {
        Affine::identity()
    } else {
        Affine::new_unchecked(r.x, r.y)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
    use ark_ff::{AdditiveGroup, UniformRand};

    /// Counts the divisions, rejects a zero denominator and overwrites the fraction
    struct Counting(usize);

    impl<F: Field> Divider<F> for Counting {
        fn divide<'a>(
            &mut self,
            fraction: &mut [F; 2],
            quotient: &'a mut MaybeUninit<F>,
        ) -> &'a mut F {
            assert!(!fraction[1].is_zero(), "a division by zero");
            self.0 += 1;
            let quotient = InvertingDivider.divide(fraction, quotient);
            *fraction = [F::ZERO; 2];
            quotient
        }
    }

    fn multiples<C: SWCurveConfig>(count: usize) -> Vec<Affine<C>> {
        let generator = C::GENERATOR.into_group();
        let mut p = generator;
        let mut points = vec![Affine::identity(), C::GENERATOR];
        for _ in 0..count {
            p.double_in_place();
            p += &generator;
            points.push(p.into_affine());
        }
        points
    }

    fn check_additions<C: SWCurveConfig>()
    where
        C::BaseField: CopyAssign,
    {
        let points = multiples::<C>(3);
        let negated: Vec<_> = points.iter().map(|p| -*p).collect();
        for a in points.iter().chain(&negated) {
            for b in points.iter().chain(&negated) {
                let expected = (a.into_group() + b).into_affine();
                assert_eq!(add_affine(a, b, &mut Counting(0)), expected);
            }
        }
    }

    fn check_steps<C: SWCurveConfig>()
    where
        C::BaseField: CopyAssign,
    {
        let points = multiples::<C>(3);
        let negated: Vec<_> = points.iter().map(|p| -*p).collect();
        for a in points.iter().chain(&negated) {
            for b in points.iter().chain(&negated).filter(|b| !b.infinity) {
                for negate in [false, true] {
                    let mut slot = MaybeUninit::uninit();
                    let r = Point::init_infinity(&mut slot);
                    if !a.infinity {
                        r.set(Addend {
                            x: &a.x,
                            y: &a.y,
                            negate: false,
                        });
                    }
                    r.double_and_add(
                        Addend {
                            x: &b.x,
                            y: &b.y,
                            negate,
                        },
                        &mut Counting(0),
                    );
                    let b = if negate { -*b } else { *b };
                    let expected = (a.into_group().double() + b).into_affine();
                    assert_eq!(r.infinity, expected.infinity);
                    if !r.infinity {
                        assert_eq!((r.x, r.y), (expected.x, expected.y));
                    }
                }
            }
        }
    }

    fn check_multiplication<C>()
    where
        C: SWCurveConfig + GLVConfig + GLVConfigNoAllocator,
        C::BaseField: CopyAssign,
    {
        let mut rng = ark_std::test_rng();
        let mut scalars = vec![
            C::ScalarField::ZERO,
            C::ScalarField::ONE,
            -C::ScalarField::ONE,
            C::ScalarField::from(2u64),
            C::LAMBDA,
            -C::LAMBDA,
            C::LAMBDA + C::ScalarField::ONE,
            C::LAMBDA - C::ScalarField::ONE,
        ];
        scalars.extend((0..6).map(|_| C::ScalarField::rand(&mut rng)));
        for p in multiples::<C>(2) {
            for k in &scalars {
                let mut divider = Counting(0);
                let expected = p.into_group().mul_bigint(k.into_bigint()).into_affine();
                assert_eq!(glv_mul_affine(&p, *k, &mut divider), expected);
                // one division per digit and per addition, and those of the table
                assert!(divider.0 <= DIGITS + 2 * DIGITS.div_ceil(WINDOW) + TABLE_SIZE);
            }
        }
    }

    #[test]
    fn non_adjacent_form() {
        let mut k = 0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03u128;
        let mut scalars = vec![0, 1, 2, 15, 16, 17, u128::MAX, u128::MAX - 1, 1 << 127];
        for _ in 0..200 {
            k = k.wrapping_mul(k).wrapping_add(0x1234_5678_9abc_def1);
            scalars.push(k);
            scalars.push(k >> (k as u32 % 128));
        }
        for k in scalars {
            let mut digits = [0i8; DIGITS];
            let len = wnaf::<DIGITS, WINDOW>(&mut digits, k);
            assert!(digits[len..].iter().all(|digit| *digit == 0));
            assert!(len == 0 || digits[len - 1] != 0);
            // evaluated from the top modulo 2^128, with the digit at 2^128 dropping out
            let mut value = 0u128;
            let mut zeros = WINDOW;
            for digit in digits[..len.min(128)].iter().rev() {
                value = value.wrapping_mul(2).wrapping_add(*digit as i128 as u128);
                if *digit == 0 {
                    zeros += 1;
                } else {
                    assert!(digit & 1 == 1 && digit.unsigned_abs() < 1 << (WINDOW - 1));
                    assert!(zeros >= WINDOW - 1);
                    zeros = 0;
                }
            }
            assert_eq!(value, k);
            assert!(len <= 128 || digits[128] == 1);
        }
    }

    fn check_two_and_small<C>()
    where
        C: SWCurveConfig + GLVConfig + GLVConfigNoAllocator,
        C::BaseField: CopyAssign,
    {
        let mut rng = ark_std::test_rng();
        let points = multiples::<C>(1);
        let scalars = [
            C::ScalarField::ZERO,
            -C::ScalarField::ONE,
            C::LAMBDA,
            C::ScalarField::rand(&mut rng),
        ];
        // the pairs of points and of scalars: the products of the emulated delegations are slow
        for (i, (p, q)) in points.iter().zip(points.iter().rev()).enumerate() {
            for (k, l) in scalars
                .iter()
                .zip(scalars.iter().cycle().skip(i))
                .chain([(&scalars[3], &scalars[3])])
            {
                let expected = (p.into_group().mul_bigint(k.into_bigint())
                    + q.into_group().mul_bigint(l.into_bigint()))
                .into_affine();
                assert_eq!(glv_mul_two_affine(p, *k, q, *l, &mut Counting(0)), expected);
            }
        }
        for p in &points {
            for k in [0u64, 1, 3, 0xd201000000010000, u64::MAX] {
                let expected = p.into_group().mul_bigint([k]).into_affine();
                assert_eq!(mul_u64_affine(p, k, &mut Counting(0)), expected);
            }
        }
    }

    #[test]
    fn bn254_g1() {
        check_additions::<crate::bn254::curves::g1::Config>();
        check_steps::<crate::bn254::curves::g1::Config>();
        check_multiplication::<crate::bn254::curves::g1::Config>();
        check_two_and_small::<crate::bn254::curves::g1::Config>();
    }

    #[test]
    fn bls12_381_g1() {
        check_additions::<crate::bls12_381::curves::g1::Config>();
        check_steps::<crate::bls12_381::curves::g1::Config>();
        check_multiplication::<crate::bls12_381::curves::g1::Config>();
        check_two_and_small::<crate::bls12_381::curves::g1::Config>();
    }

    fn check_quotients<F: Field + CopyAssign + UniformRand>() {
        let mut rng = ark_std::test_rng();
        for _ in 0..50 {
            let numerator = F::rand(&mut rng);
            let denominator = F::rand(&mut rng);
            let Some(inverse) = denominator.inverse() else {
                continue;
            };
            let quotient = numerator * inverse;
            assert!(quotient.is_quotient_of(&mut [numerator, denominator]));
            assert!(!(quotient + F::ONE).is_quotient_of(&mut [numerator, denominator]));
            assert!(
                !(-quotient).is_quotient_of(&mut [numerator, denominator]) || numerator.is_zero()
            );
        }
        // every element is a quotient of 0 / 0 only: the caller keeps the denominator non-zero
        assert!(F::ZERO.is_quotient_of(&mut [F::ZERO, F::ONE]));
        assert!(!F::ONE.is_quotient_of(&mut [F::ZERO, F::ONE]));
    }

    #[test]
    fn the_quotient_check_accepts_the_quotient_only() {
        check_quotients::<crate::bn254::Fq>();
        check_quotients::<crate::bn254::Fq2>();
        check_quotients::<crate::bls12_381::Fq>();
    }

    /// The witnessed multiplication, with the witnesses of the host side (64-bit hosts)
    #[cfg(target_pointer_width = "64")]
    mod witnessed {
        use super::*;
        use crate::bn254::curves::g1::Config;
        use crate::bn254::{Fq, Fr, G1Affine};
        use crate::oracle_common::mul_witness;

        /// Non-zero scalars: small ones (the product is in the table of the point, so the sum
        /// of the check meets its exceptional cases), the eigenvalue and its neighbours, powers
        /// of two and random ones
        fn scalars() -> Vec<Fr> {
            let mut rng = ark_std::test_rng();
            let mut scalars: Vec<Fr> = (1..=17u64).map(Fr::from).collect();
            scalars.extend((1..=17u64).map(|k| -Fr::from(k)));
            scalars.extend([
                Config::LAMBDA,
                -Config::LAMBDA,
                Config::LAMBDA + Fr::ONE,
                Config::LAMBDA - Fr::ONE,
                Config::LAMBDA.square(),
                Fr::from(1u128 << 64),
                Fr::from(1u128 << 127),
                Fr::from(u128::MAX),
                Fr::from(2u64).pow([253]),
            ]);
            scalars.extend((0..24).map(|_| Fr::rand(&mut rng)));
            scalars
        }

        fn product(p: &G1Affine, k: Fr) -> G1Affine {
            p.into_group().mul_bigint(k.into_bigint()).into_affine()
        }

        fn signed(coefficient: i128) -> Fr {
            let magnitude = Fr::from(coefficient.unsigned_abs());
            if coefficient < 0 {
                -magnitude
            } else {
                magnitude
            }
        }

        /// `(a + b λ, c + d λ)`
        fn sides(coefficients: &[i128; 4]) -> (Fr, Fr) {
            let [a, b, c, d] = coefficients.map(signed);
            (a + b * Config::LAMBDA, c + d * Config::LAMBDA)
        }

        fn check(p: &G1Affine, k: Fr, witness: &MulWitness<Fq>) -> Option<G1Affine> {
            check_mul_witness::<Config, _>(p, k, witness, &mut Counting(0))
        }

        /// The witness is rejected by the checks before the sum: no division is taken
        fn assert_rejected_early(p: &G1Affine, k: Fr, witness: &MulWitness<Fq>) {
            let mut divider = Counting(0);
            assert_eq!(
                check_mul_witness::<Config, _>(p, k, witness, &mut divider),
                None
            );
            assert_eq!(divider.0, 0);
        }

        /// The witness passes the checks before the sum, which rejects it
        fn assert_rejected_by_the_sum(p: &G1Affine, k: Fr, witness: &MulWitness<Fq>) {
            let mut divider = Counting(0);
            assert_eq!(
                check_mul_witness::<Config, _>(p, k, witness, &mut divider),
                None
            );
            assert!(divider.0 > 0);
        }

        #[test]
        fn a_witnessed_product_is_the_computed_one() {
            let (mut witnessed, mut computed) = (0, 0);
            for p in multiples::<Config>(2).into_iter().filter(|p| !p.infinity) {
                for k in scalars() {
                    let witness = mul_witness(&p, k).expect("a product other than infinity");
                    let expected = product(&p, k);
                    assert_eq!((witness.x, witness.y), (expected.x, expected.y));
                    let mut divider = Counting(0);
                    assert_eq!(
                        check_mul_witness::<Config, _>(&p, k, &witness, &mut divider),
                        Some(expected),
                        "{k}"
                    );
                    // one division per digit and per addition, and those of the two tables
                    assert!(
                        divider.0
                            <= WITNESS_DIGITS
                                + 4 * WITNESS_DIGITS.div_ceil(WITNESS_WINDOW)
                                + 2 * WITNESS_TABLE_SIZE
                    );
                    witnessed += divider.0;
                    let mut divider = Counting(0);
                    assert_eq!(glv_mul_affine(&p, k, &mut divider), expected);
                    computed += divider.0;
                }
            }
            // about 125 divisions instead of about 180 for a scalar of the full length; the
            // small scalars of the sample take few either way
            assert!(4 * witnessed < 3 * computed, "{witnessed} {computed}");
        }

        #[test]
        fn witness_coefficients_are_short_vectors_of_the_lattice() {
            let p = Config::GENERATOR;
            for k in scalars() {
                let witness = mul_witness(&p, k).unwrap();
                // a quarter of the 254 bits of the order, and the slack of the reduction
                assert!(
                    witness
                        .coefficients
                        .iter()
                        .all(|coefficient| coefficient.unsigned_abs() < 1 << 66),
                    "{:?}",
                    witness.coefficients
                );
                let (multiplier, product) = sides(&witness.coefficients);
                assert!(!multiplier.is_zero());
                assert_eq!(multiplier * k, product);
            }
        }

        #[test]
        fn wrong_witnesses_are_rejected() {
            let mut rng = ark_std::test_rng();
            let p = product(&Config::GENERATOR, Fr::from(7u64));
            let k = Fr::rand(&mut rng);
            let honest = mul_witness(&p, k).unwrap();
            let q = product(&p, k);
            assert_eq!(check(&p, k, &honest), Some(q));
            let with_point = |point: G1Affine| MulWitness {
                x: point.x,
                y: point.y,
                ..honest
            };
            let with_coefficients = |coefficients: [i128; 4]| MulWitness {
                coefficients,
                ..honest
            };

            // not a point of the curve
            for (dx, dy) in [(Fq::ONE, Fq::ZERO), (Fq::ZERO, Fq::ONE), (Fq::ONE, Fq::ONE)] {
                let witness = MulWitness {
                    x: honest.x + dx,
                    y: honest.y + dy,
                    ..honest
                };
                assert_rejected_early(&p, k, &witness);
            }
            assert_rejected_early(&p, k, &with_point(G1Affine::identity()));

            // another point of the curve, with the coefficients of the scalar: only the sum
            // tells
            let others = [
                -q,
                p,
                Config::GENERATOR,
                (q + p).into_affine(),
                (q + q).into_affine(),
                Config::endomorphism_affine(&q),
                product(&p, k + Fr::ONE),
                product(&p, -k),
            ];
            for other in others {
                assert!(other.is_on_curve() && other != q);
                assert_rejected_by_the_sum(&p, k, &with_point(other));
            }

            // the zero vector passes the congruence, and its sum is empty: only `a + b λ != 0`
            // rejects it, with the product or with any point
            assert_rejected_early(&p, k, &with_coefficients([0; 4]));
            let zeros = MulWitness {
                coefficients: [0; 4],
                ..with_point(others[0])
            };
            assert_rejected_early(&p, k, &zeros);

            // vectors off the lattice
            for i in 0..4 {
                let changes: [fn(i128) -> i128; 5] =
                    [|c| -c, |c| c + 1, |c| c - 1, |c| c ^ (1 << 40), |_| 0];
                for change in changes {
                    let mut coefficients = honest.coefficients;
                    coefficients[i] = change(coefficients[i]);
                    if coefficients == honest.coefficients {
                        continue;
                    }
                    assert_rejected_early(&p, k, &with_coefficients(coefficients));
                }
            }
            let [a, b, c, d] = honest.coefficients;
            for coefficients in [[c, d, a, b], [b, a, d, c], [a, b, d, c], [-a, -b, c, d]] {
                assert_rejected_early(&p, k, &with_coefficients(coefficients));
            }

            // the vector of another scalar, with either product
            let other = mul_witness(&p, k + Fr::ONE).unwrap();
            assert_rejected_early(&p, k, &other);
            assert_rejected_early(&p, k, &with_coefficients(other.coefficients));
        }

        /// The multiples of the witness are vectors of the lattice too: they pass up to the
        /// bound on the coefficients (their digits cover it), and the bound alone rejects the
        /// longer ones
        #[test]
        fn the_coefficients_are_bounded() {
            let mut rng = ark_std::test_rng();
            let p = product(&Config::GENERATOR, Fr::from(5u64));
            for _ in 0..4 {
                let k = Fr::rand(&mut rng);
                let honest = mul_witness(&p, k).unwrap();
                let q = product(&p, k);
                let longest = honest
                    .coefficients
                    .iter()
                    .map(|coefficient| coefficient.abs())
                    .max()
                    .unwrap();
                let bound = 1i128 << WITNESS_COEFFICIENT_BITS;
                // the largest multiple within the bound
                let within = (bound - 1) / longest;
                for (multiple, expected) in [
                    (-1, Some(q)),
                    (3, Some(q)),
                    (within, Some(q)),
                    (-within, Some(q)),
                    (within + 1, None),
                    (-within - 1, None),
                    (1 << 40, None),
                ] {
                    let witness = MulWitness {
                        coefficients: honest
                            .coefficients
                            .map(|coefficient| coefficient * multiple),
                        ..honest
                    };
                    // on the lattice, with a non-zero multiplier
                    let (multiplier, product) = sides(&witness.coefficients);
                    assert!(!multiplier.is_zero() && multiplier * k == product);
                    assert_eq!(check(&p, k, &witness), expected, "{multiple}");
                    if expected.is_none() {
                        assert_rejected_early(&p, k, &witness);
                    }
                }
                // the extremes of the type
                for extreme in [i128::MIN, i128::MAX, bound, -bound] {
                    for i in 0..4 {
                        let mut coefficients = honest.coefficients;
                        coefficients[i] = extreme;
                        let witness = MulWitness {
                            coefficients,
                            ..honest
                        };
                        assert_rejected_early(&p, k, &witness);
                    }
                }
            }
        }


        #[test]
        fn packed_columns_match_all_four_streams() {
            let mut state = 0x4cd7_6130_0289_9e13u128;
            let mask = (1u128 << WITNESS_COEFFICIENT_BITS) - 1;
            for batch in 0..4096u128 {
                let mut actual = [0u32; WITNESS_DIGITS];
                let mut expected = [0u32; WITNESS_DIGITS];
                let mut len = 0;
                let mut reference = 0;
                for stream in (0..4u32).rev() {
                    state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let k = match batch {
                        0 => 0,
                        1 => mask,
                        2..=81 => 1 << (batch - 2),
                        _ => state & mask,
                    };
                    let negate = batch & (1 << stream) != 0;
                    len = len.max(record_column(&mut actual, k, stream, negate));
                    let mut digits = [0i8; WITNESS_DIGITS];
                    reference = reference.max(wnaf::<WITNESS_DIGITS, WITNESS_WINDOW>(&mut digits, k));
                    for (dst, digit) in expected.iter_mut().zip(digits) {
                        if digit != 0 {
                            let index = u32::from(digit.unsigned_abs() - 1) / 2;
                            let sign = u32::from((digit < 0) ^ negate);
                            *dst = (*dst << 8) | 32 | (sign << 4) | (stream << 2) | index;
                        }
                    }
                }
                assert_eq!(len, reference);
                assert_eq!(actual, expected);
            }
        }

        /// The form of a coefficient at the bound: its last digit is the carry
        #[test]
        fn non_adjacent_form_of_a_coefficient() {
            let bound = 1u128 << WITNESS_COEFFICIENT_BITS;
            for k in [
                0,
                1,
                bound - 1,
                bound - 15,
                bound >> 1,
                0x9e37_79b9_7f4a_7c15_d1b5,
            ] {
                let mut digits = [0i8; WITNESS_DIGITS];
                let len = wnaf::<WITNESS_DIGITS, WITNESS_WINDOW>(&mut digits, k);
                let mut value = 0i128;
                let mut zeros = WITNESS_WINDOW;
                for digit in digits[..len].iter().rev() {
                    value = 2 * value + i128::from(*digit);
                    if *digit == 0 {
                        zeros += 1;
                    } else {
                        // an entry of the table of the window
                        assert!(digit & 1 == 1 && digit.unsigned_abs() < 1 << (WITNESS_WINDOW - 1));
                        assert!(zeros >= WITNESS_WINDOW - 1);
                        zeros = 0;
                    }
                }
                assert_eq!(value as u128, k);
            }
        }
    }
}
