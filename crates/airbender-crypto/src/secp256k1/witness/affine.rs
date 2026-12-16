//! Adapted from airbender-crypto's secp256k1 affine recovery. Keep eight
//! signed digit streams, with four generator tables spaced 64 bits apart.
use super::{Affine, FieldElement, Scalar, Slopes, WITNESS_COEFFICIENT_BITS};
use crate::secp256k1::context::{ECRECOVER_CONTEXT, WINDOW_G, WITNESS_TABLES};

const WINDOW_A: usize = 4;
const ECMULT_TABLE_SIZE_A: usize = 1 << (WINDOW_A - 2);
type WnafDigit = i16;

fn table_index(n: WnafDigit, width: usize) -> (usize, bool) {
    debug_assert!(n & 1 != 0 && n.unsigned_abs() < (1 << (width - 1)));
    (usize::from(n.unsigned_abs()) / 2, n < 0)
}

#[inline(always)]
fn reduced(mut value: FieldElement) -> FieldElement {
    if !cfg!(all(
        target_arch = "riscv64",
        target_os = "none",
        not(debug_assertions)
    )) {
        value.normalize_in_place();
    }
    value
}

#[inline(always)]
fn sum(a: &FieldElement, b: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.add_in_place(b);
    reduced(r)
}

#[inline(always)]
fn difference(a: &FieldElement, b: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.sub_in_place(b);
    reduced(r)
}

/// `a² - b - c`: the `x` of a sum from its slope
#[inline(always)]
fn square_less(a: &FieldElement, b: &FieldElement, c: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.square_in_place();
    #[cfg(all(target_arch = "riscv64", target_os = "none", not(debug_assertions)))]
    r.0.sub_two(&b.0, &c.0);
    #[cfg(not(all(target_arch = "riscv64", target_os = "none", not(debug_assertions))))]
    {
        r.sub_in_place(b);
        r = reduced(r);
        r.sub_in_place(c);
    }
    reduced(r)
}

#[inline(always)]
fn product(a: &FieldElement, b: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.mul_in_place(b);
    reduced(r)
}

#[inline(always)]
fn square(a: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.square_in_place();
    reduced(r)
}

#[inline(always)]
fn double_of(a: &FieldElement) -> FieldElement {
    let mut r = *a;
    r.double_in_place();
    reduced(r)
}

/// `r = p`, or `-p` if `negate`, for the point `p = (x, y)`
#[inline(always)]
fn set(r: &mut Affine, x: &FieldElement, y: &FieldElement, negate: bool) {
    r.x = *x;
    r.y = *y;
    if negate {
        r.y.negate_in_place(1);
        r.y = reduced(r.y);
    }
    r.infinity = false;
}

/// The slope of `(x1, y1) + p` for the point `p = (x2, y2)`, or `(x2, -y2)` if `negate`, as a
/// numerator and a denominator. The denominator is zero if `p` is the first point or its
/// negation, and it is the first point if the numerator is zero too.
#[inline(always)]
fn slope_of_sum(
    x1: &FieldElement,
    y1: &FieldElement,
    x2: &FieldElement,
    y2: &FieldElement,
    negate: bool,
) -> (FieldElement, FieldElement) {
    if negate {
        // (-y2 - y1) / (x2 - x1) = (y2 + y1) / (x1 - x2)
        (sum(y2, y1), difference(x1, x2))
    } else {
        (difference(y2, y1), difference(x2, x1))
    }
}

/// `r = 2 r`
#[inline(always)]
fn double_step<H: Slopes>(r: &mut Affine, hooks: &mut H) -> Result<(), &'static str> {
    if r.infinity {
        return Ok(());
    }
    let (x, y) = (r.x, r.y);
    // the slope is 3 x² / 2 y
    let mut numerator = square(&x);
    numerator *= 3;
    let numerator = reduced(numerator);
    let denominator = double_of(&y);
    if denominator.normalizes_to_zero() {
        // a point of order 2 (the curve has none, its order is odd)
        r.infinity = true;
        return Ok(());
    }
    let slope = hooks.divide(numerator, denominator)?;
    // x3 = slope² - 2 x, y3 = slope (x - x3) - y
    let x3 = square_less(&slope, &x, &x);
    let y3 = difference(&product(&difference(&x, &x3), &slope), &y);
    r.x = x3;
    r.y = y3;
    Ok(())
}

/// `r = r + p`, or `r - p` if `negate`, for the point `p = (x, y)`
#[inline(always)]
fn add_step<H: Slopes>(
    r: &mut Affine,
    x: &FieldElement,
    y: &FieldElement,
    negate: bool,
    hooks: &mut H,
) -> Result<(), &'static str> {
    if r.infinity {
        set(r, x, y, negate);
        return Ok(());
    }
    let (x1, y1, x2) = (r.x, r.y, *x);
    let (numerator, denominator) = slope_of_sum(&x1, &y1, &x2, y, negate);
    if denominator.normalizes_to_zero() {
        if numerator.normalizes_to_zero() {
            double_step(r, hooks)?;
        } else {
            r.infinity = true;
        }
        return Ok(());
    }
    let slope = hooks.divide(numerator, denominator)?;
    // x3 = slope² - x1 - x2, y3 = slope (x1 - x3) - y1
    let x3 = square_less(&slope, &x1, &x2);
    let y3 = difference(&product(&difference(&x1, &x3), &slope), &y1);
    r.x = x3;
    r.y = y3;
    Ok(())
}

/// `r = 2 r + p`, or `2 r - p` if `negate`, for the point `p = (x, y)`: `(r + p) + r` without the
/// `y` coordinate of `r + p`. The cases it does
/// not cover fall back to a doubling and an addition.
#[inline(always)]
fn double_and_add_step<H: Slopes>(
    r: &mut Affine,
    x: &FieldElement,
    y: &FieldElement,
    negate: bool,
    hooks: &mut H,
) -> Result<(), &'static str> {
    if r.infinity {
        set(r, x, y, negate);
        return Ok(());
    }
    let (x1, y1, x2) = (r.x, r.y, *x);
    let (numerator, denominator) = slope_of_sum(&x1, &y1, &x2, y, negate);
    if denominator.normalizes_to_zero() {
        double_step(r, hooks)?;
        add_step(r, x, y, negate, hooks)?;
        return Ok(());
    }
    let slope = hooks.divide(numerator, denominator)?;

    // x_t = slope² - x1 - x2, the coordinate of r + p
    let x_t = square_less(&slope, &x1, &x2);

    // the slope of (r + p) + r is -(slope + 2 y1 / (x_t - x1))
    let denominator = difference(&x_t, &x1);
    if denominator.normalizes_to_zero() {
        double_step(r, hooks)?;
        add_step(r, x, y, negate, hooks)?;
        return Ok(());
    }
    let negated_slope = sum(&hooks.divide(double_of(&y1), denominator)?, &slope);

    // x3 = slope_2² - x1 - x_t, y3 = slope_2 (x1 - x3) - y1 = -slope_2 (x3 - x1) - y1
    let x3 = square_less(&negated_slope, &x1, &x_t);
    let y3 = difference(&product(&difference(&x3, &x1), &negated_slope), &y1);
    r.x = x3;
    r.y = y3;
    Ok(())
}

#[inline(never)]
fn odd_multiples<H: Slopes>(
    p: &Affine,
    multiples: &mut [Affine; ECMULT_TABLE_SIZE_A],
    images: &mut [FieldElement; ECMULT_TABLE_SIZE_A],
    hooks: &mut H,
) -> Result<(), &'static str> {
    let mut doubled = *p;
    double_step(&mut doubled, hooks)?;
    let mut previous = *p;
    for i in 0..ECMULT_TABLE_SIZE_A {
        if i != 0 {
            add_step(&mut previous, &doubled.x, &doubled.y, false, hooks)?;
        }
        multiples[i] = previous;
        images[i] = product(&FieldElement::BETA, &previous.x);
    }
    Ok(())
}

const STREAMS: usize = 8;

// Each active stream takes a nibble. A marker distinguishes stream zero
// from an empty queue, and the low three bits select its digit.
const MARK: u32 = 8;

/// The bits of the wNAF digits of a stream: one more than a witnessed coefficient has (a chunk
/// has 64, and so 65 digits)
const DIGITS: usize = WITNESS_COEFFICIENT_BITS + 1;

/// The wNAF digits of the streams by bit, and for each bit the queue of the streams that have
/// one: the multiplication looks at a bit once, and at its digits only if there are any. A
/// digit is written only where its stream is queued, and read only there.
struct Schedule {
    digits: [[WnafDigit; STREAMS]; DIGITS],
    streams: [u32; DIGITS],
    /// One more than the highest bit with a digit
    bits: usize,
}

impl Schedule {
    /// Records the wNAF digits of `value` (below `2^(DIGITS - 1)`) for the window `WINDOW`:
    /// `value = Σ digit_i 2^i` with odd digits below `2^(WINDOW - 1)` in absolute value, any
    /// two at least `WINDOW` bits apart. The same digits as `recover::wnaf` gives.
    ///
    /// Once the remaining value fits in one word, subsequent rounds stay in
    /// that word. Shifting by the window before rounding leaves room for a carry.
    #[inline(never)]
    fn record<const WINDOW: usize>(&mut self, stream: usize, mut value: u128) {
        debug_assert!(value >> (DIGITS - 1) == 0);
        let mut bit = 0;
        let mut record = |bit: usize, low: u64| {
            let digit = ((low << (64 - WINDOW)) as i64 >> (64 - WINDOW)) as WnafDigit;
            self.digits[bit][stream] = digit;
            self.streams[bit] = (self.streams[bit] << 4) | MARK | stream as u32;
        };
        while value > u64::MAX as u128 {
            if value & 1 == 0 {
                value >>= 1;
                bit += 1;
            } else {
                record(bit, value as u64);
                value = (value >> WINDOW) + ((value >> (WINDOW - 1)) & 1);
                bit += WINDOW;
            }
        }
        let mut low = value as u64;
        while low != 0 {
            if low & 1 == 0 {
                low >>= 1;
                bit += 1;
            } else {
                record(bit, low);
                low = (low >> WINDOW) + ((low >> (WINDOW - 1)) & 1);
                bit += WINDOW;
            }
        }
        if bit != 0 {
            self.bits = self.bits.max(bit - WINDOW + 1);
        }
    }
}

/// `a p + b φ(p) + c q + d φ(q) + k g` for the points `p` and `q` (not the point at infinity),
/// the signed coefficients `[a, b, c, d]` of at most `WITNESS_COEFFICIENT_BITS` bits in
/// absolute value and any scalar `k` of the generator, which is split into four 64-bit
/// chunks over the four generator tables. The doublings are those of the longest coefficient:
/// about 64 for the witnessed recovery instead of the 128 of ordinary recovery.
pub(super) fn ecmult_affine_4d<H: Slopes>(
    p: &Affine,
    q: &Affine,
    coefficients: &[i128; 4],
    k: &Scalar,
    hooks: &mut H,
) -> Result<Affine, &'static str> {
    let mut multiples = [[Affine::DEFAULT; ECMULT_TABLE_SIZE_A]; 2];
    let mut images = [[FieldElement::ZERO; ECMULT_TABLE_SIZE_A]; 2];
    for (i, base) in [p, q].into_iter().enumerate() {
        odd_multiples(base, &mut multiples[i], &mut images[i], hooks)?;
    }
    let mut schedule = Schedule {
        digits: [[0; STREAMS]; DIGITS],
        streams: [0; DIGITS],
        bits: 0,
    };
    // Prepending in reverse order preserves the oracle's addition order.
    for (chunk, limb) in k
        .to_repr()
        .as_chunks::<8>()
        .0
        .iter()
        .rev()
        .enumerate()
        .rev()
    {
        schedule.record::<WINDOW_G>(4 + chunk, u128::from(u64::from_be_bytes(*limb)));
    }
    for (stream, coefficient) in coefficients.iter().enumerate().rev() {
        schedule.record::<WINDOW_A>(stream, coefficient.unsigned_abs());
    }
    let negative = coefficients
        .iter()
        .enumerate()
        .fold(0usize, |mask, (i, c)| mask | (usize::from(*c < 0) << i));
    let g_tables = [
        &ECRECOVER_CONTEXT.pre_g,
        &WITNESS_TABLES[0],
        &ECRECOVER_CONTEXT.pre_g_128,
        &WITNESS_TABLES[1],
    ];

    let mut r = Affine {
        x: FieldElement::ZERO,
        y: FieldElement::ZERO,
        infinity: true,
    };
    for bit in (0..schedule.bits).rev() {
        // the first addition after a doubling goes together with it
        let mut doubled = false;
        let streams = schedule.streams[bit];
        if streams != 0 {
            let digits = &schedule.digits[bit];
            let mut active = streams;
            while active != 0 {
                let stream = (active & 7) as usize;
                active >>= 4;
                let digit = digits[stream];
                let generator;
                let (x, y, negate) = if stream < 4 {
                    let (index, negate) = table_index(digit, WINDOW_A);
                    const { assert!(ECMULT_TABLE_SIZE_A == 4) }
                    // Streams 0 and 1 use the first table, 2 and 3 the second.
                    let offset = ((stream & 2) << 1) | index;
                    let multiple = &multiples.as_flattened()[offset];
                    if multiple.infinity {
                        continue;
                    }
                    // the odd streams are those of the images, `(β x, y)`
                    let x = if stream % 2 == 0 {
                        &multiple.x
                    } else {
                        &images.as_flattened()[offset]
                    };
                    (x, &multiple.y, negate != ((negative >> stream) & 1 != 0))
                } else {
                    let (index, negate) = table_index(digit, WINDOW_G);
                    generator = g_tables[stream - 4][index].to_affine();
                    (&generator.x, &generator.y, negate)
                };
                if doubled {
                    add_step(&mut r, x, y, negate, hooks)?;
                } else {
                    double_and_add_step(&mut r, x, y, negate, hooks)?;
                    doubled = true;
                }
            }
        }
        if !doubled {
            double_step(&mut r, hooks)?;
        }
    }

    Ok(r)
}

#[cfg(all(test, not(target_arch = "riscv64")))]
mod tests {
    use super::super::Reader;
    use super::*;

    use super::super::native::Writer;

    #[test]
    fn fused_step_handles_equal_opposite_and_cancelling_points() {
        let g = Affine::GENERATOR;
        let mut two = g;
        double_step(&mut two, &mut Writer::default()).unwrap();
        let three = ECRECOVER_CONTEXT.pre_g[1].to_affine();
        for (start, addend, negate, expected) in [
            (Affine::INFINITY, g, false, Some(g)),
            (g, g, false, Some(three)),
            (g, g, true, Some(g)),
            (g, two, true, None),
        ] {
            let mut r = start;
            let mut capture = Writer::default();
            double_and_add_step(&mut r, &addend.x, &addend.y, negate, &mut capture).unwrap();
            let mut replay = start;
            let mut reader = Reader(capture.0.into_iter());
            double_and_add_step(&mut replay, &addend.x, &addend.y, negate, &mut reader).unwrap();
            assert!(reader.0.next().is_none());
            assert_eq!(r, replay);
            assert_eq!((!r.is_infinity()).then_some(r), expected);
        }
    }

    #[test]
    fn coefficient_carry_at_last_digit_and_all_streams_at_bit_zero() {
        let g = Affine::GENERATOR;
        let x = (1i128 << WITNESS_COEFFICIENT_BITS) - 1;
        let y = (1i128 << 64) - 1;
        let k = Scalar::from_bytes_unchecked(&hex_literal::hex!(
            "0000000000000001000000000000000100000000000000010000000000000001"
        ));
        let mut expected = g;
        let mut capture = Writer::default();
        for _ in 0..3 {
            for _ in 0..64 {
                double_step(&mut expected, &mut capture).unwrap();
            }
            add_step(&mut expected, &g.x, &g.y, false, &mut capture).unwrap();
        }
        let r = ecmult_affine_4d(&g, &g, &[x, -y, -x, y], &k, &mut Writer::default()).unwrap();
        assert_eq!(r, expected);
    }
}
