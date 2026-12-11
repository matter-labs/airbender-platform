//! The check of a Miller loop at a point: the verifier's side of the identity of the module.
//!
//! Everything here is arithmetic of the base field on Montgomery limbs (`lazy_fp`): sums of
//! products that are reduced once, and products. Every operand is canonical: a field element of
//! the build, a hint checked to be one, a challenge (below the modulus by its width), or the
//! result of a reduction.

use super::schedule::{groups, Step, MAX_PAIRS, STRIDE};
use super::transcript::Transcript;
use crate::lazy_fp::{add_mod, mul, sub_mod, Params, Wide};
use core::mem::MaybeUninit;

/// An element of `Fq12` by the powers of `w`: `Σ_j (e[2 j] + e[2 j + 1] u) w^j`, with `u` the
/// root of `-1` of `Fq2`
pub(crate) type Element<const N: usize> = [[u64; N]; 12];

/// The base field of a curve, and the tower over it: `Fq2 = Fq[u]/(u² + 1)`,
/// `Fq6 = Fq2[v]/(v³ - ξ)` with `ξ = xi + u`, `Fq12 = Fq6[w]/(w² - v)`
pub(crate) struct Field<const N: usize> {
    pub(crate) params: Params<N>,
    /// One (its Montgomery form)
    pub(crate) one: [u64; N],
    /// The real part of `ξ`
    pub(crate) xi: [u64; N],
    /// How many products of canonical elements a double-width sum holds below `p R`
    pub(crate) budget: usize,
    /// The bits of a challenge: at most 256, and such that every integer of that many bits is
    /// below the modulus
    pub(crate) challenge_bits: u32,
}

impl<const N: usize> Field<N> {
    /// The field of modulus `p`, with `one` and `xi` in Montgomery form
    pub(crate) const fn new(p: [u64; N], bits: u32, one: [u64; N], xi: [u64; N]) -> Self {
        // `k p <= R` for `k = floor(2^64 / (top + 1))`, as `p < (top + 1) 2^(64 (N - 1))`: a
        // sum of `k` products below `p²` is below `p R`
        let budget = (u64::MAX / (p[N - 1] + 1)) as usize;
        assert!(budget >= 2);
        Self {
            params: Params::new(p),
            one,
            xi,
            budget,
            challenge_bits: if bits > 256 { 256 } else { bits - 1 },
        }
    }

    #[inline(always)]
    pub(crate) fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        mul(a, b, &self.params)
    }

    /// `Σ a b` over `terms`, with one reduction
    #[inline(always)]
    pub(crate) fn dot<'a>(
        &self,
        terms: impl IntoIterator<Item = (&'a [u64; N], &'a [u64; N])>,
    ) -> [u64; N] {
        let mut terms = terms.into_iter();
        let (mut total, mut next, mut product) = (
            MaybeUninit::uninit(),
            MaybeUninit::uninit(),
            MaybeUninit::uninit(),
        );
        // every batch is below `p R`, and so is their sum modulo `p R`
        let Some(total) = self.batch(&mut total, &mut product, &mut terms) else {
            return [0; N];
        };
        while let Some(next) = self.batch(&mut next, &mut product, &mut terms) {
            total.add_mod(next, &self.params);
        }
        total.reduce_in_place(&self.params)
    }

    /// The sum of the next products of `terms`, [`Self::budget`] of them at most, built in
    /// `slot`: a plain sum, below `p R`. `None` if there is no term left.
    #[inline(always)]
    fn batch<'s, 'a>(
        &self,
        slot: &'s mut MaybeUninit<Wide<N>>,
        product: &mut MaybeUninit<Wide<N>>,
        terms: &mut impl Iterator<Item = (&'a [u64; N], &'a [u64; N])>,
    ) -> Option<&'s mut Wide<N>> {
        let (a, b) = terms.next()?;
        let sum = Wide::product_into(slot, a, b);
        for _ in 1..self.budget {
            let Some((a, b)) = terms.next() else { break };
            sum.add(Wide::product_into(product, a, b));
        }
        Some(sum)
    }
}

/// The lines of the pairs of a loop, and the points they are evaluated at
pub(crate) trait Lines<const N: usize> {
    /// The pairs: at most [`MAX_PAIRS`]
    fn pairs(&self) -> usize;

    /// The two base field factors of the lines of `pair`: the coordinates of its `G1` point,
    /// as the loop takes them
    fn point(&self, pair: usize) -> [&[u64; N]; 2];

    /// Line `slot` of `pair`, as its three coefficients in `Fq2` (real part first): the
    /// constant one (`None` for a line normalized to one), and those of the two terms that
    /// the factors of [`Self::point`] multiply, in their order
    fn line(&self, pair: usize, slot: usize) -> Line<'_, N>;

    /// Absorbs what determines the pairs: the points of [`Self::point`] and every coefficient
    /// of every line, or values they are functions of. Lines that are constants of the
    /// statement need none.
    fn absorb(&self, transcript: &mut Transcript);
}

/// The coefficients of a line (see [`Lines::line`])
pub(crate) type Line<'a, const N: usize> = (
    Option<[&'a [u64; N]; 2]>,
    [&'a [u64; N]; 2],
    [&'a [u64; N]; 2],
);

/// A curve as the check takes it: its field, and the loop of its pairing
pub(crate) struct Curve<const N: usize> {
    pub(crate) field: Field<N>,
    /// The steps of the Miller loop
    pub(crate) steps: &'static [Step],
    /// The powers of `w` of the two terms of a line after its constant one
    pub(crate) line_powers: [usize; 2],
    /// Whether a step multiplies by the inverse of the witness
    pub(crate) inverse_witness: bool,
    /// What starts the transcripts of the loops of this curve
    pub(crate) domain: &'static [u8],
}

/// The loop that is checked
pub(crate) struct Statement<'a, const N: usize, L> {
    pub(crate) curve: &'a Curve<N>,
    pub(crate) lines: &'a L,
    /// The start of the accumulator and its inverse (the factors of the steps with a witness
    /// of `1` and of `-1`), for a loop started at a residue witness. The second is not read
    /// on a curve without [`Curve::inverse_witness`].
    pub(crate) witness: Option<[&'a Element<N>; 2]>,
}

/// What a point `z` makes of the powers of `w`
struct Point<const N: usize> {
    /// `z^k` for `k < 12`
    powers: [[u64; N]; 12],
    /// `u` at `z`: `z^6 - xi`, as `w^6 = ξ = xi + u`
    u: [u64; N],
    /// `z^j` and `u z^j` for `j < 6`: what multiplies the coefficients of an [`Element`]
    element: Element<N>,
}

impl<const N: usize> Point<N> {
    fn new(field: &Field<N>, z: &[u64; N]) -> Self {
        let mut powers = [field.one; 12];
        for k in 1..12 {
            powers[k] = field.mul(&powers[k - 1], z);
        }
        let u = sub_mod(&powers[6], &field.xi, &field.params);
        let mut element = [field.one; 12];
        for j in 0..6 {
            element[2 * j] = powers[j];
            element[2 * j + 1] = field.mul(&powers[j], &u);
        }
        Self { powers, u, element }
    }

    /// The value of `element` at the point
    #[inline(always)]
    fn evaluate(&self, field: &Field<N>, element: &Element<N>) -> [u64; N] {
        field.dot(element.iter().zip(self.element.iter()))
    }

    /// The value at the point of the polynomial of `coefficients` (the constant one first):
    /// twelve at a time against the powers, the sums then by Horner in `z^12`
    fn evaluate_polynomial(&self, field: &Field<N>, coefficients: &[[u64; N]]) -> [u64; N] {
        let z12 = field.mul(&self.powers[6], &self.powers[6]);
        let mut value = [0u64; N];
        for (i, block) in coefficients.chunks(12).rev().enumerate() {
            let sum = field.dot(block.iter().zip(self.powers.iter()));
            value = if i == 0 {
                sum
            } else {
                add_mod(&field.mul(&value, &z12), &sum, &field.params)
            };
        }
        value
    }
}

/// Whether the committed accumulators and the quotient satisfy the identity of the loop at `z`,
/// combined by `rho`:
///
/// `Σ_g rho^(M - 1 - g) (T_g(z) - G_(g+1)(z)) = Q(z) P(z)`
///
/// where `G_0` is the start of the loop (the witness, or one), `G_1 ... G_M` are `committed`,
/// `T_g` is what the steps of the group `g` make of `G_g` (as polynomials, with no reduction),
/// `Q` is `quotient` and `P(w) = (w^6 - xi)² + 1` is the modulus of `Fq12 = Fq[w]/P`.
pub(crate) fn holds<const N: usize, L: Lines<N>>(
    statement: &Statement<'_, N, L>,
    committed: &[Element<N>],
    quotient: &[[u64; N]],
    rho: &[u64; N],
    z: &[u64; N],
) -> bool {
    let field = &statement.curve.field;
    let pairs = statement.lines.pairs();
    let steps = statement.curve.steps;
    assert!(pairs <= MAX_PAIRS && committed.len() == groups(steps.len()));
    let point = Point::new(field, z);

    // per pair, the factors of its lines at the point: `g z^k` and `g u z^k` for the two terms
    let mut factors = [[[0u64; N]; 4]; MAX_PAIRS];
    for (pair, factors) in factors.iter_mut().enumerate().take(pairs) {
        let [first, second] = statement.lines.point(pair);
        let [k1, k2] = statement.curve.line_powers;
        factors[0] = field.mul(first, &point.powers[k1]);
        factors[1] = field.mul(&factors[0], &point.u);
        factors[2] = field.mul(second, &point.powers[k2]);
        factors[3] = field.mul(&factors[2], &point.u);
    }
    let line = |pair: usize, slot: usize| -> [u64; N] {
        let (constant, first, second) = statement.lines.line(pair, slot);
        let f = &factors[pair];
        let terms = [
            (first[0], &f[0]),
            (first[1], &f[1]),
            (second[0], &f[2]),
            (second[1], &f[3]),
        ];
        match constant {
            None => add_mod(&field.dot(terms), &field.one, &field.params),
            Some([real, imaginary]) => add_mod(
                &field.dot(terms.into_iter().chain([(imaginary, &point.u)])),
                real,
                &field.params,
            ),
        }
    };
    let witness = statement
        .witness
        .map(|[d, c]| [point.evaluate(field, d), point.evaluate(field, c)]);

    // the value of the accumulator: `None` for one
    let mut previous = witness.map(|[d, _]| d);
    let mut combined = [0u64; N];
    let mut slot = 0;
    for (group, next) in committed.iter().enumerate() {
        let mut value = previous;
        let first = STRIDE * group;
        for step in &steps[first..(first + STRIDE).min(steps.len())] {
            if step.square {
                value = value.map(|value| field.mul(&value, &value));
            }
            for line_slot in slot..slot + step.lines as usize {
                for pair in 0..pairs {
                    let line = line(pair, line_slot);
                    value = Some(match value {
                        Some(value) => field.mul(&value, &line),
                        None => line,
                    });
                }
            }
            slot += step.lines as usize;
            if let (Some([d, c]), true) = (&witness, step.witness != 0) {
                let factor = if step.witness > 0 { d } else { c };
                value = Some(match value {
                    Some(value) => field.mul(&value, factor),
                    None => *factor,
                });
            }
        }
        let next = point.evaluate(field, next);
        let difference = sub_mod(&value.unwrap_or(field.one), &next, &field.params);
        combined = add_mod(&field.mul(&combined, rho), &difference, &field.params);
        previous = Some(next);
    }

    // P(z) = u(z)² + 1
    let modulus = add_mod(&field.mul(&point.u, &point.u), &field.one, &field.params);
    let quotient = point.evaluate_polynomial(field, quotient);
    combined == field.mul(&quotient, &modulus)
}
