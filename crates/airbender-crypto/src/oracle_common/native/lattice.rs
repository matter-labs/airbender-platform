//! The short vectors that witnessed scalar multiplications are checked with (the secp256k1
//! recovery in `secp256k1::recover_witnessed`, the multiplications of `affine_glv::check_mul_witness`): for a
//! group of prime order `n` with an endomorphism of eigenvalue `λ`, a short non-zero vector of
//! the lattice `{(a, b, c, d) : (a + b λ) t ≡ c + d λ (mod n)}`. Host only.
//!
//! For the endomorphisms of order 3 (`λ² + λ + 1 ≡ 0`: secp256k1, bn254, bls12-381) the lattice
//! is closed under the multiplication by `λ`, so it is a lattice of rank 2 over `Z[ω]`
//! (`ω² + ω + 1 = 0`, `ω ↦ λ`): with `α = a + b ω`, `β = c + d ω` and a generator `π` of the
//! prime above `n` that `ω - λ` lies in, the vectors are the pairs with `β ≡ α t (mod π)`.
//! `Z[ω]` is Euclidean, and the Euclidean algorithm on `(π, t)` walks through such pairs
//! `(α_i, r_i)` with `|α_i| |r_(i-1)|` within a small factor of `|π|`: it is stopped where the
//! two parts meet, at coordinates of about `n^(1/4)` ([`short_vector_4d`]). The integers are
//! `ruint`'s, of fixed width, and the answer is checked against the relation.
//!
//! Any other case (an endomorphism of another order, no generator given, an answer that fails
//! its check) goes to lattice reduction: the integral LLL of Cohen, Algorithm 2.6.7, in
//! dimension 4, over `num_bigint`.

use crate::affine_glv::{MulWitness, WITNESS_COEFFICIENT_BITS};
use alloc::vec;
use alloc::vec::Vec;
use ark_ec::scalar_mul::glv::GLVConfig;
use ark_ec::short_weierstrass::{Affine, SWCurveConfig};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use num_bigint::{BigInt, Sign};
use num_traits::{One, Signed, ToPrimitive, Zero};
use ruint::Uint;

type U256 = Uint<256, 4>;
/// The integers of the Euclidean steps, in two's complement: the parts of the remainders are
/// below `2^130` in absolute value, their products below `2^262`
type Int = Uint<320, 5>;

/// The witness of `k p` for the check of `affine_glv::check_mul_witness`: the product by the
/// plain multiplication, and a short vector of the lattice of `k`. `None` (the querier computes
/// the product then) if the product is the point at infinity, or if no short enough vector was
/// found (it always is: the bound is well above the Minkowski bound).
pub fn mul_witness<C: SWCurveConfig + GLVConfig>(
    p: &Affine<C>,
    k: C::ScalarField,
) -> Option<MulWitness<C::BaseField>> {
    let product = p.mul_bigint(k.into_bigint()).into_affine();
    if product.infinity {
        return None;
    }
    let scalar = k.into_bigint();
    let coefficients = match (curve_endomorphism::<C>(), limbs_4(scalar.as_ref())) {
        (Some(endomorphism), Some(scalar)) => {
            let t = U256::from_limbs(scalar);
            euclidean_basis(&endomorphism, t)
                .and_then(|basis| shortest(&basis, witness_cost))
                .filter(|v| {
                    length(v).0 < 1 << WITNESS_COEFFICIENT_BITS
                        && is_in_lattice(&endomorphism, t, v)
                })
                .or_else(|| short_vector_4d(&endomorphism, scalar, WITNESS_COEFFICIENT_BITS))
        }
        // an order above 256 bits
        _ => {
            let big =
                |value: &<C::ScalarField as PrimeField>::BigInt| big_from_limbs(value.as_ref());
            short_vector_4d_by_reduction(
                &big(&scalar),
                &big(&C::LAMBDA.into_bigint()),
                &big(&C::ScalarField::MODULUS),
                WITNESS_COEFFICIENT_BITS,
            )
        }
    }?;
    Some(MulWitness {
        x: product.x,
        y: product.y,
        coefficients,
    })
}

/// The order and the eigenvalue of the curve, with a row of its decomposition matrix (vectors
/// `(x, y)` with `x + y λ ≡ 0`) for the generator if one of the two is one; `None` for an order
/// above 256 bits
fn curve_endomorphism<C: SWCurveConfig + GLVConfig>() -> Option<Endomorphism> {
    let limbs = |value: &<C::ScalarField as PrimeField>::BigInt| limbs_4(value.as_ref());
    let order = limbs(&C::ScalarField::MODULUS)?;
    let lambda = limbs(&C::LAMBDA.into_bigint())?;
    let [first, second] = [0, 2].map(|at| {
        let [(x_is_positive, x), (y_is_positive, y)] =
            [C::SCALAR_DECOMP_COEFFS[at], C::SCALAR_DECOMP_COEFFS[at + 1]];
        Some(Endomorphism::new(
            order,
            lambda,
            [(x_is_positive, limbs(&x)?), (y_is_positive, limbs(&y)?)],
        ))
    });
    match (first, second) {
        (Some(first), _) if first.has_generator() => Some(first),
        (_, Some(second)) if second.has_generator() => Some(second),
        (first, second) => first
            .or(second)
            .or_else(|| Some(Endomorphism::new(order, lambda, [(true, [0; 4]); 2]))),
    }
}

/// The limbs of an integer below `2^256`, the low one first
fn limbs_4(limbs: &[u64]) -> Option<[u64; 4]> {
    let (low, high) = limbs.split_at(limbs.len().min(4));
    if high.iter().any(|limb| *limb != 0) {
        return None;
    }
    let mut out = [0u64; 4];
    out[..low.len()].copy_from_slice(low);
    Some(out)
}

fn big_from_limbs(limbs: &[u64]) -> BigInt {
    let bytes: Vec<u8> = limbs.iter().flat_map(|limb| limb.to_le_bytes()).collect();
    BigInt::from_bytes_le(Sign::Plus, &bytes)
}

/// A prime group order `n` below `2^256` and the eigenvalue `λ` of an endomorphism of the
/// group, reduced, with what the Euclidean path of [`short_vector_4d`] needs when the
/// endomorphism has order 3
pub struct Endomorphism {
    order: U256,
    lambda: U256,
    /// `π = x + y ω` with `x + y λ ≡ 0 (mod n)` and `x² - x y + y² = n`, if there is one to use
    generator: Option<Eisenstein<320, 5>>,
}

impl Endomorphism {
    /// `order`, `lambda` and the parts `(x, y)` of a generator, each as a sign (`true`: not
    /// negative) and a magnitude, the low limb first: a vector with `x + y λ ≡ 0 (mod n)` of
    /// norm `x² - x y + y² = n`, as the first row of the matrix of a GLV decomposition is. A
    /// pair that is not one, or a `λ` with `λ² + λ + 1 ≢ 0`, leaves the lattice reduction to
    /// answer: it costs time, not answers.
    pub fn new(order: [u64; 4], lambda: [u64; 4], generator: [(bool, [u64; 4]); 2]) -> Self {
        let (order, lambda) = (U256::from_limbs(order), U256::from_limbs(lambda));
        let generator = Self::generator(&order, &lambda, generator);
        Self {
            order,
            lambda,
            generator,
        }
    }

    /// Minimize the cost of the recovery streams. Opposite lattice vectors
    /// negate the fixed-base scalar modulo the order and can have different digits.
    #[cfg(feature = "secp256k1-static-context")]
    pub(crate) fn recovery_vector(
        &self,
        t: [u64; 4],
        bits: usize,
        score: impl Fn(&[i128; 4]) -> (u32, bool),
    ) -> Option<[i128; 4]> {
        let scalar = U256::from_limbs(t);
        let bound = 1u128.checked_shl(bits as u32)?;
        let best = euclidean_basis(self, scalar)
            .and_then(|basis| shortest(&basis, |v| (score(v).0, length(v))))
            .filter(|v| length(v).0 < bound && is_in_lattice(self, scalar, v));
        let v = best.or_else(|| short_vector_4d(self, t, bits))?;
        Some(if score(&v).1 { v.map(|c| -c) } else { v })
    }

    /// Whether [`short_vector_4d`] takes the Euclidean path with it
    pub fn has_generator(&self) -> bool {
        self.generator.is_some()
    }

    fn generator(
        order: &U256,
        lambda: &U256,
        parts: [(bool, [u64; 4]); 2],
    ) -> Option<Eisenstein<320, 5>> {
        if order.is_zero() || lambda >= order {
            return None;
        }
        // λ² + λ + 1 ≡ 0
        let square = lambda.mul_mod(*lambda, *order);
        if !square
            .add_mod(*lambda, *order)
            .add_mod(U256::from(1u64), *order)
            .is_zero()
        {
            return None;
        }
        // the parts of a generator are below `2^129`: `x² - x y + y² >= 3 max(x², y²) / 4`
        let parts = parts.map(|(is_positive, magnitude)| {
            let magnitude = U256::from_limbs(magnitude);
            (magnitude.bit_len() <= 129).then_some((is_positive, magnitude))
        });
        let [Some((x_is_positive, x)), Some((y_is_positive, y))] = parts else {
            return None;
        };
        // x + y λ ≡ 0
        let residue = |is_positive: bool, magnitude: U256| {
            if is_positive || magnitude.is_zero() {
                magnitude
            } else {
                order.wrapping_sub(magnitude)
            }
        };
        let image = residue(y_is_positive, y)
            .mul_mod(*lambda, *order)
            .add_mod(residue(x_is_positive, x), *order);
        if !image.is_zero() {
            return None;
        }
        let signed = |is_positive: bool, magnitude: U256| {
            let magnitude: Int = resize(magnitude, false);
            if is_positive {
                magnitude
            } else {
                magnitude.wrapping_neg()
            }
        };
        let generator = Eisenstein([signed(x_is_positive, x), signed(y_is_positive, y)]);
        (generator.norm() == resize::<256, 4, 320, 5>(*order, false)).then_some(generator)
    }
}

/// Whether a two's complement integer is negative
fn is_negative<const BITS: usize, const LIMBS: usize>(value: &Uint<BITS, LIMBS>) -> bool {
    value.bit(BITS - 1)
}

fn magnitude<const BITS: usize, const LIMBS: usize>(value: Uint<BITS, LIMBS>) -> Uint<BITS, LIMBS> {
    if is_negative(&value) {
        value.wrapping_neg()
    } else {
        value
    }
}

/// The same integer at another width (both of whole limbs), read as two's complement if
/// `signed`: extended, or cut (the value must fit)
fn resize<const B: usize, const L: usize, const B2: usize, const L2: usize>(
    value: Uint<B, L>,
    signed: bool,
) -> Uint<B2, L2> {
    let fill = if signed && is_negative(&value) {
        u64::MAX
    } else {
        0
    };
    let mut limbs = [fill; L2];
    let shared = L.min(L2);
    limbs[..shared].copy_from_slice(&value.as_limbs()[..shared]);
    Uint::from_limbs(limbs)
}

/// The integer nearest to `numerator / denominator` (halves away from zero), for a signed
/// numerator and a positive denominator
fn div_round<const BITS: usize, const LIMBS: usize>(
    numerator: Uint<BITS, LIMBS>,
    denominator: Uint<BITS, LIMBS>,
) -> Uint<BITS, LIMBS> {
    let (mut quotient, remainder) = magnitude(numerator).div_rem(denominator);
    if remainder >= denominator.wrapping_sub(remainder) {
        quotient = quotient.wrapping_add(Uint::from(1u64));
    }
    if is_negative(&numerator) {
        quotient.wrapping_neg()
    } else {
        quotient
    }
}

/// `x + y ω` with `ω² + ω + 1 = 0`, the parts in two's complement
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Eisenstein<const BITS: usize, const LIMBS: usize>([Uint<BITS, LIMBS>; 2]);

impl<const BITS: usize, const LIMBS: usize> Eisenstein<BITS, LIMBS> {
    const ZERO: Self = Self([Uint::ZERO, Uint::ZERO]);

    fn integer(value: Uint<BITS, LIMBS>) -> Self {
        Self([value, Uint::ZERO])
    }

    fn is_zero(&self) -> bool {
        self.0[0].is_zero() && self.0[1].is_zero()
    }

    fn sub(&self, other: &Self) -> Self {
        Self([
            self.0[0].wrapping_sub(other.0[0]),
            self.0[1].wrapping_sub(other.0[1]),
        ])
    }

    /// `(x + y ω)(u + v ω) = (x u - y v) + (x v + y u - y v) ω`
    fn mul(&self, other: &Self) -> Self {
        let ([x, y], [u, v]) = (self.0, other.0);
        let yv = y.wrapping_mul(v);
        Self([
            x.wrapping_mul(u).wrapping_sub(yv),
            x.wrapping_mul(v)
                .wrapping_add(y.wrapping_mul(u))
                .wrapping_sub(yv),
        ])
    }

    /// The product by the conjugate `(u - v) - v ω` of `other`:
    /// `(x u - x v + y v) + (y u - x v) ω`
    fn mul_conjugate(&self, other: &Self) -> Self {
        let ([x, y], [u, v]) = (self.0, other.0);
        let xv = x.wrapping_mul(v);
        Self([
            x.wrapping_mul(u)
                .wrapping_sub(xv)
                .wrapping_add(y.wrapping_mul(v)),
            y.wrapping_mul(u).wrapping_sub(xv),
        ])
    }

    /// `x² - x y + y²`
    fn norm(&self) -> Uint<BITS, LIMBS> {
        let [x, y] = self.0;
        x.wrapping_sub(y)
            .wrapping_mul(x)
            .wrapping_add(y.wrapping_mul(y))
    }

    /// The larger of the absolute values of the parts
    fn size(&self) -> Uint<BITS, LIMBS> {
        magnitude(self.0[0]).max(magnitude(self.0[1]))
    }

    /// The element of `Z[ω]` nearest to `self / divisor` by its parts (each within a half, so
    /// the remainder has at most three quarters of the norm of the divisor), for a divisor
    /// of norm `norm`
    fn quotient(&self, divisor: &Self, norm: Uint<BITS, LIMBS>) -> Self {
        let scaled = self.mul_conjugate(divisor);
        Self([div_round(scaled.0[0], norm), div_round(scaled.0[1], norm)])
    }

    fn to<const B2: usize, const L2: usize>(self) -> Eisenstein<B2, L2> {
        Eisenstein(self.0.map(|part| resize(part, true)))
    }
}

/// More steps than the Euclidean algorithm takes on 130-bit parts (every step leaves at most
/// three quarters of the norm)
const MAX_STEPS: usize = 640;

/// The two vectors `(α, β)` of the lattice of `t` that the Euclidean algorithm on `(π, t)`
/// has where the remainders stop being the larger part, the one of the step before first: a
/// basis of the lattice over `Z[ω]`
fn euclidean_basis(endomorphism: &Endomorphism, t: U256) -> Option<[[Eisenstein<320, 5>; 2]; 2]> {
    let generator = endomorphism.generator?;
    // t modulo π, on integers wide enough for the products of a 256-bit `t` and a part of `π`
    let wide_generator: Eisenstein<448, 7> = generator.to();
    let wide_t = Eisenstein::integer(resize::<256, 4, 448, 7>(t, false));
    let quotient = wide_t.quotient(&wide_generator, resize(endomorphism.order, false));
    let remainder: Eisenstein<320, 5> = wide_t.sub(&quotient.mul(&wide_generator)).to();

    // r_i ≡ α_i t (mod π), from (0, π) and (1, t)
    let (mut previous, mut current) = (
        [Eisenstein::ZERO, generator],
        [Eisenstein::integer(Int::from(1u64)), remainder],
    );
    for _ in 0..MAX_STEPS {
        let [alpha, r] = current;
        if r.is_zero() || r.size() <= alpha.size() {
            return Some([previous, current]);
        }
        let quotient = previous[1].quotient(&r, r.norm());
        let next = [
            previous[0].sub(&quotient.mul(&alpha)),
            previous[1].sub(&quotient.mul(&r)),
        ];
        (previous, current) = (current, next);
    }
    None
}

/// The parts `[a, b, c, d]` of a vector `(a + b ω, c + d ω)`, if they fit
fn parts(vector: &[Eisenstein<320, 5>; 2]) -> Option<[i128; 4]> {
    let part = |value: Int| {
        let limbs = value.as_limbs();
        let low = ((u128::from(limbs[1]) << 64) | u128::from(limbs[0])) as i128;
        let fill = if low < 0 { u64::MAX } else { 0 };
        limbs[2..].iter().all(|limb| *limb == fill).then_some(low)
    };
    let [alpha, beta] = vector;
    Some([
        part(alpha.0[0])?,
        part(alpha.0[1])?,
        part(beta.0[0])?,
        part(beta.0[1])?,
    ])
}

/// How long a vector is for its use: the largest absolute value of its parts, then their sum
fn length(vector: &[i128; 4]) -> (u128, u128) {
    let sizes = vector.map(i128::unsigned_abs);
    (
        sizes.into_iter().max().unwrap_or(0),
        sizes.into_iter().fold(0, u128::saturating_add),
    )
}

/// Both halves of a vector times the unit `1 + ω` of order 6:
/// `(1 + ω)(x + y ω) = (x - y) + x ω`
fn turn(vector: [i128; 4]) -> [i128; 4] {
    let [a, b, c, d] = vector;
    [a - b, a, c - d, c]
}

/// Count field products in the regular affine loop. The first addition in an
/// occupied column fuses with the doubling, saving two products.
fn witness_cost(vector: &[i128; 4]) -> (u32, u128) {
    let size = length(vector).0;
    if size >= 1 << 66 || vector[..2] == [0, 0] {
        return (u32::MAX, size);
    }
    let mut occupied = 0u128;
    let mut additions = 0;
    for coefficient in vector {
        let mut k = coefficient.unsigned_abs();
        let mut bit = 0;
        while k != 0 {
            let zeros = k.trailing_zeros();
            bit += zeros;
            k >>= zeros;
            occupied |= 1u128 << bit;
            additions += 1;
            // Width-four wNAF rounds to the nearest multiple of 16.
            k = (k + 8) >> 4;
            bit += 4;
        }
    }
    (
        4 * (128 - occupied.leading_zeros()) + 3 * additions - 2 * occupied.count_ones(),
        size,
    )
}

/// The lowest-cost of the vectors `ε u`, `ε v` and `ε (u + ε' v)` over the units `ε`, `ε'` of
/// `Z[ω]`, for a basis `(u, v)` with parts below `2^100`; the shorter of `u` and `v` for
/// larger ones (the algorithm stopped in its first steps: a `t` that is a small element)
fn shortest<K: Ord>(
    basis: &[[Eisenstein<320, 5>; 2]; 2],
    cost: impl Fn(&[i128; 4]) -> K,
) -> Option<[i128; 4]> {
    const POLISHED: u128 = 1 << 100;
    let vectors = [parts(&basis[0]), parts(&basis[1])];
    let [Some(u), Some(v)] = vectors else {
        return vectors.into_iter().flatten().min_by_key(length);
    };
    if length(&u).0 >= POLISHED || length(&v).0 >= POLISHED {
        return [u, v].into_iter().min_by_key(length);
    }
    let mut best = u;
    let mut best_cost = cost(&u);
    let mut consider = |mut vector: [i128; 4]| {
        // Both costs are invariant under global negation.
        for _ in 0..3 {
            let score = cost(&vector);
            if vector != [0; 4] && score < best_cost {
                best_cost = score;
                best = vector;
            }
            vector = turn(vector);
        }
    };
    consider(u);
    consider(v);
    let mut turned = v;
    for _ in 0..6 {
        consider([
            u[0] + turned[0],
            u[1] + turned[1],
            u[2] + turned[2],
            u[3] + turned[3],
        ]);
        turned = turn(turned);
    }
    Some(best)
}

/// Whether `(a + b λ) t ≡ c + d λ (mod n)`
fn is_in_lattice(endomorphism: &Endomorphism, t: U256, vector: &[i128; 4]) -> bool {
    let (order, lambda) = (endomorphism.order, endomorphism.lambda);
    let residue = |value: i128| {
        let magnitude = U256::from(value.unsigned_abs()).reduce_mod(order);
        if value < 0 && !magnitude.is_zero() {
            order.wrapping_sub(magnitude)
        } else {
            magnitude
        }
    };
    let image = |x: i128, y: i128| residue(y).mul_mod(lambda, order).add_mod(residue(x), order);
    let [a, b, c, d] = *vector;
    image(a, b).mul_mod(t, order) == image(c, d)
}

/// The Euclidean path of [`short_vector_4d`]: `None` without a generator, and for an answer
/// that is not a vector of the lattice within the bound
fn short_vector_4d_by_euclid(
    endomorphism: &Endomorphism,
    t: U256,
    bits: usize,
) -> Option<[i128; 4]> {
    let bound = 1u128.checked_shl(bits as u32).unwrap_or(u128::MAX);
    let vector = shortest(&euclidean_basis(endomorphism, t)?, length)?;
    (vector != [0; 4] && length(&vector).0 < bound && is_in_lattice(endomorphism, t, &vector))
        .then_some(vector)
}

/// A non-zero vector `(a, b, c, d)` with `(a + b λ) t ≡ c + d λ (mod n)` and every coordinate
/// below `2^bits` in absolute value, for `t` reduced modulo `n` (the low limb first); `None`
/// if none that short is found. The lattice has determinant `n`, so it has a vector with
/// coordinates of about `n^(1/4)`: 64 or 65 bits for a 256-bit `n`.
pub fn short_vector_4d(endomorphism: &Endomorphism, t: [u64; 4], bits: usize) -> Option<[i128; 4]> {
    let t = U256::from_limbs(t);
    short_vector_4d_by_euclid(endomorphism, t, bits).or_else(|| {
        let big = |value: U256| big_from_limbs(value.as_limbs());
        short_vector_4d_by_reduction(
            &big(t),
            &big(endomorphism.lambda),
            &big(endomorphism.order),
            bits,
        )
    })
}

/// [`short_vector_4d`] by lattice reduction, for any `λ` and any order: the reduced basis
/// starts with a vector within `2^(3/4)` of the shortest in norm.
fn short_vector_4d_by_reduction(
    t: &BigInt,
    lambda: &BigInt,
    n: &BigInt,
    bits: usize,
) -> Option<[i128; 4]> {
    // the lattice: c ≡ a t + b λ t - d λ (mod n)
    let lambda_t = (lambda * t) % n;
    let minus_lambda = n - lambda;
    let basis = vec![
        vec![BigInt::one(), BigInt::zero(), t.clone(), BigInt::zero()],
        vec![BigInt::zero(), BigInt::one(), lambda_t, BigInt::zero()],
        vec![BigInt::zero(), BigInt::zero(), n.clone(), BigInt::zero()],
        vec![BigInt::zero(), BigInt::zero(), minus_lambda, BigInt::one()],
    ];
    let reduced = lll(basis);
    let shortest = reduced
        .iter()
        .filter(|v| v.iter().any(|x| !x.is_zero()))
        .min_by_key(|v| v.iter().map(|x| x.abs()).max().unwrap())?;
    let bound = BigInt::one() << bits;
    if shortest.iter().any(|x| x.abs() >= bound) {
        return None;
    }
    Some([
        shortest[0].to_i128()?,
        shortest[1].to_i128()?,
        shortest[2].to_i128()?,
        shortest[3].to_i128()?,
    ])
}

/// Floor division
fn div_floor(a: &BigInt, b: &BigInt) -> BigInt {
    let (q, rem) = (a / b, a % b);
    if !rem.is_zero() && (rem.is_negative() != b.is_negative()) {
        q - BigInt::one()
    } else {
        q
    }
}

/// The nearest integer to `a / b` for `b > 0`
fn div_round_big(a: &BigInt, b: &BigInt) -> BigInt {
    div_floor(&(a * 2u32 + b), &(b * 2u32))
}

/// An LLL-reduced basis of the lattice spanned by `b` (linearly independent integer vectors):
/// Cohen, A Course in Computational Algebraic Number Theory, Algorithm 2.6.7 (integral LLL),
/// with `delta = 3/4`. `d[i]` is the Gram determinant of the first `i` vectors (`d[0] = 1`),
/// `lambda[k][j]` the scaled Gram-Schmidt coefficient `mu[k][j] d[j + 1]`.
// the index loops follow the algorithm's statement
#[allow(clippy::needless_range_loop)]
fn lll(mut b: Vec<Vec<BigInt>>) -> Vec<Vec<BigInt>> {
    let n = b.len();
    let dot = |x: &[BigInt], y: &[BigInt]| -> BigInt { x.iter().zip(y).map(|(p, q)| p * q).sum() };
    let mut d = vec![BigInt::zero(); n + 1];
    d[0] = BigInt::one();
    d[1] = dot(&b[0], &b[0]);
    let mut lambda = vec![vec![BigInt::zero(); n]; n];
    let mut k = 1usize;
    let mut kmax = 0usize;

    fn red(k: usize, l: usize, b: &mut [Vec<BigInt>], d: &[BigInt], lambda: &mut [Vec<BigInt>]) {
        if (&lambda[k][l] * 2u32).abs() > d[l + 1] {
            let q = div_round_big(&lambda[k][l], &d[l + 1]);
            for i in 0..b[k].len() {
                let subtrahend = &q * &b[l][i];
                b[k][i] -= subtrahend;
            }
            let subtrahend = &q * &d[l + 1];
            lambda[k][l] -= subtrahend;
            for i in 0..l {
                let subtrahend = &q * &lambda[l][i];
                lambda[k][i] -= subtrahend;
            }
        }
    }

    while k < n {
        if k > kmax {
            kmax = k;
            for j in 0..=k {
                let mut u = dot(&b[k], &b[j]);
                for i in 0..j {
                    u = (&d[i + 1] * &u - &lambda[k][i] * &lambda[j][i]) / &d[i];
                }
                if j < k {
                    lambda[k][j] = u;
                } else {
                    assert!(!u.is_zero(), "the vectors are linearly dependent");
                    d[k + 1] = u;
                }
            }
        }
        loop {
            red(k, k - 1, &mut b, &d, &mut lambda);
            let lhs = &d[k + 1] * &d[k - 1] * 4u32;
            let rhs = &d[k] * &d[k] * 3u32 - &lambda[k][k - 1] * &lambda[k][k - 1] * 4u32;
            if lhs < rhs {
                // swap b[k] and b[k - 1], and update the Gram-Schmidt data
                b.swap(k, k - 1);
                for j in 0..k - 1 {
                    let t = lambda[k][j].clone();
                    lambda[k][j] = lambda[k - 1][j].clone();
                    lambda[k - 1][j] = t;
                }
                let lam = lambda[k][k - 1].clone();
                let big_b = (&d[k - 1] * &d[k + 1] + &lam * &lam) / &d[k];
                for i in k + 1..=kmax {
                    let t = lambda[i][k].clone();
                    lambda[i][k] = (&d[k + 1] * &lambda[i][k - 1] - &lam * &t) / &d[k];
                    lambda[i][k - 1] = (&big_b * &t + &lam * &lambda[i][k]) / &d[k + 1];
                }
                d[k] = big_b;
                k = k.max(2) - 1;
            } else {
                break;
            }
        }
        for l in (0..k.saturating_sub(1)).rev() {
            red(k, l, &mut b, &d, &mut lambda);
        }
        k += 1;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_integer::Integer;

    fn big(value: U256) -> BigInt {
        big_from_limbs(value.as_limbs())
    }

    /// The relation by `num_bigint`, apart from the path's own check
    fn assert_in_lattice(endomorphism: &Endomorphism, t: U256, vector: &[i128; 4]) {
        let (n, lambda, t) = (big(endomorphism.order), big(endomorphism.lambda), big(t));
        let [a, b, c, d] = vector.map(BigInt::from);
        let difference = (a + b * &lambda) * t - (c + d * &lambda);
        assert!(difference.mod_floor(&n).is_zero(), "{vector:?}");
        assert_ne!(*vector, [0; 4]);
    }

    fn scalars<F: PrimeField>(extra: usize) -> Vec<F> {
        let mut rng = ark_std::test_rng();
        let mut scalars: Vec<F> = (0..=17u64).map(F::from).collect();
        scalars.extend((1..=17u64).map(|k| -F::from(k)));
        scalars.extend((0..=255u64).map(|bit| F::from(2u64).pow([bit])));
        scalars.extend((1..=255u64).map(|bit| F::from(2u64).pow([bit]) - F::ONE));
        scalars.extend((0..extra).map(|_| F::rand(&mut rng)));
        scalars
    }

    /// The Euclidean path answers every scalar, within 66 bits, with vectors of the lattice no
    /// longer than twice the lattice reduction's; returns the largest length in bits
    fn check<F: PrimeField>(endomorphism: &Endomorphism, extra: usize) -> u32 {
        assert!(endomorphism.has_generator());
        let lambda = F::from_le_bytes_mod_order(&endomorphism.lambda.to_le_bytes::<32>());
        assert!((lambda.square() + lambda + F::ONE).is_zero());
        let mut scalars = scalars::<F>(extra);
        // the elements of `Z[λ]` near the eigenvalue and the generator
        let [x, y] = endomorphism.generator.unwrap().0.map(|part| {
            let size = F::from_le_bytes_mod_order(&magnitude(part).to_le_bytes::<40>());
            if is_negative(&part) {
                -size
            } else {
                size
            }
        });
        scalars.extend([
            lambda,
            -lambda,
            lambda + F::ONE,
            lambda - F::ONE,
            lambda.square(),
            lambda * F::from(3u64) + F::from(5u64),
            x,
            y,
            x + F::ONE,
            x * y,
            (lambda + F::from(2u64)).inverse().unwrap(),
        ]);
        let mut longest = 0;
        for k in scalars {
            let t = limbs_4(k.into_bigint().as_ref()).unwrap();
            let t = U256::from_limbs(t);
            let vector = short_vector_4d_by_euclid(endomorphism, t, 66)
                .unwrap_or_else(|| panic!("no vector for {k}"));
            assert_in_lattice(endomorphism, t, &vector);
            let reduced = short_vector_4d_by_reduction(
                &big(t),
                &big(endomorphism.lambda),
                &big(endomorphism.order),
                WITNESS_COEFFICIENT_BITS,
            )
            .unwrap();
            assert_in_lattice(endomorphism, t, &reduced);
            assert!(
                length(&vector).0 <= 2 * length(&reduced).0,
                "{vector:?} {reduced:?}"
            );
            assert_eq!(
                short_vector_4d(endomorphism, t.into_limbs(), WITNESS_COEFFICIENT_BITS),
                Some(vector)
            );
            longest = longest.max(128 - length(&vector).0.leading_zeros());
        }
        longest
    }

    #[test]
    fn the_euclidean_path_answers_the_curves() {
        use crate::{bls12_381, bn254};
        let longest = [
            check::<bn254::Fr>(
                &curve_endomorphism::<bn254::curves::g1::Config>().unwrap(),
                2000,
            ),
            check::<bn254::Fr>(
                &curve_endomorphism::<bn254::curves::g2::Config>().unwrap(),
                200,
            ),
            check::<bls12_381::Fr>(
                &curve_endomorphism::<bls12_381::curves::g1::Config>().unwrap(),
                2000,
            ),
            check::<bls12_381::Fr>(
                &curve_endomorphism::<bls12_381::curves::g2::Config>().unwrap(),
                200,
            ),
            check::<ark_test_curves::secp256k1::Fr>(
                &crate::secp256k1::oracle_implementations::witness::endomorphism(),
                2000,
            ),
        ];
        // a quarter of the bits of the orders
        assert_eq!(longest, [64; 5]);
    }

    /// Without a generator (a pair that is not one, an eigenvalue of another order) the
    /// lattice reduction answers
    #[test]
    fn the_lattice_reduction_answers_the_rest() {
        let curve = curve_endomorphism::<crate::bn254::curves::g1::Config>().unwrap();
        let (order, lambda) = (curve.order.into_limbs(), curve.lambda.into_limbs());
        let [x, y] = curve.generator.unwrap().0;
        let part = |value: Int| {
            let limbs = magnitude(value).into_limbs();
            (
                !is_negative(&value),
                [limbs[0], limbs[1], limbs[2], limbs[3]],
            )
        };
        assert!(Endomorphism::new(order, lambda, [part(x), part(y)]).has_generator());
        let t = U256::from(0x1234_5678_9abc_def0_1122_3344_5566_7788u128);
        let mut others: Vec<Endomorphism> = [
            // not of norm `n`: twice the generator
            [part(x.wrapping_add(x)), part(y.wrapping_add(y))],
            // not in the kernel
            [part(y), part(x)],
            [part(x.wrapping_add(Int::from(1u64))), part(y)],
            // too large
            [(true, [0, 0, 2, 0]), part(y)],
            [(true, [0; 4]), (true, [0; 4])],
        ]
        .into_iter()
        .map(|generator| Endomorphism::new(order, lambda, generator))
        .collect();
        // an eigenvalue of order 2
        let mut minus_one = order;
        minus_one[0] -= 1;
        others.push(Endomorphism::new(order, minus_one, [part(x), part(y)]));
        for endomorphism in others {
            assert!(!endomorphism.has_generator());
            assert_eq!(short_vector_4d_by_euclid(&endomorphism, t, 80), None);
            let vector = short_vector_4d(&endomorphism, t.into_limbs(), 80).unwrap();
            assert_in_lattice(&endomorphism, t, &vector);
        }
    }

    /// The division of the Euclidean steps
    #[test]
    fn rounded_division() {
        let int = |value: i64| {
            let size = Int::from(value.unsigned_abs());
            if value < 0 {
                size.wrapping_neg()
            } else {
                size
            }
        };
        for (numerator, denominator, quotient) in [
            (0, 7, 0),
            (3, 7, 0),
            (4, 7, 1),
            (-3, 7, 0),
            (-4, 7, -1),
            (7, 2, 4),
            (-7, 2, -4),
            (10, 4, 3),
            (-10, 4, -3),
            (9, 4, 2),
            (-9, 4, -2),
            (i64::MIN + 1, 1, i64::MIN + 1),
        ] {
            assert_eq!(div_round(int(numerator), int(denominator)), int(quotient));
        }
    }

    /// The products of `Z[ω]` against the norm and the conjugate
    #[test]
    fn eisenstein_products() {
        let int = |value: i64| {
            let size = Int::from(value.unsigned_abs());
            if value < 0 {
                size.wrapping_neg()
            } else {
                size
            }
        };
        let element = |x: i64, y: i64| Eisenstein([int(x), int(y)]);
        let omega = element(0, 1);
        // ω² = -1 - ω, ω³ = 1
        assert_eq!(omega.mul(&omega), element(-1, -1));
        assert_eq!(omega.mul(&omega).mul(&omega), element(1, 0));
        for (x, y, u, v) in [
            (3, -5, 7, 2),
            (-11, 4, -6, -9),
            (1, 0, 0, 1),
            (12345, -678, -91, 23),
        ] {
            let (left, right) = (element(x, y), element(u, v));
            let conjugate = element(u - v, -v);
            assert_eq!(left.mul_conjugate(&right), left.mul(&conjugate));
            assert_eq!(right.mul(&conjugate), Eisenstein::integer(right.norm()));
            assert_eq!(
                left.mul(&right).norm(),
                left.norm().wrapping_mul(right.norm())
            );
            assert_eq!(left.mul(&right), right.mul(&left));
        }
    }
}
