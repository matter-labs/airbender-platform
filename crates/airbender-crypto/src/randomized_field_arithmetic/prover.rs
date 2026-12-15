//! The prover of a checked loop: the accumulators and the quotient, by polynomial arithmetic
//! over arkworks' field. Nothing here is trusted: the check decides.

use super::check::{Element, Lines, Statement};
use super::schedule::{groups, MODULUS_DEGREE, STRIDE};
use alloc::vec;
use alloc::vec::Vec;
use ark_ff::{AdditiveGroup as _, BigInt, Field as _, Fp, MontBackend, MontConfig, Zero as _};
use core::cell::RefCell;

type F<T, const N: usize> = Fp<MontBackend<T, N>, N>;

/// The element with the Montgomery limbs `limbs`
fn lift<T: MontConfig<N>, const N: usize>(limbs: &[u64; N]) -> F<T, N> {
    Fp::new_unchecked(BigInt(*limbs))
}

/// The product of two polynomials
fn multiply<T: MontConfig<N>, const N: usize>(a: &[F<T, N>], b: &[F<T, N>]) -> Vec<F<T, N>> {
    let mut product = vec![F::<T, N>::ZERO; a.len() + b.len() - 1];
    for (i, a) in a.iter().enumerate() {
        for (j, b) in b.iter().enumerate() {
            product[i + j] += *a * b;
        }
    }
    product
}

/// `a[0] b[0] + a[1] b[1]` with one reduction for the two products
fn sum_of_two<T: MontConfig<N>, const N: usize>(a: [F<T, N>; 2], b: [F<T, N>; 2]) -> F<T, N> {
    F::<T, N>::sum_of_products(&a, &b)
}

/// The product by a polynomial of few terms (a line: one, or a constant, and four more): its
/// zero coefficients take no part, a coefficient of one adds the other polynomial as it is,
/// and the others go in pairs, the two products of a coefficient of the result reduced
/// together
fn multiply_by_sparse<T: MontConfig<N>, const N: usize>(
    a: &[F<T, N>],
    sparse: &[F<T, N>],
) -> Vec<F<T, N>> {
    let zero = F::<T, N>::ZERO;
    let mut product = vec![zero; a.len() + sparse.len() - 1];
    let mut terms = Vec::with_capacity(sparse.len());
    for (j, b) in sparse.iter().enumerate() {
        if *b == F::<T, N>::ONE {
            for (coefficient, a) in product[j..j + a.len()].iter_mut().zip(a) {
                *coefficient += a;
            }
        } else if !b.is_zero() {
            terms.push((j, *b));
        }
    }
    for pair in terms.chunks(2) {
        match pair {
            [(low, first), (high, second)] => {
                // `a[k - low] first + a[k - high] second`, where there are such coefficients
                for k in *low..high + a.len() {
                    let of_first = if k - low < a.len() { a[k - low] } else { zero };
                    let of_second = if k >= *high { a[k - high] } else { zero };
                    product[k] += sum_of_two([of_first, of_second], [*first, *second]);
                }
            }
            [(j, b)] => {
                for (coefficient, a) in product[*j..j + a.len()].iter_mut().zip(a) {
                    *coefficient += *a * b;
                }
            }
            _ => unreachable!("a chunk of two"),
        }
    }
    product
}

/// The square of a polynomial: every product of two different coefficients once (in pairs
/// reduced together), doubled
fn square<T: MontConfig<N>, const N: usize>(a: &[F<T, N>]) -> Vec<F<T, N>> {
    let mut product = vec![F::<T, N>::ZERO; 2 * a.len() - 1];
    for (k, coefficient) in product.iter_mut().enumerate() {
        // the pairs `i < j` with `i + j = k`
        let first = k.saturating_sub(a.len() - 1);
        let mut i = first;
        while 2 * (i + 1) < k {
            *coefficient += sum_of_two([a[i], a[i + 1]], [a[k - i], a[k - i - 1]]);
            i += 2;
        }
        if 2 * i < k {
            *coefficient += a[i] * a[k - i];
        }
        coefficient.double_in_place();
        if k % 2 == 0 {
            *coefficient += a[k / 2].square();
        }
    }
    product
}

/// What a trace is a function of, apart from the curve: the pairs with their points and
/// every coefficient of their lines, and the witness. A line normalized to one has the mark
/// (no element: the limbs of an element are below the modulus) for its constant.
pub(crate) fn key<const N: usize, L: Lines<N>>(statement: &Statement<'_, N, L>) -> Vec<[u64; N]> {
    const { assert!(N != 0) };
    let word = |value: usize| {
        let mut limbs = [0u64; N];
        limbs[0] = value as u64;
        limbs
    };
    let mark = [u64::MAX; N];
    let (curve, lines) = (statement.curve, statement.lines);
    let slots: usize = curve.steps.iter().map(|step| step.lines as usize).sum();
    let mut key = vec![word(core::ptr::from_ref(curve).addr()), word(lines.pairs())];
    for pair in 0..lines.pairs() {
        key.extend(lines.point(pair).map(|factor| *factor));
        for slot in 0..slots {
            let (constant, first, second) = lines.line(pair, slot);
            match constant {
                Some(constant) => key.extend(constant.map(|part| *part)),
                None => key.push(mark),
            }
            key.extend(first.map(|part| *part));
            key.extend(second.map(|part| *part));
        }
    }
    match statement.witness {
        Some(witness) => {
            for element in witness {
                key.extend_from_slice(element);
            }
        }
        None => key.push(mark),
    }
    key
}

/// The trace of a loop, with the statement it is of
pub(crate) struct Kept<T: MontConfig<N>, const N: usize> {
    pub(crate) key: Vec<[u64; N]>,
    pub(crate) trace: Trace<T, N>,
}

/// The place of the trace between the two queries of a loop: the accumulators query leaves it
/// there and the quotient query takes it, so that it is computed once. Each curve has one per
/// thread (the two queries of a loop come from one thread, its querier's), so loops answered
/// on different threads do not meet. A trace that another loop of the thread replaced is
/// computed again (it is taken only by its own statement, see [`key`]), and a loop that never
/// asks for its quotient leaves one trace until the next one, or the end of the thread.
pub(crate) struct Slot<T: MontConfig<N>, const N: usize>(RefCell<Option<Kept<T, N>>>);

impl<T: MontConfig<N>, const N: usize> Slot<T, N> {
    pub(crate) const fn new() -> Self {
        Self(RefCell::new(None))
    }

    /// Leaves the trace, in place of the one that was there
    pub(crate) fn put(&self, kept: Kept<T, N>) {
        self.0.replace(Some(kept));
    }

    /// Takes the trace out, if there is one and it is of the statement of `key`
    pub(crate) fn take(&self, key: &[[u64; N]]) -> Option<Trace<T, N>> {
        let kept = self.0.take()?;
        (kept.key == key).then_some(kept.trace)
    }
}

/// The accumulators of a loop, and the quotients of its relations
pub(crate) struct Trace<T: MontConfig<N>, const N: usize> {
    /// The accumulator after each group of steps
    pub(crate) committed: Vec<Element<N>>,
    /// `(T_g - G_(g+1)) / P` for each group
    quotients: Vec<Vec<F<T, N>>>,
}

impl<T: MontConfig<N>, const N: usize> Trace<T, N> {
    /// The trace of no loop
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            committed: Vec::new(),
            quotients: Vec::new(),
        }
    }

    pub(crate) fn new<L: Lines<N>>(statement: &Statement<'_, N, L>) -> Self {
        let curve = statement.curve;
        let xi = lift::<T, N>(&curve.field.xi);
        // `(a + b u) w^k` with `u = w^6 - xi`, added to `polynomial`
        let add_term = |polynomial: &mut [F<T, N>], k: usize, a: F<T, N>, b: F<T, N>| {
            polynomial[k] += a - xi * b;
            polynomial[k + 6] += b;
        };
        let polynomial = |element: &Element<N>| {
            let mut polynomial = vec![F::<T, N>::ZERO; 12];
            for j in 0..6 {
                add_term(
                    &mut polynomial,
                    j,
                    lift(&element[2 * j]),
                    lift(&element[2 * j + 1]),
                );
            }
            polynomial
        };
        let line = |pair: usize, slot: usize| {
            let (constant, first, second) = statement.lines.line(pair, slot);
            let [g1, g2] = statement.lines.point(pair).map(lift::<T, N>);
            let [k1, k2] = curve.line_powers;
            let mut polynomial = vec![F::<T, N>::ZERO; 10];
            match constant {
                Some([a, b]) => add_term(&mut polynomial, 0, lift(a), lift(b)),
                None => polynomial[0] += F::<T, N>::ONE,
            }
            add_term(
                &mut polynomial,
                k1,
                lift(first[0]) * g1,
                lift(first[1]) * g1,
            );
            add_term(
                &mut polynomial,
                k2,
                lift(second[0]) * g2,
                lift(second[1]) * g2,
            );
            polynomial
        };
        let witness = statement.witness.map(|witness| witness.map(polynomial));

        // P(w) = w^12 - 2 xi w^6 + xi² + 1
        let (middle, constant) = (xi.double(), xi.square() + F::<T, N>::ONE);
        let mut previous = match &witness {
            Some([start, _]) => start.clone(),
            None => vec![F::<T, N>::ONE],
        };
        let mut committed = Vec::new();
        let mut quotients = Vec::new();
        let mut slot = 0;
        for group in 0..groups(curve.steps.len()) {
            let mut value = previous;
            let first = STRIDE * group;
            for step in &curve.steps[first..(first + STRIDE).min(curve.steps.len())] {
                if step.square {
                    value = square(&value);
                }
                for line_slot in slot..slot + step.lines as usize {
                    for pair in 0..statement.lines.pairs() {
                        value = multiply_by_sparse(&value, &line(pair, line_slot));
                    }
                }
                slot += step.lines as usize;
                if let (Some([start, inverse]), true) = (&witness, step.witness != 0) {
                    let factor = if step.witness > 0 { start } else { inverse };
                    value = multiply(&value, factor);
                }
            }
            // the division by `P`: the remainder is left in the low coefficients
            value.resize(value.len().max(MODULUS_DEGREE), F::<T, N>::ZERO);
            let mut quotient = vec![F::<T, N>::ZERO; value.len() - MODULUS_DEGREE];
            for i in (MODULUS_DEGREE..value.len()).rev() {
                let top = value[i];
                quotient[i - MODULUS_DEGREE] = top;
                value[i - 6] += middle * top;
                value[i - MODULUS_DEGREE] -= constant * top;
            }
            value.truncate(MODULUS_DEGREE);
            // the element of the remainder: the inverse of `polynomial`
            let mut element = [[0u64; N]; 12];
            for j in 0..6 {
                element[2 * j] = (value[j] + xi * value[j + 6]).0 .0;
                element[2 * j + 1] = value[j + 6].0 .0;
            }
            committed.push(element);
            quotients.push(quotient);
            previous = value;
        }
        Self {
            committed,
            quotients,
        }
    }

    /// The quotient of the relations combined by `rho`, as `len` coefficients
    pub(crate) fn quotient(&self, rho: &[u64; N], len: usize) -> Vec<[u64; N]> {
        let rho = lift::<T, N>(rho);
        let mut combined = vec![F::<T, N>::ZERO; len];
        for quotient in &self.quotients {
            assert!(quotient.len() <= len, "the quotient is within its bound");
            for coefficient in &mut combined {
                *coefficient *= rho;
            }
            for (coefficient, term) in combined.iter_mut().zip(quotient) {
                *coefficient += term;
            }
        }
        combined.into_iter().map(|c| c.0 .0).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::FqConfig;
    use ark_ff::UniformRand;

    type Fq = F<FqConfig, 4>;

    fn polynomial(len: usize, rng: &mut impl ark_std::rand::Rng) -> Vec<Fq> {
        (0..len).map(|_| Fq::rand(rng)).collect()
    }

    #[test]
    fn the_square_is_the_product_by_itself() {
        let mut rng = ark_std::test_rng();
        for len in [1, 2, 3, 12, 23, 41, 64] {
            let a = polynomial(len, &mut rng);
            assert_eq!(square(&a), multiply(&a, &a));
        }
    }

    #[test]
    fn the_sparse_product_is_the_product() {
        let mut rng = ark_std::test_rng();
        for len in [1, 12, 23, 52] {
            let a = polynomial(len, &mut rng);
            // a line normalized to one, a line with a constant, a dense factor, one and zero
            let mut normalized = vec![Fq::ZERO; 10];
            normalized[0] = Fq::ONE;
            let mut general = vec![Fq::ZERO; 10];
            general[0] = Fq::rand(&mut rng);
            general[6] = Fq::rand(&mut rng);
            for at in [1, 7, 3, 9] {
                normalized[at] = Fq::rand(&mut rng);
                general[at] = Fq::rand(&mut rng);
            }
            let dense = polynomial(10, &mut rng);
            let factors: [Vec<Fq>; 6] = [
                normalized,
                general,
                dense,
                vec![Fq::ONE],
                vec![Fq::ZERO; 3],
                vec![Fq::ZERO, Fq::ONE, Fq::ONE],
            ];
            for factor in factors {
                assert_eq!(multiply_by_sparse(&a, &factor), multiply(&a, &factor));
            }
        }
    }

    /// A trace is taken once, and by its own statement only
    #[test]
    fn the_slot_gives_a_trace_to_its_statement_once() {
        let slot = Slot::<FqConfig, 4>::new();
        let trace = |mark: u64| Trace::<FqConfig, 4> {
            committed: vec![[[mark; 4]; 12]],
            quotients: Vec::new(),
        };
        let (first, second) = (vec![[1u64; 4], [2; 4]], vec![[1u64; 4], [3; 4]]);
        assert!(slot.take(&first).is_none());

        slot.put(Kept {
            key: first.clone(),
            trace: trace(7),
        });
        assert_eq!(slot.take(&first).unwrap().committed[0][0], [7; 4]);
        assert!(slot.take(&first).is_none());

        // another statement does not get it, and it is gone then
        slot.put(Kept {
            key: first.clone(),
            trace: trace(7),
        });
        assert!(slot.take(&second).is_none());
        assert!(slot.take(&first).is_none());

        // a later trace replaces an earlier one
        slot.put(Kept {
            key: first.clone(),
            trace: trace(7),
        });
        slot.put(Kept {
            key: second.clone(),
            trace: trace(8),
        });
        assert!(slot.take(&first).is_none());
        slot.put(Kept {
            key: second.clone(),
            trace: trace(8),
        });
        assert_eq!(slot.take(&second).unwrap().committed[0][0], [8; 4]);
    }
}
