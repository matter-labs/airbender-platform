//! The prover of a checked loop: the accumulators and the quotient, by polynomial arithmetic
//! over arkworks' field. Nothing here is trusted: the check decides.

use super::check::{Element, Lines, Statement};
use super::schedule::{groups, MODULUS_DEGREE, STRIDE};
use alloc::vec;
use alloc::vec::Vec;
use ark_ff::{AdditiveGroup as _, BigInt, Field as _, Fp, MontBackend, MontConfig};

type F<T, const N: usize> = Fp<MontBackend<T, N>, N>;

/// The element with the Montgomery limbs `limbs`
fn lift<T: MontConfig<N>, const N: usize>(limbs: &[u64; N]) -> F<T, N> {
    Fp::new_unchecked(BigInt(*limbs))
}

fn multiply<T: MontConfig<N>, const N: usize>(a: &[F<T, N>], b: &[F<T, N>]) -> Vec<F<T, N>> {
    let mut product = vec![F::<T, N>::ZERO; a.len() + b.len() - 1];
    for (i, a) in a.iter().enumerate() {
        for (j, b) in b.iter().enumerate() {
            product[i + j] += *a * b;
        }
    }
    product
}

/// The accumulators of a loop, and the quotients of its relations
pub(crate) struct Trace<T: MontConfig<N>, const N: usize> {
    /// The accumulator after each group of steps
    pub(crate) committed: Vec<Element<N>>,
    /// `(T_g - G_(g+1)) / P` for each group
    quotients: Vec<Vec<F<T, N>>>,
}

impl<T: MontConfig<N>, const N: usize> Trace<T, N> {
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
                    value = multiply(&value, &value);
                }
                for line_slot in slot..slot + step.lines as usize {
                    for pair in 0..statement.lines.pairs() {
                        value = multiply(&value, &line(pair, line_slot));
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
