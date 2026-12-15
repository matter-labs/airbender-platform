//! Miller loops checked by randomized field arithmetic: the loop is not computed in `Fq12`.
//! The prover supplies the accumulator after every step, and the verifier checks all the
//! steps at once as one polynomial identity over the base field, at a random point.
//!
//! The technique is that of A. Novakovic and L. Eagen, "On Proving Pairings",
//! <https://eprint.iacr.org/2024/640> (the same paper as the residue witness that replaces the
//! final exponentiation, `crate::oracle_common::residue_witness`), Section 6: the products of
//! the extension field are checked as products of polynomials, with one quotient for all of
//! them, at a random point; Section 6.1: a relation may span several steps of the loop
//! ([`schedule::STRIDE`]); Algorithm 9: the loop with the residue witness in it. The arrangement here (one quotient for the whole loop, the transcript, the
//! evaluation on the tower basis) is this crate's.
//!
//! # The identity
//!
//! `Fq12 = Fq[w] / P(w)` with `P(w) = (w^6 - a)² + 1`, for the tower `Fq2 = Fq[u] / (u² + 1)`,
//! `Fq6 = Fq2[v] / (v³ - ξ)`, `Fq12 = Fq6[w] / (w² - v)` with `ξ = a + u`: `w^6 = ξ`, so
//! `u = w^6 - a`. An element is taken as the polynomial of degree below 12 that this
//! substitution makes of its tower coefficients, and a line as the one of degree at most 9.
//!
//! A loop is a list of steps `f <- f^e * (lines) * (witness factor)`, `e` one or two (see
//! [`schedule::Step`]). With `G_0` the start of the accumulator (one, or the residue witness
//! the loop is started at) and `G_1 ... G_M` the accumulators the prover commits to (after
//! every [`schedule::STRIDE`] steps), `T_g` is the polynomial that the steps of the group `g`
//! make of `G_g`, with no reduction. The accumulators are right exactly if `P` divides every
//! `T_g - G_(g+1)`. For a challenge `rho` the prover sends the quotient `Q` of
//!
//! `Σ_g rho^(M - 1 - g) (T_g - G_(g+1)) = Q P`
//!
//! and the verifier checks this equation at a challenge `z`: twelve products per committed
//! accumulator, one product per squaring, and a few per line, all in `Fq`.
//!
//! # Soundness
//!
//! If some `T_g - G_(g+1)` is not a multiple of `P`, the left side modulo `P` is a non-zero
//! polynomial in `rho` over the field `Fq12`, of degree below `M`: at most `M - 1` values of
//! `rho` make it a multiple of `P`. For any other `rho` and any `Q` the two sides differ as
//! polynomials of degree at most `D` (the degree of a `T_g`,
//! [`schedule::max_relation_degree`]), and agree at no more than `D` points. A wrong loop
//! passes with probability at most `(M - 1 + D) / 2^b` over the two challenges, `b` the bits of
//! a challenge (256 for bls12-381, 253 for bn254), in the random oracle model for the hash of
//! [`transcript`]: `rho` is drawn from the statement and the accumulators, `z` from that and
//! the quotient. The statement is everything the lines are functions of ([`Lines::absorb`]).
//!
//! The check says that `G_M` is the value of the loop as the steps define it. What the loop
//! value means (the residue witness check, or the exact final exponentiation) is the caller's,
//! as for a computed loop.
//!
//! # The prover
//!
//! The prover (`prover`, with `oracle_implementations`) is an oracle in the process of the
//! querier: it reads the lines of the request where they are, so the prepared `G2` points are
//! not sent. A run that records the advice of a guest is such a querier.

pub(crate) mod check;
#[cfg(any(feature = "oracle_implementations", test))]
pub(crate) mod prover;
pub(crate) mod schedule;
pub(crate) mod transcript;

pub mod bls12_381;
pub mod bn254;

use self::check::{holds, Curve, Element, Lines, Statement};
use self::schedule::{groups, quotient_len, MAX_QUOTIENT, MAX_STEPS};
use self::transcript::{challenge, Transcript};
use crate::hints::{send_field_hint_query, FieldHintOp};
use airbender_oracle::{MemoryOracle, OracleError};
use core::mem::MaybeUninit;

/// The operand of the two hint queries of a checked loop
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct LoopRequest<const N: usize> {
    /// The address of the lines of the loop: the [`Lines`] value of the curve
    lines: usize,
    /// The address of the start of the accumulator and its inverse, `[Element<N>; 2]`; zero
    /// for a loop that starts at one
    witness: usize,
    /// The challenge that combines the steps, for the quotient
    rho: [u64; N],
}

/// Receives `dst.len()` field elements of the answer to the current query, each as its limbs,
/// and checks that they are canonical
fn read_elements<'a, O: MemoryOracle, const N: usize>(
    oracle: &mut O,
    dst: &'a mut [MaybeUninit<[u64; N]>],
    curve: &Curve<N>,
) -> Result<&'a [[u64; N]], O::Error> {
    // SAFETY: `dst` is valid for writes of its `2 N` words an element, and aligned for them
    unsafe { oracle.write_words(dst.as_mut_ptr().cast::<u32>(), 2 * N * dst.len())? };
    // SAFETY: every element was just written, and `MaybeUninit<T>` has the layout of `T`
    let elements = unsafe { &*(core::ptr::from_ref(dst) as *const [[u64; N]]) };
    for element in elements {
        if !crate::lazy_fp::is_canonical(element, &curve.field.params) {
            return Err(O::Error::new("the hint is not a canonical field element"));
        }
    }
    Ok(elements)
}

/// The value of the Miller loop of `statement`: the accumulator after its last step, as the
/// prover of `oracle` gives it and the check of the module accepts it.
///
/// # Panics
///
/// If the hints are malformed or fail the check.
///
/// # Safety
///
/// `ops` must be the two hint ops (the accumulators, the quotient) of the curve of `L`: their
/// operand is a [`LoopRequest`] of the address of an `L`.
pub(crate) unsafe fn checked_loop<O: MemoryOracle, const N: usize, L: Lines<N>>(
    oracle: &mut O,
    statement: &Statement<'_, N, L>,
    ops: [FieldHintOp; 2],
) -> Element<N> {
    let curve = statement.curve;
    let pairs = statement.lines.pairs();
    let committed_len = groups(curve.steps.len());
    assert!(committed_len != 0 && committed_len <= MAX_STEPS);

    // the oracle reads the witness in place: the two elements next to each other
    let witness = statement.witness.map(|[start, inverse]| [*start, *inverse]);
    let mut request = LoopRequest {
        lines: core::ptr::from_ref(statement.lines).expose_provenance(),
        witness: witness.as_ref().map_or(0, |witness| {
            core::ptr::from_ref(witness).expose_provenance()
        }),
        rho: [0; N],
    };

    let mut committed = [const { MaybeUninit::<Element<N>>::uninit() }; MAX_STEPS];
    // SAFETY: the request is the operand of the op (the caller's obligation for `L`)
    unsafe { send_field_hint_query(oracle, ops[0], &request) }
        .expect("must send the field hint query");
    let committed = read_elements(
        oracle,
        committed[..committed_len].as_flattened_mut_uninit(),
        curve,
    )
    .expect("the hint answer is well-formed");
    oracle
        .finish_query()
        .expect("the hint answer has no excess data");

    // the statement and the accumulators make the seed, which is the first challenge
    let mut transcript = Transcript::new(curve.domain);
    transcript.absorb(&[pairs as u64, u64::from(witness.is_some())]);
    statement.lines.absorb(&mut transcript);
    if let Some([start, inverse]) = &witness {
        transcript.absorb_elements(start);
        if curve.inverse_witness {
            transcript.absorb_elements(inverse);
        }
    }
    transcript.absorb_elements(committed);
    let seed = transcript.digest();
    request.rho = challenge(&seed, curve.field.challenge_bits);

    let quotient_len = quotient_len(curve.steps, pairs, witness.is_some());
    let mut quotient = [const { MaybeUninit::<[u64; N]>::uninit() }; MAX_QUOTIENT];
    // SAFETY: as above
    unsafe { send_field_hint_query(oracle, ops[1], &request) }
        .expect("must send the field hint query");
    let quotient = read_elements(oracle, &mut quotient[..quotient_len], curve)
        .expect("the hint answer is well-formed");
    oracle
        .finish_query()
        .expect("the hint answer has no excess data");

    // the seed and the quotient make the second challenge
    let mut transcript = Transcript::continued(&seed);
    transcript.absorb_elements(quotient);
    let z = challenge(&transcript.digest(), curve.field.challenge_bits);

    // SAFETY: `read_elements` wrote the twelve field elements of each of the accumulators,
    // which are next to each other
    let committed = unsafe {
        core::slice::from_raw_parts(committed.as_ptr().cast::<Element<N>>(), committed_len)
    };
    assert!(
        holds(statement, committed, quotient, &request.rho, &z),
        "the hinted Miller loop is wrong"
    );
    committed[committed_len - 1]
}

/// The base field of a tower of `N` limbs
type Base<T, const N: usize> = ark_ff::Fp<ark_ff::MontBackend<T, N>, N>;

/// The element of the tower by the powers of `w`: `c0.c_i` is at `w^(2 i)`, `c1.c_i` at
/// `w^(2 i + 1)`
pub(crate) fn element_of<T, P, const N: usize>(f: &ark_ff::Fp12<P>) -> Element<N>
where
    T: ark_ff::MontConfig<N>,
    P: ark_ff::Fp12Config<
        Fp6Config: ark_ff::Fp6Config<Fp2Config: ark_ff::Fp2Config<Fp = Base<T, N>>>,
    >,
{
    let mut element = [[0u64; N]; 12];
    for (half, c) in [&f.c0, &f.c1].into_iter().enumerate() {
        for (i, c) in [&c.c0, &c.c1, &c.c2].into_iter().enumerate() {
            element[2 * (2 * i + half)] = c.c0.0 .0;
            element[2 * (2 * i + half) + 1] = c.c1.0 .0;
        }
    }
    element
}

/// The inverse of [`element_of`], for canonical limbs
pub(crate) fn tower_of<T, P, const N: usize>(element: &Element<N>) -> ark_ff::Fp12<P>
where
    T: ark_ff::MontConfig<N>,
    P: ark_ff::Fp12Config<
        Fp6Config: ark_ff::Fp6Config<Fp2Config: ark_ff::Fp2Config<Fp = Base<T, N>>>,
    >,
{
    let base = |limbs: &[u64; N]| Base::<T, N>::new_unchecked(ark_ff::BigInt(*limbs));
    let fp2 =
        |power: usize| ark_ff::Fp2::new(base(&element[2 * power]), base(&element[2 * power + 1]));
    let fp6 = |half: usize| ark_ff::Fp6::new(fp2(half), fp2(2 + half), fp2(4 + half));
    ark_ff::Fp12::new(fp6(0), fp6(1))
}

/// A slice of arrays of uninitialized values as the slice of the values
trait AsFlattenedMutUninit<T> {
    fn as_flattened_mut_uninit(&mut self) -> &mut [MaybeUninit<T>];
}

impl<T, const K: usize> AsFlattenedMutUninit<T> for [MaybeUninit<[T; K]>] {
    #[inline(always)]
    fn as_flattened_mut_uninit(&mut self) -> &mut [MaybeUninit<T>] {
        // SAFETY: `MaybeUninit<[T; K]>` has the layout of `[T; K]`, which is `K` values of `T`
        // one after the other, and any of them may be uninitialized in either type
        unsafe {
            core::slice::from_raw_parts_mut(
                self.as_mut_ptr().cast::<MaybeUninit<T>>(),
                K * self.len(),
            )
        }
    }
}

/// The oracle's side of the two queries: the answer to the request of `operand`, its
/// accumulators or (with `quotient`) its quotient. The trace of the loop is computed for the
/// first and left in `kept` (the slot of the curve on this thread) for the second. The querier is in this process (the request
/// holds addresses of its values); the answer is field elements, written as every other one.
///
/// # Safety
///
/// `operand` must be a live [`LoopRequest`] of the address of a live `L`, the lines of a loop
/// of `curve`, and of a live witness or zero, from a querier in this process.
#[cfg(any(feature = "oracle_implementations", test))]
pub(crate) unsafe fn answer<T, const N: usize, L>(
    curve: &Curve<N>,
    kept: &prover::Slot<T, N>,
    operand: &crate::oracle_common::Operand,
    quotient: bool,
    responses: &mut crate::oracle_common::Responses,
) where
    T: ark_ff::MontConfig<N>,
    Base<T, N>: crate::hints::HintAnswer,
    L: Lines<N>,
{
    // SAFETY: the operand is a live request (the caller's obligation)
    let request: LoopRequest<N> = unsafe { operand.native_value() };
    // SAFETY: the addresses of the request are of live values of these types (the caller's
    // obligation), which nothing changes during the query
    let (lines, witness) = unsafe {
        (
            &*core::ptr::with_exposed_provenance::<L>(request.lines),
            core::ptr::with_exposed_provenance::<[Element<N>; 2]>(request.witness).as_ref(),
        )
    };
    let statement = Statement {
        curve,
        lines,
        witness: witness.map(|[start, inverse]| [start, inverse]),
    };
    // the trace of the accumulators query is the one of the quotient query that follows it
    let key = prover::key(&statement);
    let trace = quotient
        .then(|| kept.take(&key))
        .flatten()
        .unwrap_or_else(|| prover::Trace::<T, N>::new(&statement));
    let mut write = |element: &[u64; N]| {
        responses.write(&Base::<T, N>::new_unchecked(ark_ff::BigInt(*element)));
    };
    if quotient {
        let len = quotient_len(curve.steps, lines.pairs(), witness.is_some());
        trace
            .quotient(&request.rho, len)
            .iter()
            .for_each(&mut write);
    } else {
        trace.committed.as_flattened().iter().for_each(&mut write);
        kept.put(prover::Kept { key, trace });
    }
}

/// What the tests of the two curves share
#[cfg(all(test, target_pointer_width = "64"))]
pub(crate) mod tests {
    use super::*;
    use crate::hints::test_support::tampering_oracle;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::vec::Vec;

    /// Runs the checked loop of `run` against a prover whose accumulators are replaced with
    /// `replayed`, if any. Returns the words of the honest accumulators, the first challenge
    /// as the quotient request carries it, and whether the check passed.
    pub(crate) fn probe<const N: usize>(
        ops: [FieldHintOp; 2],
        replayed: Option<&[u32]>,
        run: impl FnOnce(&mut dyn FnMut(FieldHintOp, usize, &mut Vec<u32>)),
    ) -> (Vec<u32>, [u64; N], bool) {
        let mut honest = Vec::new();
        let mut rho = [0u64; N];
        let mut tamper = |op: FieldHintOp, operand: usize, words: &mut Vec<u32>| {
            if op == ops[0] {
                honest.clone_from(words);
                if let Some(replayed) = replayed {
                    *words = replayed.to_vec();
                }
            } else {
                // SAFETY: the operand of the op is a live request of the querier
                rho =
                    unsafe { (*core::ptr::with_exposed_provenance::<LoopRequest<N>>(operand)).rho };
            }
        };
        let passed = catch_unwind(AssertUnwindSafe(|| run(&mut tamper))).is_ok();
        (honest, rho, passed)
    }

    /// The oracle of [`probe`] for the closure it hands to `run`
    pub(crate) fn probing_oracle<'a>(
        ops: [FieldHintOp; 2],
        tamper: &'a mut dyn FnMut(FieldHintOp, usize, &mut Vec<u32>),
    ) -> impl MemoryOracle + 'a {
        tampering_oracle(&ops, tamper)
    }

    /// The words of the modulus of `curve` in place of the element `index` of an answer
    pub(crate) fn set_to_modulus<const N: usize>(
        modulus: [u64; N],
        words: &mut [u32],
        index: usize,
    ) {
        for (i, limb) in modulus.iter().enumerate() {
            words[2 * (N * index + i)] = *limb as u32;
            words[2 * (N * index + i) + 1] = (*limb >> 32) as u32;
        }
    }
}
