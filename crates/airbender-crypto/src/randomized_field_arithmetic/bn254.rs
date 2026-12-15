//! The checked Miller loop of the bn254 pairing check: a chunk of pairs with variable `G2`
//! points, whose lines the caller prepared.

use super::check::{Curve, Field, Line, Lines, Statement};
use super::schedule::Step;
pub use super::schedule::MAX_PAIRS;
use super::transcript::Transcript;
use crate::bn254::curves::{G1Evaluation, G2PreparedNoAlloc, BN254_NUM_ELL_COEFFS};
use crate::bn254::{Fq, Fq12, G1Affine, G2Affine};
use crate::hints::FieldHintOp;
use airbender_oracle::MemoryOracle;
use ark_bn254::FqConfig;
use ark_ff::{Field as _, MontConfig, MontFp};

const N: usize = 4;

const LOOP_COUNT: &[i8] = <crate::bn254::curves::Config as ark_ec::bn::BnConfig>::ATE_LOOP_COUNT;

/// The steps of `Bn254::multi_miller_loop_normalized`: one per digit of the loop count below
/// its top one, a doubling, and at a non-zero digit an addition and the witness or its
/// inverse; then the two lines of the Frobenius images, with no squaring
const STEPS: [Step; LOOP_COUNT.len()] = {
    let mut steps = [Step {
        square: true,
        lines: 1,
        witness: 0,
    }; LOOP_COUNT.len()];
    let last = LOOP_COUNT.len() - 1;
    let mut slots = 0;
    let mut i = 0;
    while i < last {
        let digit = LOOP_COUNT[last - 1 - i];
        if digit != 0 {
            steps[i].lines = 2;
            steps[i].witness = digit;
        }
        slots += steps[i].lines as usize;
        i += 1;
    }
    steps[last] = Step {
        square: false,
        lines: 2,
        witness: 0,
    };
    assert!(slots + 2 == BN254_NUM_ELL_COEFFS);
    steps
};

pub(crate) static CURVE: Curve<N> = Curve {
    // ξ = 9 + u
    field: Field::new(<FqConfig as MontConfig<N>>::MODULUS.0, 254, Fq::ONE.0 .0, {
        const NINE: Fq = MontFp!("9");
        NINE.0 .0
    }),
    steps: &STEPS,
    // a D-type twist: the line is `c0 + c1 (x / y) w + c2 (1 / y) w³`
    line_powers: [1, 3],
    inverse_witness: true,
    domain: b"airbender-crypto/randomized_field_arithmetic/bn254/v1",
};

const OPS: [FieldHintOp; 2] = [
    FieldHintOp::Bn254LoopAccumulators,
    FieldHintOp::Bn254LoopQuotient,
];

/// The pairs of one loop: the points, the `G1` points as the lines are evaluated at them, and
/// the lines of the `G2` points
pub(crate) struct ChunkLines<'a> {
    pairs: &'a [(G1Affine, G2Affine)],
    evaluations: &'a [G1Evaluation],
    prepared: &'a [G2PreparedNoAlloc],
}

impl Lines<N> for ChunkLines<'_> {
    #[inline(always)]
    fn pairs(&self) -> usize {
        self.pairs.len()
    }

    #[inline(always)]
    fn point(&self, pair: usize) -> [&[u64; N]; 2] {
        let point = &self.evaluations[pair];
        [&point.x_over_y.0 .0, &point.y_inverse.0 .0]
    }

    #[inline(always)]
    fn line(&self, pair: usize, slot: usize) -> Line<'_, N> {
        let prepared = &self.prepared[pair];
        let (c0, c1, c2) = &prepared.ell_coeffs[slot];
        (
            (!prepared.affine_lines).then_some([&c0.c0.0 .0, &c0.c1.0 .0]),
            [&c1.c0.0 .0, &c1.c1.0 .0],
            [&c2.c0.0 .0, &c2.c1.0 .0],
        )
    }

    /// Per pair: the `G1` point as the lines take it (the point is a function of the two
    /// values), the `G2` point, and whether its lines are the affine ones. The lines are a
    /// function of the last two: in either coordinates, the lines of the doublings and the
    /// additions of the loop for that point.
    fn absorb(&self, transcript: &mut Transcript) {
        for ((evaluation, prepared), (_, g2)) in
            self.evaluations.iter().zip(self.prepared).zip(self.pairs)
        {
            transcript.absorb_elements(&[
                evaluation.x_over_y.0 .0,
                evaluation.y_inverse.0 .0,
                g2.x.c0.0 .0,
                g2.x.c1.0 .0,
                g2.y.c0.0 .0,
                g2.y.c1.0 .0,
            ]);
            transcript.absorb(&[u64::from(prepared.affine_lines)]);
        }
    }
}

/// The value of `Bn254::multi_miller_loop_normalized(initial, ..)` over `pairs`, checked and
/// not computed: see the module. `evaluations[i]` must be the evaluation point of the `G1`
/// point of `pairs[i]`, and `prepared[i]` the lines of its `G2` point (affine or projective, as
/// its flag says); no point is the point at infinity. At most [`MAX_PAIRS`] pairs.
///
/// # Panics
///
/// If the hints of `oracle` are malformed or fail the check.
pub fn miller_loop_normalized<O: MemoryOracle>(
    oracle: &mut O,
    initial: Option<(&Fq12, &Fq12)>,
    pairs: &[(G1Affine, G2Affine)],
    evaluations: &[G1Evaluation],
    prepared: &[G2PreparedNoAlloc],
) -> Fq12 {
    assert!(
        pairs.len() <= MAX_PAIRS
            && evaluations.len() == pairs.len()
            && prepared.len() == pairs.len()
    );
    debug_assert!(pairs.iter().all(|(g1, g2)| !g1.infinity && !g2.infinity));
    let lines = ChunkLines {
        pairs,
        evaluations,
        prepared,
    };
    let initial = initial.map(|(start, inverse)| [start, inverse].map(super::element_of));
    let statement = Statement {
        curve: &CURVE,
        lines: &lines,
        witness: initial.as_ref().map(|[start, inverse]| [start, inverse]),
    };
    // SAFETY: the ops are those of this curve, answered by `answer` for `ChunkLines`
    let value = unsafe { super::checked_loop(oracle, &statement, OPS) };
    super::tower_of(&value)
}

/// The field elements of the two answers of a loop of `pairs` pairs: its accumulators and its
/// quotient
#[cfg(test)]
pub(crate) const fn answer_elements(pairs: usize, witness: bool) -> usize {
    12 * STEPS.len().div_ceil(super::schedule::STRIDE)
        + super::schedule::quotient_len(&STEPS, pairs, witness)
}

#[cfg(any(feature = "oracle_implementations", test))]
std::thread_local! {
    /// The trace of a loop between its two queries, which come from one thread
    static KEPT: super::prover::Slot<FqConfig, N> = const { super::prover::Slot::new() };
}

/// The oracle's answer to one of the two queries of [`miller_loop_normalized`]
///
/// # Safety
///
/// `operand` must be the request of such a query, live, from a querier in this process.
#[cfg(any(feature = "oracle_implementations", test))]
pub(crate) unsafe fn answer(
    operand: &crate::oracle_common::Operand,
    quotient: bool,
    responses: &mut crate::oracle_common::Responses,
) {
    // SAFETY: the request of these ops is of a `ChunkLines` (`miller_loop_normalized`)
    KEPT.with(|kept| unsafe {
        super::answer::<FqConfig, N, ChunkLines<'_>>(&CURVE, kept, operand, quotient, responses)
    })
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::super::tests::{probe, probing_oracle, set_to_modulus};
    use super::*;
    use crate::affine_glv::InvertingDivider;
    use crate::bn254::curves::{g2_affine, Bn254};
    use crate::bn254::{Fq2, Fq6, Fr};
    use crate::hints::test_support::{lying_oracle, lying_oracle_last_word, tampering_oracle};
    use ark_ec::{AffineRepr, CurveGroup};
    use std::vec::Vec;

    /// An element of the field with no structure
    fn dense(seed: u64) -> Fq12 {
        let fq2 = |i: u64| Fq2::new(Fq::from(seed + i), Fq::from(3 * seed + i));
        let fq6 = |i: u64| Fq6::new(fq2(i), fq2(i + 5), fq2(i + 11));
        Fq12::new(fq6(1), fq6(17)).pow([seed + 5])
    }

    /// The pairs of a loop, with the lines of every second `G2` point projective
    struct Pairs {
        pairs: Vec<(G1Affine, G2Affine)>,
        evaluations: Vec<G1Evaluation>,
        prepared: Vec<G2PreparedNoAlloc>,
    }

    impl Pairs {
        fn new(scalars: &[(u64, u64)]) -> Self {
            let pairs: Vec<_> = scalars
                .iter()
                .map(|(a, b)| {
                    (
                        (G1Affine::generator() * Fr::from(*a)).into_affine(),
                        (G2Affine::generator() * Fr::from(*b)).into_affine(),
                    )
                })
                .collect();
            Self {
                evaluations: pairs
                    .iter()
                    .map(|(g1, _)| G1Evaluation::new(g1, &mut InvertingDivider))
                    .collect(),
                prepared: pairs
                    .iter()
                    .enumerate()
                    .map(|(i, (_, g2))| {
                        if i % 2 == 0 {
                            g2_affine::prepare_as_verifier(g2)
                        } else {
                            G2PreparedNoAlloc::from(*g2)
                        }
                    })
                    .collect(),
                pairs,
            }
        }

        fn checked(&self, oracle: &mut impl MemoryOracle, initial: Option<(&Fq12, &Fq12)>) -> Fq12 {
            miller_loop_normalized(
                oracle,
                initial,
                &self.pairs,
                &self.evaluations,
                &self.prepared,
            )
        }

        fn computed(&self, initial: Option<(&Fq12, &Fq12)>) -> Fq12 {
            Bn254::multi_miller_loop_normalized(
                initial,
                self.evaluations.iter().zip(self.prepared.iter()),
            )
        }
    }

    #[test]
    fn the_checked_loop_is_the_computed_one() {
        let d = dense(7);
        let c = d.inverse().unwrap();
        let scalars = [(3, 5), (1_000_003, 7), (11, 13), (17, 1_000_033)];
        for count in 0..=scalars.len() {
            let pairs = Pairs::new(&scalars[..count]);
            assert_eq!(
                pairs.prepared.iter().filter(|p| p.affine_lines).count(),
                count.div_ceil(2)
            );
            for initial in [None, Some((&d, &c))] {
                let checked = pairs.checked(&mut lying_oracle(&[]), initial);
                assert_eq!(checked, pairs.computed(initial));
            }
        }
    }

    /// The quotient query takes the trace in the slot only if it is the one of its loop:
    /// with a trace of another statement there it computes its own
    #[test]
    fn a_trace_of_another_statement_is_not_taken() {
        use super::super::prover::{Kept, Trace};
        let d = dense(7);
        let c = d.inverse().unwrap();
        let pairs = Pairs::new(&[(3, 5), (11, 13)]);
        let mut replaced = 0;
        let mut replace = |op: FieldHintOp, _: usize, _: &mut Vec<u32>| {
            if op == OPS[0] {
                // the oracle answers on the thread of its querier, this one
                KEPT.with(|kept| {
                    kept.put(Kept {
                        key: std::vec![[0; N]],
                        trace: Trace::empty(),
                    })
                });
                replaced += 1;
            }
        };
        let checked = pairs.checked(&mut probing_oracle(OPS, &mut replace), Some((&d, &c)));
        assert_eq!(checked, pairs.computed(Some((&d, &c))));
        assert_eq!(replaced, 1);
    }

    /// The slot is the thread's own: a trace left on one thread is not there on another
    #[test]
    fn the_kept_trace_is_of_its_thread() {
        use super::super::prover::{Kept, Trace};
        let key = [[1u64; N]];
        KEPT.with(|kept| {
            kept.put(Kept {
                key: key.to_vec(),
                trace: Trace::empty(),
            })
        });
        let elsewhere = std::thread::spawn(move || KEPT.with(|kept| kept.take(&key).is_some()));
        assert!(!elsewhere.join().unwrap());
        assert!(KEPT.with(|kept| kept.take(&key).is_some()));
    }

    fn run_with(oracle: &mut impl MemoryOracle) -> Fq12 {
        let d = dense(7);
        let c = d.inverse().unwrap();
        Pairs::new(&[(3, 5), (11, 13)]).checked(oracle, Some((&d, &c)))
    }

    #[test]
    #[should_panic(expected = "the hinted Miller loop is wrong")]
    fn a_wrong_first_accumulator_fails() {
        run_with(&mut lying_oracle(&[OPS[0]]));
    }

    /// The last accumulator is the value of the loop
    #[test]
    #[should_panic(expected = "the hinted Miller loop is wrong")]
    fn a_wrong_loop_value_fails() {
        run_with(&mut lying_oracle_last_word(&[OPS[0]]));
    }

    #[test]
    #[should_panic(expected = "the hinted Miller loop is wrong")]
    fn a_wrong_quotient_fails() {
        run_with(&mut lying_oracle(&[OPS[1]]));
    }

    #[test]
    #[should_panic(expected = "the hinted Miller loop is wrong")]
    fn a_wrong_top_of_the_quotient_fails() {
        run_with(&mut lying_oracle_last_word(&[OPS[1]]));
    }

    /// A witness whose second element is not the inverse of the first is a different loop:
    /// the prover answers for the loop as it is stated, and the check holds for that one
    #[test]
    fn the_loop_is_checked_as_stated() {
        let (d, c) = (dense(7), dense(8));
        let pairs = Pairs::new(&[(3, 5)]);
        let checked = pairs.checked(&mut lying_oracle(&[]), Some((&d, &c)));
        assert_eq!(checked, pairs.computed(Some((&d, &c))));
    }

    #[test]
    #[should_panic(expected = "the hint is not a canonical field element")]
    fn an_accumulator_that_is_not_canonical_fails() {
        run_with(&mut tampering_oracle(&[OPS[0]], |_, _, words| {
            let last = words.len() / (2 * N) - 1;
            set_to_modulus(<FqConfig as MontConfig<N>>::MODULUS.0, words, last)
        }));
    }

    #[test]
    #[should_panic(expected = "the hint is not a canonical field element")]
    fn a_quotient_that_is_not_canonical_fails() {
        run_with(&mut tampering_oracle(&[OPS[1]], |_, _, words| {
            set_to_modulus(<FqConfig as MontConfig<N>>::MODULUS.0, words, 0)
        }));
    }

    #[test]
    #[should_panic(expected = "oracle response is shorter than expected")]
    fn a_shorter_quotient_fails() {
        run_with(&mut tampering_oracle(&[OPS[1]], |_, _, words| {
            words.truncate(words.len() - 8)
        }));
    }

    /// The first challenge depends on every part of the statement: with the accumulators of
    /// one loop replayed for another, the challenge differs (and the check fails)
    #[test]
    fn the_challenge_binds_the_statement() {
        let (d, other) = (dense(7), dense(8));
        let inverse = |d: &Fq12| d.inverse().unwrap();
        let base = Pairs::new(&[(3, 5), (11, 13)]);
        let run = |pairs: &Pairs, initial: Option<Fq12>, replayed: Option<&[u32]>| {
            let initial = initial.map(|d| (d, inverse(&d)));
            probe::<N>(OPS, replayed, |tamper| {
                pairs.checked(
                    &mut probing_oracle(OPS, tamper),
                    initial.as_ref().map(|(d, c)| (d, c)),
                );
            })
        };
        let (accumulators, rho, passed) = run(&base, Some(d), None);
        assert!(passed);
        // the replay itself changes nothing
        assert_eq!(run(&base, Some(d), Some(&accumulators)).1, rho);

        // the lines of the first point in the other coordinates
        let mut projective = Pairs::new(&[(3, 5), (11, 13)]);
        projective.prepared[0] = G2PreparedNoAlloc::from(projective.pairs[0].1);
        // the two pairs in the other order, each with its lines: the same loop (a product
        // over the pairs), stated differently
        let mut swapped = Pairs::new(&[(3, 5), (11, 13)]);
        swapped.pairs.swap(0, 1);
        swapped.evaluations.swap(0, 1);
        swapped.prepared.swap(0, 1);
        for (pairs, initial, same_loop) in [
            (&base, Some(other), false),
            (&base, None, false),
            (&Pairs::new(&[(4, 5), (11, 13)]), Some(d), false),
            (&Pairs::new(&[(3, 5), (11, 14)]), Some(d), false),
            (&Pairs::new(&[(3, 5)]), Some(d), false),
            (&projective, Some(d), false),
            (&swapped, Some(d), true),
        ] {
            let (_, replayed_rho, passed) = run(pairs, initial, Some(&accumulators));
            assert_ne!(replayed_rho, rho);
            assert_ne!(replayed_rho, [0; N]);
            assert_eq!(passed, same_loop);
        }
    }
}
