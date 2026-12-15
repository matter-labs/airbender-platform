//! The checked Miller loop of the KZG point evaluation: two pairs against the two fixed `G2`
//! points of the trusted setup, whose lines are constants.

use super::check::{Curve, Field, Line, Lines, Statement};
use super::schedule::Step;
use super::transcript::Transcript;
use crate::bls12_381::consts::{PREPARED_G2_BY_TAU, PREPARED_G2_GENERATOR};
use crate::bls12_381::curves::G2PreparedNoAlloc;
use crate::bls12_381::{Fq, Fq12, G1Affine};
use crate::hints::FieldHintOp;
use airbender_oracle::MemoryOracle;
use ark_bls12_381::FqConfig;
use ark_ff::{Field as _, MontConfig};

const N: usize = 6;

/// The absolute value of the seed of the curve
const X: u64 = 0xd201_0000_0001_0000;
const _: () = {
    use ark_ec::bls12::Bls12Config;
    let x = <crate::bls12_381::curves::Config as Bls12Config>::X;
    assert!(x.len() == 1 && x[0] == X && X >> 63 == 1);
};

/// The steps of `Bls12_381::multi_miller_loop_shared`: one per bit of the seed below its top
/// one, a doubling, and at a set bit an addition and the witness
const STEPS: [Step; 63] = {
    let mut steps = [Step {
        square: true,
        lines: 1,
        witness: 0,
    }; 63];
    let mut i = 0;
    while i < 63 {
        if X >> (62 - i) & 1 == 1 {
            steps[i].lines = 2;
            steps[i].witness = 1;
        }
        i += 1;
    }
    steps
};

pub(crate) static CURVE: Curve<N> = Curve {
    // ξ = 1 + u
    field: Field::new(
        <FqConfig as MontConfig<N>>::MODULUS.0,
        381,
        Fq::ONE.0 .0,
        Fq::ONE.0 .0,
    ),
    steps: &STEPS,
    // an M-type twist: the line is `c0 + c1 x w² + c2 y w³`
    line_powers: [2, 3],
    inverse_witness: false,
    domain: b"airbender-crypto/randomized_field_arithmetic/bls12-381/kzg/v1",
};

const OPS: [FieldHintOp; 2] = [
    FieldHintOp::Bls12381KzgLoopAccumulators,
    FieldHintOp::Bls12381KzgLoopQuotient,
];

/// The pairs of a KZG check: the `G1` points against the generator of `G2` and its multiple
/// by the secret of the setup, in this order
pub(crate) struct KzgLines {
    points: [G1Affine; 2],
}

impl KzgLines {
    const G2: [&'static G2PreparedNoAlloc; 2] = [&PREPARED_G2_GENERATOR, &PREPARED_G2_BY_TAU];

    /// The index of the pair `pair` of the loop among the two of the check: a pair with a
    /// `G1` point at infinity is not in the loop
    #[inline(always)]
    fn index(&self, pair: usize) -> usize {
        if self.points[0].infinity {
            1
        } else {
            pair
        }
    }
}

impl Lines<N> for KzgLines {
    #[inline(always)]
    fn pairs(&self) -> usize {
        self.points.iter().filter(|point| !point.infinity).count()
    }

    #[inline(always)]
    fn point(&self, pair: usize) -> [&[u64; N]; 2] {
        let point = &self.points[self.index(pair)];
        [&point.x.0 .0, &point.y.0 .0]
    }

    #[inline(always)]
    fn line(&self, pair: usize, slot: usize) -> Line<'_, N> {
        let prepared = Self::G2[self.index(pair)];
        let (c0, c1, c2) = &prepared.ell_coeffs[slot];
        (
            (!prepared.normalized).then_some([&c0.c0.0 .0, &c0.c1.0 .0]),
            [&c1.c0.0 .0, &c1.c1.0 .0],
            [&c2.c0.0 .0, &c2.c1.0 .0],
        )
    }

    /// The two `G1` points, each with whether it is the point at infinity: the lines are
    /// constants
    fn absorb(&self, transcript: &mut Transcript) {
        for point in &self.points {
            transcript.absorb(&[u64::from(point.infinity)]);
            if !point.infinity {
                transcript.absorb_elements(&[point.x.0 .0, point.y.0 .0]);
            }
        }
    }
}

/// The value of `Bls12_381::multi_miller_loop_shared(initial, ..)` over the pairs of `g1`
/// with the generator of `G2` and with its multiple by the secret of the setup (the prepared
/// constants of `crate::bls12_381::consts`), checked and not computed: see the module.
///
/// # Panics
///
/// If the hints of `oracle` are malformed or fail the check.
pub fn kzg_miller_loop<O: MemoryOracle>(
    oracle: &mut O,
    initial: Option<&Fq12>,
    g1: &[G1Affine; 2],
) -> Fq12 {
    const { assert!(!PREPARED_G2_GENERATOR.infinity && !PREPARED_G2_BY_TAU.infinity) };
    let lines = KzgLines { points: *g1 };
    let initial = initial.map(super::element_of);
    let statement = Statement {
        curve: &CURVE,
        lines: &lines,
        // the loop does not divide by the witness: the second element is not read
        witness: initial.as_ref().map(|initial| [initial, initial]),
    };
    // SAFETY: the ops are those of this curve, answered by `answer` for `KzgLines`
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

/// The oracle's answer to one of the two queries of [`kzg_miller_loop`]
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
    // SAFETY: the request of these ops is of a `KzgLines` (`kzg_miller_loop`)
    KEPT.with(|kept| unsafe {
        super::answer::<FqConfig, N, KzgLines>(&CURVE, kept, operand, quotient, responses)
    })
}

#[cfg(all(test, target_pointer_width = "64"))]
mod tests {
    use super::super::tests::{probe, probing_oracle, set_to_modulus};
    use super::*;
    use crate::bls12_381::curves::Bls12_381;
    use crate::bls12_381::{Fq2, Fq6, Fr};
    use crate::hints::test_support::{lying_oracle, lying_oracle_last_word, tampering_oracle};
    use ark_ec::{AffineRepr, CurveGroup};

    fn point(k: u64) -> G1Affine {
        (G1Affine::generator() * Fr::from(k)).into_affine()
    }

    /// An element of the field with no structure
    fn dense(seed: u64) -> Fq12 {
        let fq2 = |i: u64| Fq2::new(Fq::from(seed + i), Fq::from(3 * seed + i));
        let fq6 = |i: u64| Fq6::new(fq2(i), fq2(i + 5), fq2(i + 11));
        Fq12::new(fq6(1), fq6(17)).pow([seed + 5])
    }

    fn computed(initial: Option<&Fq12>, g1: &[G1Affine; 2]) -> Fq12 {
        Bls12_381::multi_miller_loop_shared(initial, g1.iter().zip(KzgLines::G2))
    }

    #[test]
    fn the_checked_loop_is_the_computed_one() {
        let infinity = G1Affine::identity();
        let d = dense(7);
        for g1 in [
            [point(3), point(1_000_003)],
            [infinity, point(5)],
            [point(9), infinity],
            [infinity, infinity],
        ] {
            for initial in [None, Some(&d)] {
                let checked = kzg_miller_loop(&mut lying_oracle(&[]), initial, &g1);
                assert_eq!(checked, computed(initial, &g1));
            }
        }
    }

    fn run_with(oracle: &mut impl MemoryOracle) -> Fq12 {
        kzg_miller_loop(oracle, Some(&dense(7)), &[point(3), point(11)])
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

    #[test]
    #[should_panic(expected = "the hint is not a canonical field element")]
    fn an_accumulator_that_is_not_canonical_fails() {
        run_with(&mut tampering_oracle(&[OPS[0]], |_, _, words| {
            set_to_modulus(<FqConfig as MontConfig<N>>::MODULUS.0, words, 12 * 20 + 5)
        }));
    }

    #[test]
    #[should_panic(expected = "the hint is not a canonical field element")]
    fn a_quotient_that_is_not_canonical_fails() {
        run_with(&mut tampering_oracle(&[OPS[1]], |_, _, words| {
            set_to_modulus(<FqConfig as MontConfig<N>>::MODULUS.0, words, 3)
        }));
    }

    #[test]
    #[should_panic(expected = "oracle response contains excess data")]
    fn a_longer_quotient_fails() {
        run_with(&mut tampering_oracle(&[OPS[1]], |_, _, words| {
            words.extend([0; 12])
        }));
    }

    /// The first challenge depends on every part of the statement: with the accumulators of
    /// one loop replayed for another, the challenge differs (and the check fails)
    #[test]
    fn the_challenge_binds_the_statement() {
        let (d, other) = (dense(7), dense(8));
        let g1 = [point(3), point(11)];
        let run = |initial: Option<Fq12>, g1: [G1Affine; 2], replayed: Option<&[u32]>| {
            probe::<N>(OPS, replayed, |tamper| {
                kzg_miller_loop(&mut probing_oracle(OPS, tamper), initial.as_ref(), &g1);
            })
        };
        let (accumulators, rho, passed) = run(Some(d), g1, None);
        assert!(passed);
        // the replay itself changes nothing
        assert_eq!(run(Some(d), g1, Some(&accumulators)).1, rho);
        let negated = G1Affine::new_unchecked(g1[1].x, -g1[1].y);
        for (initial, g1) in [
            (Some(other), g1),
            (None, g1),
            (Some(d), [point(4), g1[1]]),
            (Some(d), [g1[0], negated]),
            (Some(d), [G1Affine::identity(), g1[1]]),
            (Some(d), [g1[1], g1[0]]),
        ] {
            let (_, replayed_rho, passed) = run(initial, g1, Some(&accumulators));
            assert_ne!(replayed_rho, rho);
            assert_ne!(replayed_rho, [0; N]);
            assert!(!passed);
        }
    }
}
