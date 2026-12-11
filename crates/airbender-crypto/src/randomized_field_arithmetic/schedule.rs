//! The steps of a Miller loop as the check sees them, and the sizes that follow from them.

/// One step of a Miller loop on its accumulator `f`: `f = f^e * (the lines of the step) *
/// (the witness factor)`, with `e = 2` for a step that squares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Step {
    /// Whether the accumulator is squared first
    pub(crate) square: bool,
    /// The lines of each pair that the step multiplies by: one (a doubling) or two (a doubling
    /// and an addition, or the two Frobenius lines that end the bn254 loop)
    pub(crate) lines: u8,
    /// The factor of a loop started at a residue witness `d`: `0` for none, `1` for `d`, `-1`
    /// for `d^-1`
    pub(crate) witness: i8,
}

/// The loop steps between two committed accumulators. With `1` every accumulator is a hint;
/// with more, a relation spans that many steps and its degree grows with them: fewer
/// accumulators to hash and to evaluate (twelve products each), a longer quotient (one product
/// a coefficient). Two is the least total for both curves: the degree about doubles with each
/// further step.
pub(crate) const STRIDE: usize = 2;

/// The most pairs of one checked loop
pub const MAX_PAIRS: usize = 4;

/// The degree of an element of `Fq12` as a polynomial in `w`, at most
const ELEMENT_DEGREE: usize = 11;

/// The degree of a line as a polynomial in `w`, at most: its last term is at `w^3`, with a
/// coefficient in `Fq2 = Fq[w^6]`
const LINE_DEGREE: usize = 9;

/// The most steps of a loop
pub(crate) const MAX_STEPS: usize = 65;

/// The degree of the modulus `P(w)`
pub(crate) const MODULUS_DEGREE: usize = 12;

/// The committed accumulators of a loop of `steps` steps
pub(crate) const fn groups(steps: usize) -> usize {
    steps.div_ceil(STRIDE)
}

/// A bound of the degree of the relation of the group `group` (the steps from `STRIDE * group`
/// on): the polynomial that the steps make of a committed accumulator, before any reduction.
pub(crate) const fn relation_degree(
    steps: &[Step],
    group: usize,
    pairs: usize,
    witness: bool,
) -> usize {
    let mut degree = ELEMENT_DEGREE;
    let mut i = STRIDE * group;
    let end = if i + STRIDE < steps.len() {
        i + STRIDE
    } else {
        steps.len()
    };
    while i < end {
        let step = steps[i];
        if step.square {
            degree *= 2;
        }
        degree += LINE_DEGREE * step.lines as usize * pairs;
        if witness && step.witness != 0 {
            degree += ELEMENT_DEGREE;
        }
        i += 1;
    }
    degree
}

/// A bound of the degree of every relation of the loop
pub(crate) const fn max_relation_degree(steps: &[Step], pairs: usize, witness: bool) -> usize {
    let mut max = ELEMENT_DEGREE;
    let mut group = 0;
    while group < groups(steps.len()) {
        let degree = relation_degree(steps, group, pairs, witness);
        if degree > max {
            max = degree;
        }
        group += 1;
    }
    max
}

/// The coefficients of the combined quotient: its degree is at most that of a relation less the
/// degree of the modulus. At least one, so that a loop without pairs has a (zero) quotient.
pub(crate) const fn quotient_len(steps: &[Step], pairs: usize, witness: bool) -> usize {
    let degree = max_relation_degree(steps, pairs, witness);
    if degree < MODULUS_DEGREE {
        1
    } else {
        degree - MODULUS_DEGREE + 1
    }
}

/// The most coefficients of a quotient: for groups of steps that each square and multiply by
/// two lines of every pair and by the witness
pub(crate) const MAX_QUOTIENT: usize = {
    let step = Step {
        square: true,
        lines: 2,
        witness: 1,
    };
    quotient_len(&[step; STRIDE], MAX_PAIRS, true)
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_of_small_loops() {
        let double = Step {
            square: true,
            lines: 1,
            witness: 0,
        };
        let add = Step {
            square: true,
            lines: 2,
            witness: 1,
        };
        let steps = [double, add, double];
        assert_eq!(groups(steps.len()), 3usize.div_ceil(STRIDE));
        // one step: the square of an element, the lines of two pairs, and the witness
        let mut one = [add];
        assert_eq!(relation_degree(&one, 0, 2, true), 22 + 36 + 11);
        assert_eq!(relation_degree(&one, 0, 2, false), 22 + 36);
        one[0].square = false;
        assert_eq!(relation_degree(&one, 0, 3, false), 11 + 54);
        assert_eq!(quotient_len(&[], 2, true), 1);
        if STRIDE == 1 {
            assert_eq!(quotient_len(&steps, 2, true), 69 - 12 + 1);
        }
    }
}
