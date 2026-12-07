//! With `std`, a failed check in a G2 slope chain panics once: the drops leave the truncated rest
//! of the answer unread, where reading it would panic again while unwinding and abort.
#![cfg(all(
    feature = "std",
    feature = "oracle_implementations",
    target_pointer_width = "64"
))]

use airbender_crypto::affine_glv::Divider;
use airbender_crypto::ark_ec::{AffineRepr, CurveGroup};
use airbender_crypto::ark_ff::Zero;
use airbender_crypto::bn254::{Fq2, Fr, G2Affine};
use airbender_crypto::hints::{bn254_g2_pairing_slopes, record_hints, HintError, MemoryOracle};
use core::mem::MaybeUninit;
use std::collections::VecDeque;

/// Answers from a recorded tape, failing once it is exhausted
struct Tape(VecDeque<u32>);

impl MemoryOracle for Tape {
    type Error = HintError;

    unsafe fn send_query(&mut self, _query_id: u32, _input_word: usize) -> Result<(), HintError> {
        Ok(())
    }

    fn read_word(&mut self) -> Result<u32, HintError> {
        self.0
            .pop_front()
            .ok_or(HintError("the hint tape is exhausted"))
    }

    unsafe fn write_words(&mut self, dst: *mut u32, num_words: usize) -> Result<(), HintError> {
        for i in 0..num_words {
            let word = self.read_word()?;
            // SAFETY: `i < num_words`, guaranteed by the caller
            unsafe { dst.add(i).write(word) };
        }
        Ok(())
    }
}

#[test]
#[should_panic(expected = "the denominator is not zero")]
fn a_failed_chain_check_does_not_read_on() {
    let q = (G2Affine::generator() * Fr::from(7u64)).into_affine();
    let (_, tape) = record_hints(|recorder| {
        let mut hints = bn254_g2_pairing_slopes(recorder, &q);
        drop(hints.subgroup_chain());
    });
    // the flag of the first chain and a few words: far short of the answer
    let mut guest = Tape(tape.into_iter().take(8).collect());
    let mut hints = bn254_g2_pairing_slopes(&mut guest, &q);
    let mut chain = hints
        .subgroup_chain()
        .expect("the chain of a subgroup point");
    chain.divide(&mut [Fq2::zero(); 2], &mut MaybeUninit::uninit());
}
