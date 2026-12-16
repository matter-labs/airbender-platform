use crate::MiniDigest;

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
core::arch::global_asm!(include_str!("rv64.S"), options(raw));

const RATE: usize = 136;

#[derive(Clone, Debug)]
pub struct Keccak256 {
    state: [u64; 25],
    block: [u8; RATE],
    used: usize,
}

impl Keccak256 {
    fn absorb(&mut self) {
        for (lane, word) in self.state.iter_mut().zip(self.block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*word);
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            unsafe extern "C" {
                fn airbender_keccak_rv64(state: &mut [u64; 25]);
            }
            // SAFETY: the routine reads and writes exactly these 25 aligned lanes,
            // restores the saved registers and keeps its scratch on the stack.
            unsafe { airbender_keccak_rv64(&mut self.state) }
        }
        #[cfg(not(all(target_arch = "riscv64", target_os = "none")))]
        {
            let mut state = super::delegated::AlignedState::zeroed();
            state.0[..25].copy_from_slice(&self.state);
            super::delegated::keccak_f1600(&mut state);
            self.state.copy_from_slice(&state.0[..25]);
        }
        self.used = 0;
    }

    fn finish(&mut self) -> [u8; 32] {
        self.block[self.used..].fill(0);
        self.block[self.used] = 1;
        self.block[RATE - 1] |= 0x80;
        self.absorb();
        let mut digest = [0; 32];
        for (word, lane) in digest.as_chunks_mut::<8>().0.iter_mut().zip(&self.state) {
            *word = lane.to_le_bytes();
        }
        digest
    }
}

impl MiniDigest for Keccak256 {
    type HashOutput = [u8; 32];

    fn new() -> Self {
        Self {
            state: [0; 25],
            block: [0; RATE],
            used: 0,
        }
    }

    fn digest(input: impl AsRef<[u8]>) -> Self::HashOutput {
        let mut h = Self::new();
        h.update(input);
        h.finalize()
    }

    fn update(&mut self, input: impl AsRef<[u8]>) {
        let mut bytes = input.as_ref();
        while !bytes.is_empty() {
            let n = bytes.len().min(RATE - self.used);
            self.block[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used == RATE {
                self.absorb();
            }
        }
    }

    fn finalize(mut self) -> Self::HashOutput {
        self.finish()
    }

    fn finalize_reset(&mut self) -> Self::HashOutput {
        let digest = self.finish();
        self.state.fill(0);
        digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_updates_and_reset_match_keccak() {
        let input: [u8; 421] = core::array::from_fn(|i| (i * 197 + 13) as u8);
        let mut h = Keccak256::new();
        for n in [0, 1, 7, 8, 9, 64, 134, 135, 136, 137, 271, 272, 273, 420] {
            let bytes = &input[1..=n];
            let expected = <sha3::Keccak256 as sha3::Digest>::digest(bytes);
            assert_eq!(Keccak256::digest(bytes)[..], expected[..]);
            for split in 0..=n {
                h.update(&bytes[..split]);
                h.update(&bytes[split..]);
                assert_eq!(h.finalize_reset()[..], expected[..]);
            }
        }
    }
}
