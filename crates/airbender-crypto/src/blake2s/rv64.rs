use crate::MiniDigest;

const INITIAL_STATE: [u8; 32] = {
    let words = [
        (0x6a09e667u32 ^ 0x01010020).to_le_bytes(),
        0xbb67ae85u32.to_le_bytes(),
        0x3c6ef372u32.to_le_bytes(),
        0xa54ff53au32.to_le_bytes(),
        0x510e527fu32.to_le_bytes(),
        0x9b05688cu32.to_le_bytes(),
        0x1f83d9abu32.to_le_bytes(),
        0x5be0cd19u32.to_le_bytes(),
    ];
    let mut bytes = [0; 32];
    bytes.copy_from_slice(words.as_flattened());
    bytes
};

#[derive(Clone, Debug)]
#[repr(C, align(8))]
struct Frame {
    h: [u8; 32],
    block: [u8; 64],
    count: u64,
    final_block: u64,
}

#[derive(Clone, Debug)]
pub struct Blake2s256 {
    frame: Frame,
    buffered: usize,
}

impl Blake2s256 {
    #[inline]
    fn compress(&mut self, final_block: bool) {
        self.frame.count = self.frame.count.wrapping_add(self.buffered as u64);
        self.frame.final_block = u64::from(final_block);
        // SAFETY: The writable frame is aligned and holds 14 initialized input
        // words. The instruction replaces its first four words.
        unsafe {
            core::arch::asm!(
                ".insn i 0x5b, 4, x0, {frame}, 0",
                frame = in(reg) &raw mut self.frame,
                options(nostack),
            );
        }
        self.buffered = 0;
    }

    #[inline]
    fn finish(&mut self) -> [u8; 32] {
        self.frame.block[self.buffered..].fill(0);
        self.compress(true);
        self.frame.h
    }

    #[inline]
    pub(super) fn digest_node(&mut self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        if self.buffered != 0 || self.frame.count != 0 {
            self.update(left);
            self.update(right);
            return self.finalize_reset();
        }

        #[repr(C, align(8))]
        struct NodeFrame {
            left: [u8; 32],
            right: [u8; 32],
        }

        let mut frame = NodeFrame {
            left: *left,
            right: *right,
        };
        // SAFETY: The writable frame is aligned and holds the two children.
        // The instruction replaces the left child with the digest.
        unsafe {
            core::arch::asm!(
                ".insn i 0x5b, 5, x0, {frame}, 0",
                frame = in(reg) &raw mut frame,
                options(nostack),
            );
        }
        frame.left
    }
}

impl MiniDigest for Blake2s256 {
    type HashOutput = [u8; 32];

    #[inline]
    fn new() -> Self {
        Self {
            frame: Frame {
                h: INITIAL_STATE,
                block: [0; 64],
                count: 0,
                final_block: 0,
            },
            buffered: 0,
        }
    }

    #[inline]
    fn digest(input: impl AsRef<[u8]>) -> Self::HashOutput {
        let mut hasher = Self::new();
        hasher.update(input);
        hasher.finalize()
    }

    #[inline]
    fn update(&mut self, input: impl AsRef<[u8]>) {
        let mut input = input.as_ref();
        while !input.is_empty() {
            if self.buffered == self.frame.block.len() {
                self.compress(false);
            }
            let take = input.len().min(self.frame.block.len() - self.buffered);
            let end = self.buffered + take;
            self.frame.block[self.buffered..end].copy_from_slice(&input[..take]);
            self.buffered = end;
            input = &input[take..];
        }
    }

    #[inline]
    fn finalize(mut self) -> Self::HashOutput {
        self.finish()
    }

    #[inline]
    fn finalize_reset(&mut self) -> Self::HashOutput {
        let digest = self.finish();
        self.frame.h = INITIAL_STATE;
        self.frame.count = 0;
        digest
    }
}
