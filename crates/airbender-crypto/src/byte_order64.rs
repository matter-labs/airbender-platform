//! Big-endian byte strings and aligned 64-bit words, for a 64-bit guest without unaligned access.
//!
//! The 64-bit siblings of `byte_order` (which serves the 32-bit words of the RV32
//! guest). A load or a store here is of a naturally aligned word, halfword or byte, never an
//! unaligned one, which such a target lowers to a byte loop.
//!
//! The reversal is [`bswap64`], and bytes at any address become a word with [`packh`], [`packw`]
//! and [`pack`] ([`read_u32_le`], [`read_u64_be`], [`read_be_uint`] and their siblings). The RV64 machine of Earthbender runs `rev8` in one cycle, but not
//! all of Zbkb (the rotations by a register are missing), so `+zbkb` cannot be enabled
//! target-wide and LLVM lowers `swap_bytes` to a shift-and-mask sequence there; `bswap64` emits
//! `rev8` directly, as `bswap32` does for the RV32 guest.

/// Reverses the bytes of one word. On the RV64 guest of Earthbender this is a scoped Zbkb `rev8`.
#[inline(always)]
pub fn bswap64(value: u64) -> u64 {
    #[cfg(earthbender_guest)]
    {
        let result: u64;
        // SAFETY: `rev8` only reads the input register and writes the output register.
        unsafe {
            core::arch::asm!(
                ".option push",
                ".option arch, +zbkb",
                "rev8 {rd}, {rs1}",
                ".option pop",
                rd = lateout(reg) result,
                rs1 = in(reg) value,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        result
    }

    #[cfg(not(earthbender_guest))]
    {
        value.swap_bytes()
    }
}

/// Reverses the bytes of a 32-bit word: on the RV64 guest of Earthbender a `rev8` of the register
/// and a shift, as the machine has no 32-bit reversal.
#[inline(always)]
pub fn bswap32(value: u32) -> u32 {
    #[cfg(earthbender_guest)]
    {
        (bswap64(u64::from(value)) >> 32) as u32
    }

    #[cfg(not(earthbender_guest))]
    {
        value.swap_bytes()
    }
}

/// One of the three Zbkb packing instructions, scoped as the `rev8` of [`bswap64`] is. The
/// operands and the result are passed at their own widths: the instruction reads the low bits
/// of its operand registers only, so nothing is extended on the way in, and a result that goes
/// into the next packing step is not extended either.
#[cfg(earthbender_guest)]
macro_rules! zbkb_pack {
    ($mnemonic:literal, $low:expr, $high:expr, $result:ty) => {{
        let result: $result;
        // SAFETY: the instruction only reads the two input registers and writes the output
        // one; the bits of the registers above the operands' types are unspecified, and it
        // does not read them.
        unsafe {
            core::arch::asm!(
                ".option push",
                ".option arch, +zbkb",
                concat!($mnemonic, " {rd}, {rs1}, {rs2}"),
                ".option pop",
                rd = lateout(reg) result,
                rs1 = in(reg) $low,
                rs2 = in(reg) $high,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        result
    }};
}

/// `low | high << 8`: two bytes as a halfword. On the RV64 guest of Earthbender this is a scoped
/// Zbkb `packh`, one cycle where the shift and the OR are two.
#[inline(always)]
pub fn packh(low: u8, high: u8) -> u16 {
    #[cfg(earthbender_guest)]
    {
        zbkb_pack!("packh", low, high, u16)
    }

    #[cfg(not(earthbender_guest))]
    {
        u16::from(low) | u16::from(high) << 8
    }
}

/// `low | high << 16`: two halfwords as a 32-bit word. On the RV64 guest of Earthbender this is a
/// scoped Zbkb `packw` (which sign-extends its result to the register; the upper half is
/// dropped here).
#[inline(always)]
pub fn packw(low: u16, high: u16) -> u32 {
    #[cfg(earthbender_guest)]
    {
        zbkb_pack!("packw", low, high, u32)
    }

    #[cfg(not(earthbender_guest))]
    {
        u32::from(low) | u32::from(high) << 16
    }
}

/// `low | high << 32`: two 32-bit words as a word. On the RV64 guest of Earthbender this is a
/// scoped Zbkb `pack`.
#[inline(always)]
pub fn pack(low: u32, high: u32) -> u64 {
    #[cfg(earthbender_guest)]
    {
        zbkb_pack!("pack", low, high, u64)
    }

    #[cfg(not(earthbender_guest))]
    {
        u64::from(low) | u64::from(high) << 32
    }
}

/// The little-endian 32-bit word of four bytes at any address. On the RV64 guest of Earthbender
/// (no unaligned loads) it is four byte loads and three packing instructions, where the
/// compiler's own lowering of `u32::from_le_bytes` is four loads, three shifts and three ORs.
#[inline(always)]
pub fn read_u32_le(bytes: &[u8; 4]) -> u32 {
    #[cfg(earthbender_guest)]
    {
        packw(packh(bytes[0], bytes[1]), packh(bytes[2], bytes[3]))
    }

    #[cfg(not(earthbender_guest))]
    {
        u32::from_le_bytes(*bytes)
    }
}

/// The big-endian 32-bit word of four bytes at any address: [`read_u32_le`] with the bytes
/// packed in the other order, so no reversal follows.
#[inline(always)]
pub fn read_u32_be(bytes: &[u8; 4]) -> u32 {
    #[cfg(earthbender_guest)]
    {
        packw(packh(bytes[3], bytes[2]), packh(bytes[1], bytes[0]))
    }

    #[cfg(not(earthbender_guest))]
    {
        u32::from_be_bytes(*bytes)
    }
}

/// The little-endian word of eight bytes at any address. On the RV64 guest of Earthbender it is
/// eight byte loads and seven packing instructions (15 cycles), where the compiler's own
/// lowering of `u64::from_le_bytes` is 22.
#[inline(always)]
pub fn read_u64_le(bytes: &[u8; 8]) -> u64 {
    #[cfg(earthbender_guest)]
    {
        pack(
            packw(packh(bytes[0], bytes[1]), packh(bytes[2], bytes[3])),
            packw(packh(bytes[4], bytes[5]), packh(bytes[6], bytes[7])),
        )
    }

    #[cfg(not(earthbender_guest))]
    {
        u64::from_le_bytes(*bytes)
    }
}

/// The big-endian word of eight bytes at any address: [`read_u64_le`] with the bytes packed in
/// the other order.
#[inline(always)]
pub fn read_u64_be(bytes: &[u8; 8]) -> u64 {
    #[cfg(earthbender_guest)]
    {
        pack(
            packw(packh(bytes[7], bytes[6]), packh(bytes[5], bytes[4])),
            packw(packh(bytes[3], bytes[2]), packh(bytes[1], bytes[0])),
        )
    }

    #[cfg(not(earthbender_guest))]
    {
        u64::from_be_bytes(*bytes)
    }
}

/// The big-endian integer of `N` (at most eight) bytes at any address: the bytes packed in pairs
/// from the last one, the pairs in halfwords and those in the word, as [`read_u64_be`] does for
/// eight. Which steps there are is decided by `N` alone.
#[inline(always)]
pub fn read_be_uint<const N: usize>(bytes: &[u8; N]) -> u64 {
    const { assert!(N <= 8) };
    // the `i`-th byte, halfword and 32-bit word from the least significant end
    let byte = |i: usize| if i < N { bytes[N - 1 - i] } else { 0 };
    let half = |i: usize| {
        if 2 * i + 1 < N {
            packh(byte(2 * i), byte(2 * i + 1))
        } else {
            u16::from(byte(2 * i))
        }
    };
    let word = |i: usize| {
        if 4 * i + 2 < N {
            packw(half(2 * i), half(2 * i + 1))
        } else {
            u32::from(half(2 * i))
        }
    };
    if N > 4 {
        pack(word(0), word(1))
    } else {
        u64::from(word(0))
    }
}

/// Reads `len` (at most eight) bytes at `ptr` as a little-endian integer, with the widest
/// loads that are naturally aligned: `ptr` is `at` bytes past an 8-byte boundary. It reads only
/// `[ptr, ptr + len)`.
///
/// Straight-line on purpose: a byte up to an even address, a halfword up to a 4-aligned one,
/// words, then a halfword and a byte. Each step is taken or not by `at` and `len` alone, so
/// with those constant it is at most three loads (a loop over the pieces does not fold).
#[inline(always)]
unsafe fn read_le_bytes_aligned(ptr: *const u8, at: usize, len: usize) -> u64 {
    debug_assert!(len <= 8);
    let mut value = 0u64;
    let mut done = 0;
    // SAFETY: every load is inside `[ptr, ptr + len)`, at an address that is a multiple of
    // its size: `at + done` is even after the first step and, where four bytes or more are
    // left, a multiple of four after the second
    unsafe {
        if done < len && (at + done) % 2 == 1 {
            value |= u64::from(ptr.add(done).read()) << (8 * done);
            done += 1;
        }
        if len - done >= 2 && (at + done) % 4 == 2 {
            value |= u64::from(ptr.add(done).cast::<u16>().read()) << (8 * done);
            done += 2;
        }
        if len - done >= 4 {
            value |= u64::from(ptr.add(done).cast::<u32>().read()) << (8 * done);
            done += 4;
        }
        if len - done >= 4 {
            value |= u64::from(ptr.add(done).cast::<u32>().read()) << (8 * done);
            done += 4;
        }
        if len - done >= 2 {
            value |= u64::from(ptr.add(done).cast::<u16>().read()) << (8 * done);
            done += 2;
        }
        if len - done >= 1 {
            value |= u64::from(ptr.add(done).read()) << (8 * done);
        }
    }
    value
}

/// Reverses `N` source bytes into the low bytes of
/// aligned `u64` destination words, least significant first, the top word zero-padded.
///
/// The `N / 8` full words are the bytes from `src + N % 8`. Where that address is 8-aligned they
/// are read as words. Otherwise the aligned words inside the source are read and shifted
/// together with the boundary bytes, which come from byte, halfword and word loads at aligned
/// addresses. No path reads outside `[src, src + N)`, and every path writes whole words.
///
/// The reversal is [`bswap64`]: one `rev8` on the RV64
/// Earthbender guest has (target-wide, so no scoped instruction is needed there).
///
/// # Safety
/// `N` must be in `1..=32`. `src` must point to `N` readable bytes. `dst` must be 8-aligned
/// and writable for `8 * N.div_ceil(8)` bytes. Source and destination must not overlap.
#[cfg(target_endian = "little")]
#[inline(always)]
pub unsafe fn read_be_into_u64_words<const N: usize>(src: *const u8, dst: *mut u64) {
    const { assert!(N >= 1 && N <= 32) };

    // SAFETY: the caller's contract, with the alignment that the arm names
    unsafe {
        match src.addr() % 8 {
            0 => read_be_u64_words_at::<N, 0>(src, dst),
            1 => read_be_u64_words_at::<N, 1>(src, dst),
            2 => read_be_u64_words_at::<N, 2>(src, dst),
            3 => read_be_u64_words_at::<N, 3>(src, dst),
            4 => read_be_u64_words_at::<N, 4>(src, dst),
            5 => read_be_u64_words_at::<N, 5>(src, dst),
            6 => read_be_u64_words_at::<N, 6>(src, dst),
            // 7, the only other value of `addr % 8`
            misalignment => {
                debug_assert_eq!(misalignment, 7);
                read_be_u64_words_at::<N, 7>(src, dst)
            }
        }
    }
}

/// [`read_be_into_u64_words`] for a source `A` bytes past an 8-byte boundary.
///
/// Output word `i` combines two neighbouring input words with shifts and is then
/// byte-reversed.
#[cfg(target_endian = "little")]
#[inline(always)]
unsafe fn read_be_u64_words_at<const N: usize, const A: usize>(src: *const u8, dst: *mut u64) {
    const { assert!(A < 8) };
    let partial = N % 8;
    let words = N / 8;
    // the full words start `k` bytes past an 8-byte boundary
    let k = (A + partial) % 8;
    // SAFETY: every read is inside `[src, src + N)`: the full words are `[partial, N)` of it,
    // read as the `8 - k` head bytes, the `words - 1` aligned words after them and the `k` tail
    // bytes; the top word is `[0, partial)`. The writes are to `dst[..N.div_ceil(8)]`.
    unsafe {
        let words_src = src.add(partial);
        if words != 0 {
            if k == 0 {
                let inner = words_src.cast::<u64>();
                for i in 0..words {
                    dst.add(words - 1 - i).write(bswap64(inner.add(i).read()));
                }
            } else {
                let low_shift = 8 * k as u32;
                let high_shift = 64 - low_shift;
                let inner = words_src.add(8 - k).cast::<u64>();
                // source bytes `[0, 8 - k)` and `[8 * words - k, 8 * words)`, little-endian
                let head = read_le_bytes_aligned(words_src, k, 8 - k);
                let tail = read_le_bytes_aligned(words_src.add(8 * words - k), 0, k);
                let mut low = head;
                for i in 0..words {
                    let next = if i + 1 < words {
                        inner.add(i).read()
                    } else {
                        tail
                    };
                    dst.add(words - 1 - i)
                        .write(bswap64(low | (next << high_shift)));
                    low = next >> low_shift;
                }
            }
        }
        if partial != 0 {
            let top = read_le_bytes_aligned(src, A, partial);
            dst.add(words)
                .write(bswap64(top) >> (64 - 8 * partial as u32));
        }
    }
}

/// The `8 * N` bytes at `src` as `N` little-endian words, in order, read with aligned loads
/// only: for a source at an 8-byte boundary `N` word loads, otherwise the aligned words inside
/// it shifted together with its first and last bytes (as [`read_be_into_u64_words`] reads, with
/// neither the reversal of the bytes nor that of the words).
#[cfg(target_endian = "little")]
#[inline(always)]
pub fn le_bytes_to_le_words<const N: usize, const BYTES: usize>(bytes: &[u8; BYTES]) -> [u64; N] {
    const { assert!(N >= 1 && BYTES == 8 * N) };
    let src = bytes.as_ptr();
    // SAFETY: `src` points to the `8 * N` readable bytes of `bytes`, with the alignment that
    // the arm names
    unsafe {
        match src.addr() % 8 {
            0 => le_words_at::<N, 0>(src),
            1 => le_words_at::<N, 1>(src),
            2 => le_words_at::<N, 2>(src),
            3 => le_words_at::<N, 3>(src),
            4 => le_words_at::<N, 4>(src),
            5 => le_words_at::<N, 5>(src),
            6 => le_words_at::<N, 6>(src),
            // 7, the only other value of `addr % 8`
            misalignment => {
                debug_assert_eq!(misalignment, 7);
                le_words_at::<N, 7>(src)
            }
        }
    }
}

/// [`le_bytes_to_le_words`] for a source `A` bytes past an 8-byte boundary.
///
/// # Safety
/// `src` must point to `8 * N` readable bytes and be `A` bytes past an 8-byte boundary.
#[cfg(target_endian = "little")]
#[inline(always)]
unsafe fn le_words_at<const N: usize, const A: usize>(src: *const u8) -> [u64; N] {
    const { assert!(A < 8 && N >= 1) };
    let mut words = [0u64; N];
    // SAFETY: every read is inside `[src, src + 8 N)`: either the `N` words of it, aligned for
    // `A = 0`, or its first `8 - A` bytes, the `N - 1` aligned words after them and its last
    // `A` bytes
    unsafe {
        if A == 0 {
            let inner = src.cast::<u64>();
            for (i, word) in words.iter_mut().enumerate() {
                *word = inner.add(i).read();
            }
        } else {
            let low_shift = 8 * (8 - A) as u32;
            let high_shift = 64 - low_shift;
            let inner = src.add(8 - A).cast::<u64>();
            let mut low = read_le_bytes_aligned(src, A, 8 - A);
            for (i, word) in words.iter_mut().enumerate() {
                let next = if i + 1 < N {
                    inner.add(i).read()
                } else {
                    read_le_bytes_aligned(src.add(8 * N - A), 0, A)
                };
                *word = low | (next << low_shift);
                low = next >> high_shift;
            }
        }
    }
    words
}

/// Writes the low `len` (at most eight) bytes of `value`, little-endian, at `ptr`, with the
/// widest stores that are naturally aligned: `ptr` is `at` bytes past an 8-byte boundary. It
/// writes only `[ptr, ptr + len)`. The steps are those of [`read_le_bytes_aligned`].
#[inline(always)]
unsafe fn write_le_bytes_aligned(ptr: *mut u8, at: usize, len: usize, value: u64) {
    debug_assert!(len <= 8);
    let mut done = 0;
    // SAFETY: every store is inside `[ptr, ptr + len)`, at an address that is a multiple of
    // its size: `at + done` is even after the first step and, where four bytes or more are
    // left, a multiple of four after the second
    unsafe {
        if done < len && (at + done) % 2 == 1 {
            ptr.add(done).write((value >> (8 * done)) as u8);
            done += 1;
        }
        if len - done >= 2 && (at + done) % 4 == 2 {
            ptr.add(done)
                .cast::<u16>()
                .write((value >> (8 * done)) as u16);
            done += 2;
        }
        if len - done >= 4 {
            ptr.add(done)
                .cast::<u32>()
                .write((value >> (8 * done)) as u32);
            done += 4;
        }
        if len - done >= 4 {
            ptr.add(done)
                .cast::<u32>()
                .write((value >> (8 * done)) as u32);
            done += 4;
        }
        if len - done >= 2 {
            ptr.add(done)
                .cast::<u16>()
                .write((value >> (8 * done)) as u16);
            done += 2;
        }
        if len - done >= 1 {
            ptr.add(done).write((value >> (8 * done)) as u8);
        }
    }
}

/// Writes four aligned words, least significant first, as 32 big-endian bytes at `dst`.
///
/// Where `dst` is 8-aligned the words are stored reversed. Otherwise the three aligned words
/// inside the destination are each put together from two neighbouring source words, and the
/// bytes at both ends go out as aligned bytes, halfwords and words. No path writes outside
/// `[dst, dst + 32)`.
///
/// # Safety
/// `src` must be 8-aligned and readable for four words, `dst` writable for 32 bytes. Source
/// and destination must not overlap.
#[cfg(target_endian = "little")]
#[inline(always)]
pub unsafe fn write_u64_words_as_be_32(src: *const u64, dst: *mut u8) {
    // SAFETY: the caller's contract, with the alignment that the arm names
    unsafe {
        match dst.addr() % 8 {
            0 => write_u64_words_as_be_32_at::<0>(src, dst),
            1 => write_u64_words_as_be_32_at::<1>(src, dst),
            2 => write_u64_words_as_be_32_at::<2>(src, dst),
            3 => write_u64_words_as_be_32_at::<3>(src, dst),
            4 => write_u64_words_as_be_32_at::<4>(src, dst),
            5 => write_u64_words_as_be_32_at::<5>(src, dst),
            6 => write_u64_words_as_be_32_at::<6>(src, dst),
            // 7, the only other value of `addr % 8`
            misalignment => {
                debug_assert_eq!(misalignment, 7);
                write_u64_words_as_be_32_at::<7>(src, dst)
            }
        }
    }
}

/// [`write_u64_words_as_be_32`] for a destination `A` bytes past an 8-byte boundary.
#[cfg(target_endian = "little")]
#[inline(always)]
unsafe fn write_u64_words_as_be_32_at<const A: usize>(src: *const u64, dst: *mut u8) {
    const { assert!(A < 8) };
    // SAFETY: the reads are the four source words. The writes are `[dst, dst + 32)`: the
    // `8 - A` head bytes, the three aligned words after them and the `A` tail bytes, or the
    // four aligned words where `A` is zero.
    unsafe {
        // The output as little-endian words: word `i` is its bytes `[8 i, 8 i + 8)`
        let stream = |i: usize| bswap64(src.add(3 - i).read());
        if A == 0 {
            let out = dst.cast::<u64>();
            for i in 0..4 {
                out.add(i).write(stream(i));
            }
        } else {
            let head = 8 - A;
            let low_shift = 8 * head as u32;
            let high_shift = 64 - low_shift;
            let out = dst.add(head).cast::<u64>();
            let mut current = stream(0);
            write_le_bytes_aligned(dst, A, head, current);
            for i in 0..3 {
                let next = stream(i + 1);
                out.add(i)
                    .write((current >> low_shift) | (next << high_shift));
                current = next;
            }
            write_le_bytes_aligned(dst.add(32 - A), 0, A, current >> low_shift);
        }
    }
}

/// Reads a big-endian integer into little-endian `u64` limbs, at any alignment of `bytes`.
#[cfg(target_endian = "little")]
#[inline(always)]
pub fn be_bytes_to_le_limbs(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = core::mem::MaybeUninit::<[u64; 4]>::uninit();
    // SAFETY: the source is 32 readable bytes and the destination four aligned, writable words
    // of a local, so they do not overlap; `N = 32` writes all four words
    unsafe {
        read_be_into_u64_words::<32>(bytes.as_ptr(), limbs.as_mut_ptr().cast());
        limbs.assume_init()
    }
}

/// Writes little-endian `u64` limbs as a big-endian integer, at any alignment of `out`.
#[cfg(target_endian = "little")]
#[inline(always)]
pub fn le_limbs_to_be_bytes(limbs: &[u64; 4], out: &mut [u8; 32]) {
    // SAFETY: the source is four aligned, readable words and the destination 32 writable
    // bytes; a shared and an exclusive reference do not overlap
    unsafe { write_u64_words_as_be_32(limbs.as_ptr(), out.as_mut_ptr()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The safe limb helpers against `u64::from_be_bytes` at every input and output alignment
    #[test]
    fn limb_helpers_at_every_alignment() {
        #[repr(align(8))]
        struct Scratch([u8; 48]);

        let payload: [u8; 32] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let reference: [u64; 4] =
            core::array::from_fn(|i| u64::from_be_bytes(payload.as_chunks::<8>().0[3 - i]));
        for offset in 0..8 {
            let mut src = Scratch([0xA5; 48]);
            src.0[8 + offset..40 + offset].copy_from_slice(&payload);
            let input: &[u8; 32] = src.0[8 + offset..40 + offset].try_into().unwrap();
            assert_eq!(be_bytes_to_le_limbs(input), reference);

            let mut dst = Scratch([0xA5; 48]);
            let output: &mut [u8; 32] = (&mut dst.0[8 + offset..40 + offset]).try_into().unwrap();
            le_limbs_to_be_bytes(&reference, output);
            assert_eq!(dst.0, src.0);
        }
    }

    #[test]
    fn packing() {
        assert_eq!(packh(0x34, 0x12), 0x1234);
        assert_eq!(packh(0xff, 0x80), 0x80ff);
        assert_eq!(packw(0x5678, 0x1234), 0x1234_5678);
        assert_eq!(packw(0xffff, 0x8000), 0x8000_ffff);
        assert_eq!(pack(0x89ab_cdef, 0x0123_4567), 0x0123_4567_89ab_cdef);
        assert_eq!(pack(0xffff_ffff, 0x8000_0000), 0x8000_0000_ffff_ffff);
    }

    /// The readers of one word and of whole words against `from_le_bytes` and `from_be_bytes`,
    /// at every offset of an aligned buffer
    #[test]
    fn unaligned_words_at_every_alignment() {
        #[repr(align(8))]
        struct Buffer([u8; 48]);
        let mut buffer = Buffer([0; 48]);
        for (i, byte) in buffer.0.iter_mut().enumerate() {
            // every byte distinct, and the top bits set in some
            *byte = (i as u8).wrapping_mul(0x9d).wrapping_add(0x71);
        }
        for offset in 0..8 {
            let four: &[u8; 4] = buffer.0[offset..offset + 4].try_into().unwrap();
            assert_eq!(read_u32_le(four), u32::from_le_bytes(*four));
            assert_eq!(read_u32_be(four), u32::from_be_bytes(*four));
            let eight: &[u8; 8] = buffer.0[offset..offset + 8].try_into().unwrap();
            assert_eq!(read_u64_le(eight), u64::from_le_bytes(*eight));
            assert_eq!(read_u64_be(eight), u64::from_be_bytes(*eight));
            assert_eq!(
                read_be_uint::<4>(four),
                u64::from(u32::from_be_bytes(*four))
            );
            assert_eq!(read_be_uint::<8>(eight), u64::from_be_bytes(*eight));
            assert_eq!(read_be_uint::<0>(&[]), 0);
            fn check<const N: usize>(bytes: &[u8]) {
                let bytes: &[u8; N] = bytes[..N].try_into().unwrap();
                let expected = bytes
                    .iter()
                    .fold(0u64, |acc, byte| acc << 8 | u64::from(*byte));
                assert_eq!(read_be_uint::<N>(bytes), expected, "{N} bytes");
            }
            let tail = &buffer.0[offset..];
            check::<1>(tail);
            check::<2>(tail);
            check::<3>(tail);
            check::<5>(tail);
            check::<6>(tail);
            check::<7>(tail);
            let all: &[u8; 32] = buffer.0[offset..offset + 32].try_into().unwrap();
            let expected: [u64; 4] = core::array::from_fn(|i| {
                u64::from_le_bytes(all[8 * i..8 * i + 8].try_into().unwrap())
            });
            assert_eq!(le_bytes_to_le_words::<4, 32>(all), expected);
            let one: [u64; 1] = le_bytes_to_le_words::<1, 8>(eight);
            assert_eq!(one, [u64::from_le_bytes(*eight)]);
        }
    }

    #[test]
    fn bswap_words() {
        assert_eq!(bswap64(0x0123_4567_89ab_cdef), 0xefcd_ab89_6745_2301);
        assert_eq!(bswap32(0x1234_5678), 0x7856_3412);
    }

    /// A 32-byte-aligned scratch buffer, so that `offset` is also the misalignment.
    #[repr(C, align(32))]
    struct Scratch([u8; 64]);

    fn payloads() -> impl Iterator<Item = [u8; 32]> {
        let mut state = 0x1234_5678u32;
        let patterned = core::array::from_fn(|i| (i * 37 + 11) as u8);
        core::iter::once(patterned)
            .chain(core::iter::once([0xFF; 32]))
            .chain((0..64).map(move |_| {
                core::array::from_fn(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
            }))
    }

    /// Checks `read_be_into_u64_words::<N>` at the eight misalignments of a 64-bit word against
    /// a byte loop. The source is passed as a pointer derived from a reference to exactly its
    /// `N` bytes, so Miri rejects any read outside them; sentinels around the destination catch
    /// stray writes.
    fn check_read_u64<const N: usize>() {
        let rounded = N.div_ceil(8) * 8;
        for payload in payloads() {
            for offset in 0..=7 {
                for fill in [0x00u8, 0xA5] {
                    let mut src = Scratch([0x5A; 64]);
                    src.0[offset..offset + N].copy_from_slice(&payload[..N]);
                    let source: &[u8] = &src.0[offset..offset + N];
                    assert_eq!(source.as_ptr().addr() % 8, offset);

                    let mut dst_words = [u64::from_ne_bytes([fill; 8]); 8];
                    let window = dst_words[..rounded / 8].as_mut_ptr();

                    // SAFETY: `source` has N readable bytes, the window is aligned and has
                    // room for the rounded bytes, and they do not overlap.
                    unsafe { read_be_into_u64_words::<N>(source.as_ptr(), window) };

                    let mut expected = [fill; 64];
                    expected[N..rounded].fill(0);
                    for i in 0..N {
                        expected[N - 1 - i] = payload[i];
                    }
                    // SAFETY: `[u64; 8]` and `[u8; 64]` have the same size, any bits are valid.
                    let actual = unsafe { core::mem::transmute::<[u64; 8], [u8; 64]>(dst_words) };
                    assert_eq!(
                        actual, expected,
                        "N = {N}, offset = {offset}, fill = {fill:#x}"
                    );
                    assert!(src.0[..offset].iter().all(|&b| b == 0x5A));
                    assert!(src.0[offset + N..].iter().all(|&b| b == 0x5A));
                }
            }
        }
    }

    #[test]
    fn read_be_into_u64_words_alignment_and_sentinels() {
        for n in 1..=32 {
            match n {
                1 => check_read_u64::<1>(),
                2 => check_read_u64::<2>(),
                3 => check_read_u64::<3>(),
                4 => check_read_u64::<4>(),
                5 => check_read_u64::<5>(),
                6 => check_read_u64::<6>(),
                7 => check_read_u64::<7>(),
                8 => check_read_u64::<8>(),
                9 => check_read_u64::<9>(),
                12 => check_read_u64::<12>(),
                15 => check_read_u64::<15>(),
                16 => check_read_u64::<16>(),
                17 => check_read_u64::<17>(),
                20 => check_read_u64::<20>(),
                24 => check_read_u64::<24>(),
                25 => check_read_u64::<25>(),
                31 => check_read_u64::<31>(),
                32 => check_read_u64::<32>(),
                _ => {}
            }
        }
    }

    /// Checks `write_u64_words_as_be_32` at the eight destination misalignments against a byte
    /// loop. The destination is passed as a pointer derived from a reference to exactly its 32
    /// bytes, so Miri rejects any write outside them, and sentinels around it catch one too.
    #[test]
    fn write_u64_words_as_be_32_alignment_and_sentinels() {
        for payload in payloads() {
            // the payload as the big-endian integer, in little-endian limbs
            let limbs: [u64; 4] = core::array::from_fn(|i| {
                u64::from_be_bytes(payload[24 - 8 * i..32 - 8 * i].try_into().unwrap())
            });
            for offset in 0..=7 {
                let mut dst = Scratch([0x5A; 64]);
                let window: &mut [u8] = &mut dst.0[offset..offset + 32];
                assert_eq!(window.as_ptr().addr() % 8, offset);
                // SAFETY: four aligned source words, 32 writable bytes, no overlap
                unsafe { write_u64_words_as_be_32(limbs.as_ptr(), window.as_mut_ptr()) };
                assert_eq!(dst.0[offset..offset + 32], payload, "offset = {offset}");
                assert!(dst.0[..offset].iter().all(|&b| b == 0x5A));
                assert!(dst.0[offset + 32..].iter().all(|&b| b == 0x5A));
            }
        }
    }

    #[test]
    fn the_writer_inverts_the_reader() {
        for payload in payloads() {
            for (source_offset, destination_offset) in [(0, 0), (1, 7), (3, 2), (4, 4), (7, 5)] {
                let mut src = Scratch([0; 64]);
                src.0[source_offset..source_offset + 32].copy_from_slice(&payload);
                let mut limbs = [0u64; 4];
                let mut dst = Scratch([0; 64]);
                // SAFETY: 32 readable bytes, four aligned words, 32 writable bytes, disjoint
                unsafe {
                    read_be_into_u64_words::<32>(
                        src.0[source_offset..].as_ptr(),
                        limbs.as_mut_ptr(),
                    );
                    write_u64_words_as_be_32(
                        limbs.as_ptr(),
                        dst.0[destination_offset..].as_mut_ptr(),
                    );
                }
                assert_eq!(dst.0[destination_offset..destination_offset + 32], payload);
            }
        }
    }
}
