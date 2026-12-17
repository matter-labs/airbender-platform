//! Aligned word and boundary-byte accesses for the RV64 secp256k1 field.

/// Reverses the bytes of one word. On the RV64 guest of Earthbender this is a scoped Zbkb `rev8`.
#[inline(always)]
pub fn bswap64(value: u64) -> u64 {
    #[cfg(target_arch = "riscv64")]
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

    #[cfg(not(target_arch = "riscv64"))]
    {
        value.swap_bytes()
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
