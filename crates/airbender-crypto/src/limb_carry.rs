//! Limb arithmetic with a carry flag.
//!
//! With `cfg(earthbender_carry_ops)` (the RV64 machine of Earthbender) a limb of a sum or of a
//! difference is one instruction: `ADDS` and `SUBS` start a chain and set the flag, `ADDC` and
//! `SUBC` continue it (custom-1, `funct3 = 2`, `funct7 = 0..=3`). Each asm block starts a fresh
//! flag chain and consumes every flag it needs within that block.
//!
//! Without it the same functions are portable Rust, on every target: callers do not test the
//! cfg, and their tests cover everything here but the instructions themselves.
//!
//! Public for now, for the `U256` of zksync-os, which is built on the same instructions: the
//! chains [`add`], [`sub`], [`wrapping_add`], [`wrapping_sub`] and the four-limb product
//! [`bp_limb_product4`] (with `cfg(earthbender_carry_ops)` only). The rest is the crate's own.

// which functions have callers depends on the fields of the build
#![allow(dead_code)]

#[cfg(earthbender_carry_ops)]
#[inline(always)]
pub(crate) fn product(a: u64, b: u64) -> (u64, u64) {
    let n = u128::from(a) * u128::from(b);
    (n as u64, (n >> 64) as u64)
}

#[cfg(earthbender_carry_ops)]
#[inline(always)]
pub(crate) fn mac_one(a: u64, b: u64, c: u64) -> (u64, u64) {
    let (mut lo, mut hi) = product(a, b);
    // SAFETY: register-only addition of a zero-extended limb.
    unsafe {
        core::arch::asm!(
            ".insn r 0x2b, 2, 0, {lo}, {lo}, {c}",
            ".insn r 0x2b, 2, 1, {hi}, {hi}, zero",
            lo = inout(reg) lo, hi = inout(reg) hi, c = in(reg) c,
            options(nomem, nostack),
        )
    }
    (lo, hi)
}

#[cfg(earthbender_carry_ops)]
#[inline(always)]
pub(crate) fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let (mut lo, mut hi) = product(a, b);
    // SAFETY: ADDS starts each two-word sum. ADDC adds its carry to hi.
    unsafe {
        core::arch::asm!(
            ".insn r 0x2b, 2, 0, {lo}, {lo}, {c}",
            ".insn r 0x2b, 2, 1, {hi}, {hi}, zero",
            ".insn r 0x2b, 2, 0, {lo}, {lo}, {d}",
            ".insn r 0x2b, 2, 1, {hi}, {hi}, zero",
            lo = inout(reg) lo, hi = inout(reg) hi, c = in(reg) c, d = in(reg) d,
            options(nomem, nostack),
        )
    }
    (lo, hi)
}

// SUBS/SUBC leave carry set when there was no borrow. The last ADDC reads
// this bit (zero + zero + C). Return conventional overflow/borrow booleans.
//
// The sum goes to registers of its own: an operand that the caller still needs (the sum under
// a trial subtraction of the modulus) is not copied first. A chain whose carry the caller knows
// leaves the flag unread, and the next chain overwrites it.
#[cfg(earthbender_carry_ops)]
macro_rules! limb_chain {
    (@asm $a:ident, $b:ident, $out:ident, $start:literal, $next:literal,
     [$($template:tt)*] [$($operand:tt)*]; $(($s:ident, $x:ident, $y:ident, $i:literal)),+) => {
        // SAFETY: all operands are registers. The first instruction defines the flag before
        // any instruction reads it.
        unsafe { core::arch::asm!(
            concat!(".insn r 0x2b, 2, ", $start, ", {s0}, {x0}, {y0}"),
            $(concat!(".insn r 0x2b, 2, ", $next, ", {", stringify!($s), "}, {", stringify!($x), "}, {", stringify!($y), "}"),)+
            $($template)*
            s0 = out(reg) $out[0], x0 = in(reg) $a[0], y0 = in(reg) $b[0],
            $($s = out(reg) $out[$i], $x = in(reg) $a[$i], $y = in(reg) $b[$i],)+
            $($operand)*
            options(pure, nomem, nostack),
        ) }
    };
    (flag $a:ident, $b:ident, $out:ident, $start:literal, $next:literal, $sub:expr; $($limb:tt),+) => {{
        let flag: u64;
        limb_chain!(@asm $a, $b, $out, $start, $next,
            [".insn r 0x2b, 2, 1, {flag}, zero, zero",] [flag = lateout(reg) flag,]; $($limb),+);
        (flag != 0) ^ $sub
    }};
    ($a:ident, $b:ident, $out:ident, $start:literal, $next:literal; $($limb:tt),+) => {
        limb_chain!(@asm $a, $b, $out, $start, $next, [] []; $($limb),+)
    };
}

/// The low limbs of the difference and the borrow as a mask. SUBC from
/// zero gives all ones on a borrow and zero otherwise.
#[cfg(earthbender_carry_ops)]
#[inline(always)]
pub(crate) fn sub_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0; 4];
    let mask: u64;
    limb_chain!(@asm a, b, out, 2, 3,
        [".insn r 0x2b, 2, 3, {mask}, zero, zero",] [mask = lateout(reg) mask,];
        (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
    (out, mask)
}

/// The low limbs of the sum and the carry as a mask.
#[cfg(earthbender_carry_ops)]
#[inline(always)]
pub(crate) fn add_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0; 4];
    let mask: u64;
    limb_chain!(@asm a, b, out, 0, 1,
        [".insn r 0x2b, 2, 1, {mask}, zero, zero", "neg {mask}, {mask}",] [mask = lateout(reg) mask,];
        (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
    (out, mask)
}

#[cfg(not(earthbender_carry_ops))]
#[inline(always)]
pub(crate) fn sub_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (r, borrow) = sub(a, b);
    (r, (borrow as u64).wrapping_neg())
}

#[cfg(not(earthbender_carry_ops))]
#[inline(always)]
pub(crate) fn add_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (r, carry) = add(a, b);
    (r, (carry as u64).wrapping_neg())
}

/// The portable chain: `a op= b` limb by limb, and the carry or borrow out
macro_rules! portable_chain {
    ($a:expr, $b:expr, $overflow:ident) => {{
        let mut carry = false;
        for (x, y) in $a.iter_mut().zip($b) {
            let (s, c1) = x.$overflow(*y);
            let (s, c2) = s.$overflow(u64::from(carry));
            *x = s;
            carry = c1 | c2;
        }
        carry
    }};
}

macro_rules! chain_fn {
    ($(#[$doc:meta])* $name:ident, $(#[$exact_doc:meta])* $exact:ident,
     $(#[$wrapping_doc:meta])* $wrapping:ident,
     $start:literal, $next:literal, $sub:literal, $overflow:ident) => {
        $(#[$doc])*
        #[inline(always)]
        pub fn $name<const N: usize>(a: [u64; N], b: &[u64; N]) -> ([u64; N], bool) {
            #[cfg(earthbender_carry_ops)]
            {
                let mut out = [0u64; N];
                match N {
                    4 => {
                        let overflow = limb_chain!(flag a, b, out, $start, $next, $sub;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
                        return (out, overflow);
                    }
                    6 => {
                        let overflow = limb_chain!(flag a, b, out, $start, $next, $sub;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3),(s4,x4,y4,4),(s5,x5,y5,5));
                        return (out, overflow);
                    }
                    _ => {}
                }
            }
            let mut a = a;
            let overflow = portable_chain!(a, b, $overflow);
            (a, overflow)
        }

        $(#[$exact_doc])*
        #[inline(always)]
        pub fn $exact<const N: usize>(a: [u64; N], b: &[u64; N]) -> [u64; N] {
            #[cfg(earthbender_carry_ops)]
            {
                let mut out = [0u64; N];
                match N {
                    4 => {
                        limb_chain!(a, b, out, $start, $next;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
                        return out;
                    }
                    6 => {
                        limb_chain!(a, b, out, $start, $next;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3),(s4,x4,y4,4),(s5,x5,y5,5));
                        return out;
                    }
                    _ => {}
                }
            }
            let mut a = a;
            let overflow = portable_chain!(a, b, $overflow);
            debug_assert!(!overflow);
            a
        }

        $(#[$wrapping_doc])*
        #[inline(always)]
        pub fn $wrapping<const N: usize>(a: [u64; N], b: &[u64; N]) -> [u64; N] {
            #[cfg(earthbender_carry_ops)]
            {
                let mut out = [0u64; N];
                match N {
                    4 => {
                        limb_chain!(a, b, out, $start, $next;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
                        return out;
                    }
                    6 => {
                        limb_chain!(a, b, out, $start, $next;
                            (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3),(s4,x4,y4,4),(s5,x5,y5,5));
                        return out;
                    }
                    _ => {}
                }
            }
            let mut a = a;
            let _ = portable_chain!(a, b, $overflow);
            a
        }
    };
}
chain_fn!(
    /// `a + b` modulo `2^(64 N)`, and whether it carried
    add,
    /// `a + b` for a sum that the caller knows to fit: the flag is not read
    add_exact,
    /// `a + b` modulo `2^(64 N)`: the flag is not read
    wrapping_add,
    "0",
    "1",
    false,
    overflowing_add
);
chain_fn!(
    /// `a - b` modulo `2^(64 N)`, and whether it borrowed
    sub,
    /// `a - b` for `a >= b`, which the caller knows: the flag is not read
    sub_exact,
    /// `a - b` modulo `2^(64 N)`: the flag is not read
    wrapping_sub,
    "2",
    "3",
    true,
    overflowing_sub
);

/// `a - b - borrow` modulo `2^(64 N)`, and whether it borrowed: the upper chain of a difference
/// whose halves are apart
#[inline(always)]
pub(crate) fn sub_with_borrow<const N: usize>(
    a: [u64; N],
    b: &[u64; N],
    borrow: bool,
) -> ([u64; N], bool) {
    #[cfg(earthbender_carry_ops)]
    if N == 4 {
        let mut out = [0u64; N];
        let mut flag = u64::from(borrow);
        // SAFETY: all operands are registers. SUBS of `0 - borrow` defines the flag before any
        // instruction reads it: set (no borrow) exactly if `borrow` is zero, as a chain below
        // this one would leave it. The last ADDC reads the flag of the chain (zero + zero + C).
        unsafe {
            core::arch::asm!(
                ".insn r 0x2b, 2, 2, {flag}, zero, {flag}",
                ".insn r 0x2b, 2, 3, {s0}, {x0}, {y0}",
                ".insn r 0x2b, 2, 3, {s1}, {x1}, {y1}",
                ".insn r 0x2b, 2, 3, {s2}, {x2}, {y2}",
                ".insn r 0x2b, 2, 3, {s3}, {x3}, {y3}",
                ".insn r 0x2b, 2, 1, {flag}, zero, zero",
                flag = inout(reg) flag,
                s0 = out(reg) out[0], x0 = in(reg) a[0], y0 = in(reg) b[0],
                s1 = out(reg) out[1], x1 = in(reg) a[1], y1 = in(reg) b[1],
                s2 = out(reg) out[2], x2 = in(reg) a[2], y2 = in(reg) b[2],
                s3 = out(reg) out[3], x3 = in(reg) a[3], y3 = in(reg) b[3],
                options(pure, nomem, nostack),
            )
        }
        return (out, flag == 0);
    }
    let (mut a, mut borrow) = (a, borrow);
    for (x, y) in a.iter_mut().zip(b) {
        let (d, b1) = x.overflowing_sub(*y);
        let (d, b2) = d.overflowing_sub(u64::from(borrow));
        *x = d;
        borrow = b1 | b2;
    }
    (a, borrow)
}

/// `a + b` modulo `2^(64 N)` for a sum that the caller knows to carry (a difference that
/// borrowed, brought back by the modulus): the flag is not read
#[inline(always)]
pub(crate) fn add_wrapping<const N: usize>(a: [u64; N], b: &[u64; N]) -> [u64; N] {
    #[cfg(earthbender_carry_ops)]
    {
        let mut out = [0u64; N];
        match N {
            4 => {
                limb_chain!(a, b, out, "0", "1"; (s1, x1, y1, 1), (s2, x2, y2, 2), (s3, x3, y3, 3));
                return out;
            }
            6 => {
                limb_chain!(a, b, out, "0", "1";
                    (s1, x1, y1, 1), (s2, x2, y2, 2), (s3, x3, y3, 3), (s4, x4, y4, 4), (s5, x5, y5, 5));
                return out;
            }
            _ => {}
        }
    }
    let mut a = a;
    let carry = portable_chain!(a, b, overflowing_add);
    debug_assert!(carry);
    a
}

// A chain over limbs in memory, for the double-width values: `2 N` limbs do not fit in the
// registers of one asm block next to their operands. Four instructions a limb (two loads, the
// sum, the store), as the compiler has it for values that live in memory anyway. `flag` reads
// the carry out as [`limb_chain`] does; without it the block ends with the flag unread, which
// the next chain overwrites.
#[cfg(earthbender_carry_ops)]
macro_rules! memory_chain {
    (@limb $op:literal, $offset:literal) => {
        concat!(
            "ld {x}, ", $offset, "({a})\n",
            "ld {y}, ", $offset, "({b})\n",
            ".insn r 0x2b, 2, ", $op, ", {x}, {x}, {y}\n",
            "sd {x}, ", $offset, "({a})",
        )
    };
    (flag $a:expr, $b:expr, $start:literal, $next:literal; $($offset:literal),+) => {{
        let flag: u64;
        // SAFETY: the caller gives `a` valid for reads and writes and `b` valid for reads of
        // the limbs at these offsets; the first instruction on the flag defines it
        unsafe { core::arch::asm!(
            memory_chain!(@limb $start, "0"),
            $(memory_chain!(@limb $next, $offset),)+
            ".insn r 0x2b, 2, 1, {x}, zero, zero",
            a = in(reg) $a, b = in(reg) $b, x = out(reg) flag, y = out(reg) _,
            options(nostack),
        ) }
        flag != 0
    }};
    ($a:expr, $b:expr, $start:literal, $next:literal; $($offset:literal),+) => {{
        // SAFETY: as above
        unsafe { core::arch::asm!(
            memory_chain!(@limb $start, "0"),
            $(memory_chain!(@limb $next, $offset),)+
            a = in(reg) $a, b = in(reg) $b, x = out(reg) _, y = out(reg) _,
            options(nostack),
        ) }
    }};
}

/// The portable chain over the `limbs` limbs at `a` and `b`
///
/// # Safety
/// `a` must be valid for reads and writes of `limbs` limbs and `b` for reads of them. They may
/// be the same place.
#[inline(always)]
unsafe fn portable_wide_chain(
    a: *mut u64,
    b: *const u64,
    limbs: usize,
    step: fn(u64, u64) -> (u64, bool),
) -> bool {
    let mut carry = false;
    for i in 0..limbs {
        // SAFETY: limb `i` of both, in bounds by the caller's contract
        unsafe {
            let (s, c1) = step(a.add(i).read(), b.add(i).read());
            let (s, c2) = step(s, u64::from(carry));
            a.add(i).write(s);
            carry = c1 | c2;
        }
    }
    carry
}

/// `a += b` over the `2 N` limbs at `a` and `b`, modulo `2^(128 N)`. The carry out is not
/// returned: the callers' sums fit.
///
/// # Safety
/// `a` must be valid for reads and writes of `2 N` limbs and `b` for reads of them. They may be
/// the same place.
#[inline(always)]
pub(crate) unsafe fn add_wide<const N: usize>(a: *mut u64, b: *const u64) {
    #[cfg(earthbender_carry_ops)]
    match N {
        4 => return memory_chain!(a, b, "0", "1"; "8", "16", "24", "32", "40", "48", "56"),
        6 => {
            return memory_chain!(a, b, "0", "1";
                "8", "16", "24", "32", "40", "48", "56", "64", "72", "80", "88")
        }
        _ => {}
    }
    // SAFETY: the caller's contract
    let carry = unsafe { portable_wide_chain(a, b, 2 * N, u64::overflowing_add) };
    debug_assert!(!carry);
}

/// `a -= b` over the `2 N` limbs at `a` and `b`, modulo `2^(128 N)`: whether it borrowed
///
/// # Safety
/// As [`add_wide`].
#[inline(always)]
pub(crate) unsafe fn sub_wide<const N: usize>(a: *mut u64, b: *const u64) -> bool {
    #[cfg(earthbender_carry_ops)]
    match N {
        // SUBS/SUBC leave the flag set when there was no borrow
        4 => return !memory_chain!(flag a, b, "2", "3"; "8", "16", "24", "32", "40", "48", "56"),
        6 => {
            return !memory_chain!(flag a, b, "2", "3";
                "8", "16", "24", "32", "40", "48", "56", "64", "72", "80", "88")
        }
        _ => {}
    }
    // SAFETY: the caller's contract
    unsafe { portable_wide_chain(a, b, 2 * N, u64::overflowing_sub) }
}

/// [`sub_wide`] for a difference that the caller knows not to borrow: the flag is not read
///
/// # Safety
/// As [`add_wide`].
#[inline(always)]
pub(crate) unsafe fn sub_wide_exact<const N: usize>(a: *mut u64, b: *const u64) {
    #[cfg(earthbender_carry_ops)]
    match N {
        4 => return memory_chain!(a, b, "2", "3"; "8", "16", "24", "32", "40", "48", "56"),
        6 => {
            return memory_chain!(a, b, "2", "3";
                "8", "16", "24", "32", "40", "48", "56", "64", "72", "80", "88")
        }
        _ => {}
    }
    // SAFETY: the caller's contract
    let borrow = unsafe { portable_wide_chain(a, b, 2 * N, u64::overflowing_sub) };
    debug_assert!(!borrow);
}

#[cfg(earthbender_carry_ops)]
core::arch::global_asm!(include_str!("limb_product.S"));

#[cfg(earthbender_carry_ops)]
unsafe extern "C" {
    /// `a b` for four limbs each, the eight limbs of the product written to `dst`, least
    /// significant first.
    ///
    /// # Safety
    /// `a` and `b` must be readable for four limbs and `dst` writable for eight. `dst` is outside
    /// both operands, or it is `a` itself, with `b` outside the eight limbs or at `dst + 4` (the
    /// product over two adjacent factors): the routine reads `b` whole before it writes anything,
    /// and the limb of `a` at an index before it writes the limb of the product at that index.
    /// `gen_limb_product.py --check` runs the routine in both layouts.
    pub fn bp_limb_product4(dst: *mut u64, a: *const u64, b: *const u64);
    pub(crate) fn bp_limb_product6(dst: *mut u64, a: *const u64, b: *const u64);
    /// Four-limb Montgomery product below 2p, before the final subtraction.
    pub(crate) fn bp_limb_montgomery4(
        dst: *mut u64,
        a: *const u64,
        b: *const u64,
        p: *const u64,
        inv: u64,
    );
    /// Six-limb Montgomery product below 2p, before the final subtraction.
    pub(crate) fn bp_limb_montgomery6(
        dst: *mut u64,
        a: *const u64,
        b: *const u64,
        p: *const u64,
        inv: u64,
    );
    /// Twelve-limb square of a six-limb operand below 2^383.
    pub(crate) fn bp_limb_square6(dst: *mut u64, a: *const u64);
    pub(crate) fn bp_limb_reduce4(wide: *mut u64, p: *const u64, inv: u64);
    pub(crate) fn bp_limb_reduce6(wide: *mut u64, p: *const u64, inv: u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words() -> impl Iterator<Item = u64> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        core::iter::repeat_with(move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // edge limbs often, so that carries run through whole chains
            match state >> 61 {
                0 => 0,
                1 => u64::MAX,
                _ => state,
            }
        })
    }

    fn as_u128s<const L: usize>(limbs: &[u64; L]) -> impl Iterator<Item = u128> + '_ {
        limbs
            .chunks(2)
            .map(|pair| u128::from(pair[0]) | u128::from(pair[1]) << 64)
    }

    /// `a ± b` over 128-bit digits, the reference of the chains
    fn reference<const L: usize>(a: &[u64; L], b: &[u64; L], subtract: bool) -> ([u64; L], bool) {
        let mut result = [0u64; L];
        let mut carry = false;
        for (i, (x, y)) in as_u128s(a).zip(as_u128s(b)).enumerate() {
            let (digit, first, second) = if subtract {
                let (d, first) = x.overflowing_sub(y);
                let (d, second) = d.overflowing_sub(u128::from(carry));
                (d, first, second)
            } else {
                let (d, first) = x.overflowing_add(y);
                let (d, second) = d.overflowing_add(u128::from(carry));
                (d, first, second)
            };
            result[2 * i] = digit as u64;
            result[2 * i + 1] = (digit >> 64) as u64;
            carry = first | second;
        }
        (result, carry)
    }

    /// The variants that leave the flag unread, where their contracts hold
    fn check_exact<const L: usize>(a: &[u64; L], b: &[u64; L]) {
        let (sum, carry) = reference(a, b, false);
        assert_eq!(wrapping_add(*a, b), sum);
        assert_eq!(wrapping_sub(*a, b), reference(a, b, true).0);
        if carry {
            assert_eq!(add_wrapping(*a, b), sum);
        } else {
            assert_eq!(add_exact(*a, b), sum);
        }
        let (difference, borrow) = reference(a, b, true);
        if !borrow {
            assert_eq!(sub_exact(*a, b), difference);
        }
    }

    #[test]
    fn a_borrow_in_continues_a_chain() {
        let mut words = words();
        for _ in 0..2000 {
            let a: [u64; 8] = core::array::from_fn(|_| words.next().unwrap());
            let b: [u64; 8] = core::array::from_fn(|_| words.next().unwrap());
            let (expected, expected_borrow) = reference(&a, &b, true);
            let half = |x: &[u64; 8], i: usize| -> [u64; 4] { core::array::from_fn(|j| x[i + j]) };
            let (low, borrow) = sub(half(&a, 0), &half(&b, 0));
            let (high, borrow) = sub_with_borrow(half(&a, 4), &half(&b, 4), borrow);
            assert_eq!((low, high), (half(&expected, 0), half(&expected, 4)));
            assert_eq!(borrow, expected_borrow);
            // both borrows in, on the same operands
            for borrow in [false, true] {
                let (difference, out) = sub_with_borrow(half(&a, 0), &half(&b, 0), borrow);
                let (plain, first) = sub(half(&a, 0), &half(&b, 0));
                let mut one = [0u64; 4];
                one[0] = u64::from(borrow);
                let (plain, second) = sub(plain, &one);
                assert_eq!((difference, out), (plain, first | second));
            }
        }
    }

    #[test]
    fn chains_match_the_reference() {
        let mut words = words();
        for _ in 0..2000 {
            let a4: [u64; 4] = core::array::from_fn(|_| words.next().unwrap());
            let b4: [u64; 4] = core::array::from_fn(|_| words.next().unwrap());
            assert_eq!(add(a4, &b4), reference(&a4, &b4, false));
            assert_eq!(sub(a4, &b4), reference(&a4, &b4, true));
            check_exact(&a4, &b4);
            let a6: [u64; 6] = core::array::from_fn(|_| words.next().unwrap());
            let b6: [u64; 6] = core::array::from_fn(|_| words.next().unwrap());
            assert_eq!(add(a6, &b6), reference(&a6, &b6, false));
            assert_eq!(sub(a6, &b6), reference(&a6, &b6, true));
            check_exact(&a6, &b6);

            let a8: [u64; 8] = core::array::from_fn(|_| words.next().unwrap());
            let b8: [u64; 8] = core::array::from_fn(|_| words.next().unwrap());
            let (difference, borrow) = reference(&a8, &b8, true);
            let mut wide = a8;
            // SAFETY: both are eight limbs
            assert_eq!(
                unsafe { sub_wide::<4>(wide.as_mut_ptr(), b8.as_ptr()) },
                borrow
            );
            assert_eq!(wide, difference);
            let (sum, carry) = reference(&difference, &b8, false);
            assert_eq!(sum, a8);
            if !carry {
                // SAFETY: both are eight limbs, and the sum fits
                unsafe { add_wide::<4>(wide.as_mut_ptr(), b8.as_ptr()) };
                assert_eq!(wide, a8);
            }

            let a12: [u64; 12] = core::array::from_fn(|_| words.next().unwrap());
            let b12: [u64; 12] = core::array::from_fn(|_| words.next().unwrap());
            let (difference, borrow) = reference(&a12, &b12, true);
            let mut wide = a12;
            // SAFETY: both are twelve limbs
            assert_eq!(
                unsafe { sub_wide::<6>(wide.as_mut_ptr(), b12.as_ptr()) },
                borrow
            );
            assert_eq!(wide, difference);
            if !borrow {
                let mut exact = a12;
                // SAFETY: both are twelve limbs, and the difference does not borrow
                unsafe { sub_wide_exact::<6>(exact.as_mut_ptr(), b12.as_ptr()) };
                assert_eq!(exact, difference);
            }
        }
    }
}
