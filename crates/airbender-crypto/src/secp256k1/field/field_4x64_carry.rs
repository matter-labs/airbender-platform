//! secp256k1 limb products and folds using the RV64 carry instructions.

use super::C;

/// `a b` folded below `2^256` up to the last carry
#[inline(always)]
pub(super) fn mul_folded(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let (r0, r1, r2, r3, carry): (u64, u64, u64, u64, u64);
    // SAFETY: registers only, no memory and no stack. Every chain starts with `ADDS`, which sets
    // the flag, and nothing between its instructions writes the flag (`MUL` and `MULHU` do not).
    // No register is read before it is written; an input's register is written only after the
    // last read of that input.
    unsafe {
        core::arch::asm!(
            "mul {t0}, {a0}, {b0}",
            "mul {t1}, {a0}, {b1}",
            "mul {t2}, {a0}, {b2}",
            "mul {t3}, {a0}, {b3}",
            "mulhu {s}, {a0}, {b0}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {s}",
            "mulhu {s}, {a0}, {b1}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mulhu {s}, {a0}, {b2}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mulhu {s}, {a0}, {b3}",
            ".insn r 0x2b, 2, 1, {t4}, zero, {s}",
            "mul {s}, {a1}, {b0}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {s}",
            "mul {s}, {a1}, {b1}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mul {s}, {a1}, {b2}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mul {s}, {a1}, {b3}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            ".insn r 0x2b, 2, 1, {a0}, zero, zero",
            "mulhu {s}, {a1}, {b0}",
            ".insn r 0x2b, 2, 0, {t2}, {t2}, {s}",
            "mulhu {s}, {a1}, {b1}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mulhu {s}, {a1}, {b2}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            "mulhu {s}, {a1}, {b3}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            "mul {s}, {a2}, {b0}",
            ".insn r 0x2b, 2, 0, {t2}, {t2}, {s}",
            "mul {s}, {a2}, {b1}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mul {s}, {a2}, {b2}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            "mul {s}, {a2}, {b3}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            ".insn r 0x2b, 2, 1, {a1}, zero, zero",
            "mulhu {s}, {a2}, {b0}",
            ".insn r 0x2b, 2, 0, {t3}, {t3}, {s}",
            "mulhu {s}, {a2}, {b1}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            "mulhu {s}, {a2}, {b2}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            "mulhu {s}, {a2}, {b3}",
            ".insn r 0x2b, 2, 1, {a1}, {a1}, {s}",
            "mul {s}, {a3}, {b0}",
            ".insn r 0x2b, 2, 0, {t3}, {t3}, {s}",
            "mul {s}, {a3}, {b1}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            "mul {s}, {a3}, {b2}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            "mul {s}, {a3}, {b3}",
            ".insn r 0x2b, 2, 1, {a1}, {a1}, {s}",
            ".insn r 0x2b, 2, 1, {a2}, zero, zero",
            "mulhu {s}, {a3}, {b0}",
            ".insn r 0x2b, 2, 0, {t4}, {t4}, {s}",
            "mulhu {s}, {a3}, {b1}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            "mulhu {s}, {a3}, {b2}",
            ".insn r 0x2b, 2, 1, {a1}, {a1}, {s}",
            "mulhu {s}, {a3}, {b3}",
            ".insn r 0x2b, 2, 1, {a2}, {a2}, {s}",
            "mul {s}, {t4}, {c}",
            ".insn r 0x2b, 2, 0, {t0}, {t0}, {s}",
            "mul {s}, {a0}, {c}",
            ".insn r 0x2b, 2, 1, {t1}, {t1}, {s}",
            "mul {s}, {a1}, {c}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mul {s}, {a2}, {c}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            ".insn r 0x2b, 2, 1, {a3}, zero, zero",
            "mulhu {s}, {t4}, {c}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {s}",
            "mulhu {s}, {a0}, {c}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mulhu {s}, {a1}, {c}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mulhu {s}, {a2}, {c}",
            ".insn r 0x2b, 2, 1, {a3}, {a3}, {s}",
            "mul {s}, {a3}, {c}",
            "mulhu {a3}, {a3}, {c}",
            ".insn r 0x2b, 2, 0, {t0}, {t0}, {s}",
            ".insn r 0x2b, 2, 1, {a3}, {a3}, zero",
            a0 = inout(reg) a[0] => _,
            a1 = inout(reg) a[1] => _,
            a2 = inout(reg) a[2] => _,
            a3 = inout(reg) a[3] => carry,
            b0 = in(reg) b[0],
            b1 = in(reg) b[1],
            b2 = in(reg) b[2],
            b3 = in(reg) b[3],
            t0 = out(reg) r0,
            t1 = out(reg) r1,
            t2 = out(reg) r2,
            t3 = out(reg) r3,
            t4 = out(reg) _,
            s = out(reg) _,
            c = in(reg) C,
            options(pure, nomem, nostack),
        );
    }
    ([r0, r1, r2, r3], carry)
}

/// `a a` folded below `2^256` up to the last carry
#[inline(always)]
pub(super) fn square_folded(a: &[u64; 4]) -> ([u64; 4], u64) {
    let (r0, r1, r2, r3, carry): (u64, u64, u64, u64, u64);
    // SAFETY: registers only, no memory and no stack. Every chain starts with `ADDS`, which sets
    // the flag, and nothing between its instructions writes the flag (`MUL` and `MULHU` do not).
    // No register is read before it is written; an input's register is written only after the
    // last read of that input.
    unsafe {
        core::arch::asm!(
            "mul {t1}, {a0}, {a1}",
            "mul {t2}, {a0}, {a2}",
            "mul {t3}, {a0}, {a3}",
            "mulhu {s}, {a0}, {a1}",
            ".insn r 0x2b, 2, 0, {t2}, {t2}, {s}",
            "mulhu {s}, {a0}, {a2}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mulhu {s}, {a0}, {a3}",
            ".insn r 0x2b, 2, 1, {t4}, zero, {s}",
            "mul {s}, {a1}, {a2}",
            ".insn r 0x2b, 2, 0, {t3}, {t3}, {s}",
            "mul {s}, {a1}, {a3}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            ".insn r 0x2b, 2, 1, {t5}, zero, zero",
            "mulhu {s}, {a1}, {a2}",
            ".insn r 0x2b, 2, 0, {t4}, {t4}, {s}",
            "mulhu {s}, {a1}, {a3}",
            ".insn r 0x2b, 2, 1, {t5}, {t5}, {s}",
            "mul {s}, {a2}, {a3}",
            ".insn r 0x2b, 2, 0, {t5}, {t5}, {s}",
            "mulhu {s}, {a2}, {a3}",
            ".insn r 0x2b, 2, 1, {t6}, zero, {s}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {t1}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {t2}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {t3}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {t4}",
            ".insn r 0x2b, 2, 1, {t5}, {t5}, {t5}",
            ".insn r 0x2b, 2, 1, {t6}, {t6}, {t6}",
            ".insn r 0x2b, 2, 1, {t7}, zero, zero",
            "mul {t0}, {a0}, {a0}",
            "mulhu {s}, {a0}, {a0}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {s}",
            "mul {s}, {a1}, {a1}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mulhu {s}, {a1}, {a1}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mul {s}, {a2}, {a2}",
            ".insn r 0x2b, 2, 1, {t4}, {t4}, {s}",
            "mulhu {s}, {a2}, {a2}",
            ".insn r 0x2b, 2, 1, {t5}, {t5}, {s}",
            "mul {s}, {a3}, {a3}",
            ".insn r 0x2b, 2, 1, {t6}, {t6}, {s}",
            "mulhu {s}, {a3}, {a3}",
            ".insn r 0x2b, 2, 1, {t7}, {t7}, {s}",
            "mul {s}, {t4}, {c}",
            ".insn r 0x2b, 2, 0, {t0}, {t0}, {s}",
            "mul {s}, {t5}, {c}",
            ".insn r 0x2b, 2, 1, {t1}, {t1}, {s}",
            "mul {s}, {t6}, {c}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mul {s}, {t7}, {c}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            ".insn r 0x2b, 2, 1, {a0}, zero, zero",
            "mulhu {s}, {t4}, {c}",
            ".insn r 0x2b, 2, 0, {t1}, {t1}, {s}",
            "mulhu {s}, {t5}, {c}",
            ".insn r 0x2b, 2, 1, {t2}, {t2}, {s}",
            "mulhu {s}, {t6}, {c}",
            ".insn r 0x2b, 2, 1, {t3}, {t3}, {s}",
            "mulhu {s}, {t7}, {c}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, {s}",
            "mul {s}, {a0}, {c}",
            "mulhu {a0}, {a0}, {c}",
            ".insn r 0x2b, 2, 0, {t0}, {t0}, {s}",
            ".insn r 0x2b, 2, 1, {a0}, {a0}, zero",
            a0 = inout(reg) a[0] => carry,
            a1 = in(reg) a[1],
            a2 = in(reg) a[2],
            a3 = in(reg) a[3],
            t0 = out(reg) r0,
            t1 = out(reg) r1,
            t2 = out(reg) r2,
            t3 = out(reg) r3,
            t4 = out(reg) _,
            t5 = out(reg) _,
            t6 = out(reg) _,
            t7 = out(reg) _,
            s = out(reg) _,
            c = in(reg) C,
            options(pure, nomem, nostack),
        );
    }
    ([r0, r1, r2, r3], carry)
}

#[inline(always)]
pub(super) fn product(a: u64, b: u64) -> (u64, u64) {
    let n = u128::from(a) * u128::from(b);
    (n as u64, (n >> 64) as u64)
}

#[inline(always)]
pub(super) fn mac_one(a: u64, b: u64, c: u64) -> (u64, u64) {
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

// Each chain starts with ADDS or SUBS, then uses ADDC or SUBC.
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

}

/// The low limbs of the difference and the borrow as a mask. SUBC from
/// zero gives all ones on a borrow and zero otherwise.
#[inline(always)]
pub(super) fn sub_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0; 4];
    let mask: u64;
    limb_chain!(@asm a, b, out, 2, 3,
        [".insn r 0x2b, 2, 3, {mask}, zero, zero",] [mask = lateout(reg) mask,];
        (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
    (out, mask)
}

/// The low limbs of the sum and the carry as a mask.
#[inline(always)]
pub(super) fn add_mask(a: [u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0; 4];
    let mask: u64;
    limb_chain!(@asm a, b, out, 0, 1,
        [".insn r 0x2b, 2, 1, {mask}, zero, zero", "neg {mask}, {mask}",] [mask = lateout(reg) mask,];
        (s1,x1,y1,1),(s2,x2,y2,2),(s3,x3,y3,3));
    (out, mask)
}
