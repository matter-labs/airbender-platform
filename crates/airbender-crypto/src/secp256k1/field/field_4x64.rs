//! The secp256k1 base field in four saturated 64-bit limbs for the RV64 guest.
//!
//! `p = 2^256 - C` with `C = 2^32 + 977`. An element is any representative of its residue below
//! `2^256`: the canonical one, or for the residues below `C` also that plus `p` (the "weak" form,
//! as the delegated field has it). So there are no magnitudes and nothing to normalize between
//! operations; the comparisons are modulo `p`, and the encodings and the parity reduce first.
//! Carry propagation can branch on field values.

use super::field_5x52::FieldStorage5x52;
use crate::k256::FieldBytes;

/// `2^256 mod p`
const C: u64 = 0x1_0000_03D1;
/// The lowest limb of `p`; the other three are `u64::MAX`
const P0: u64 = C.wrapping_neg();

/// `a * b + c + d`, which fits: `(2^64 - 1)^2 + 2 (2^64 - 1) = 2^128 - 1`
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let wide = a as u128 * b as u128 + c as u128 + d as u128;
    (wide as u64, (wide >> 64) as u64)
}

#[cfg(target_arch = "riscv64")]
use carry::{mac_one, product};

#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn mac_one(a: u64, b: u64, c: u64) -> (u64, u64) {
    mac(a, b, c, 0)
}

#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn product(a: u64, b: u64) -> (u64, u64) {
    mac(a, b, 0, 0)
}

/// `a + b + carry`
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn adc(a: u64, b: u64, carry: bool) -> (u64, bool) {
    let (sum, first) = a.overflowing_add(b);
    let (sum, second) = sum.overflowing_add(carry as u64);
    (sum, first | second)
}

/// `a - b - borrow`
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn sbb(a: u64, b: u64, borrow: bool) -> (u64, bool) {
    let (difference, first) = a.overflowing_sub(b);
    let (difference, second) = difference.overflowing_sub(borrow as u64);
    (difference, first | second)
}

/// `r + carry * 2^64` folded below `2^256`, for a small `carry` (1 or 2): the path of the rare
/// carries, out of line. Its callers are the addition, whose fold of `2^256` carried out of the
/// lowest limb, and the folds of the products, whose carry overflows the second limb.
///
/// A carry past `2^256` is `C` once more. The limbs above the second are zero then and the second
/// is below `carry`, so the sum is below `2^64 + 2^64 carry`: adding `C` cannot pass `2^256`
/// again, and a carry out of the lowest limb fits the second. (After an addition the lowest limb
/// is below `C` at that point, so there it does not carry.)
// Passing the limbs separately keeps the caller from spilling them on the common path.
#[cold]
#[inline(never)]
fn carry_up(r0: u64, r1: u64, r2: u64, r3: u64, carry: u64) -> [u64; 4] {
    let mut r = [r0, r1, r2, r3];
    let (sum, overflow) = r[1].overflowing_add(carry);
    r[1] = sum;
    if !overflow {
        return r;
    }

    let (sum, overflow) = r[2].overflowing_add(1);
    r[2] = sum;
    if !overflow {
        return r;
    }

    let (sum, overflow) = r[3].overflowing_add(1);
    r[3] = sum;
    if !overflow {
        return r;
    }

    let (sum, overflow) = r[0].overflowing_add(C);
    r[0] = sum;
    if overflow {
        r[1] += 1;
    }
    r
}

/// `r - 2^64` brought back below `2^256`: the path of the rare borrows, out of line. Its callers
/// subtract `C` from the lowest limb to fold a borrow past `2^256`.
///
/// A borrow past `2^256` is `C` once more, which that lowest limb has: nothing borrows again.
#[cold]
#[inline(never)]
fn borrow_up(r0: u64, r1: u64, r2: u64, r3: u64) -> [u64; 4] {
    let mut r = [r0, r1, r2, r3];
    let (difference, borrow) = r[1].overflowing_sub(1);
    r[1] = difference;
    if !borrow {
        return r;
    }

    let (difference, borrow) = r[2].overflowing_sub(1);
    r[2] = difference;
    if !borrow {
        return r;
    }

    let (difference, borrow) = r[3].overflowing_sub(1);
    r[3] = difference;
    if !borrow {
        return r;
    }

    r[0] -= C;
    r
}

/// `low + C * high` up to its last carry: `(r, carry)` with the sum congruent to
/// `r + carry * 2^64`.
///
/// The sum is `top * 2^256 + r` with `top <= C`, and `top * 2^256` is `top * C`, below
/// `2^67`: it goes into the lowest limb, and what it carries (0, 1 or 2) is the carry.
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn fold_wide(low: [u64; 4], high: [u64; 4]) -> ([u64; 4], u64) {
    let (r0, carry) = mac_one(high[0], C, low[0]);
    let (r1, carry) = mac(high[1], C, low[1], carry);
    let (r2, carry) = mac(high[2], C, low[2], carry);
    let (r3, carry) = mac(high[3], C, low[3], carry);
    let (r0, carry) = mac_one(carry, C, r0);
    ([r0, r1, r2, r3], carry)
}

/// `r + carry * 2^64` folded below `2^256`, for the carry of a fold (0, 1 or 2): it goes into
/// the second limb, which overflows only if it is `2^64 - 2` or more: the cold path.
#[inline(always)]
fn settle([r0, r1, r2, r3]: [u64; 4], carry: u64) -> [u64; 4] {
    let (sum, overflow) = r1.overflowing_add(carry);
    if overflow {
        return carry_up(r0, r1, r2, r3, carry);
    }
    [r0, sum, r2, r3]
}

/// The product and the square on the carry-flag instructions, up to the last carry of the fold
#[cfg(target_arch = "riscv64")]
#[path = "field_4x64_carry.rs"]
mod carry;

/// `a * b` folded below `2^256`
#[inline(always)]
fn mul_reduced(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    #[cfg(target_arch = "riscv64")]
    let (r, carry) = carry::mul_folded(a, b);
    #[cfg(not(target_arch = "riscv64"))]
    let (r, carry) = {
        let (low, high) = mul_wide(a, b);
        fold_wide(low, high)
    };
    settle(r, carry)
}

/// `a * a` folded below `2^256`
#[inline(always)]
fn square_reduced(a: &[u64; 4]) -> [u64; 4] {
    #[cfg(target_arch = "riscv64")]
    let (r, carry) = carry::square_folded(a);
    #[cfg(not(target_arch = "riscv64"))]
    let (r, carry) = {
        let (low, high) = square_wide(a);
        fold_wide(low, high)
    };
    settle(r, carry)
}

/// The 512-bit product, low half and high half
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
    let (t0, carry) = product(a[0], b[0]);
    let (t1, carry) = mac_one(a[0], b[1], carry);
    let (t2, carry) = mac_one(a[0], b[2], carry);
    let (t3, t4) = mac_one(a[0], b[3], carry);

    let (t1, carry) = mac_one(a[1], b[0], t1);
    let (t2, carry) = mac(a[1], b[1], t2, carry);
    let (t3, carry) = mac(a[1], b[2], t3, carry);
    let (t4, t5) = mac(a[1], b[3], t4, carry);

    let (t2, carry) = mac_one(a[2], b[0], t2);
    let (t3, carry) = mac(a[2], b[1], t3, carry);
    let (t4, carry) = mac(a[2], b[2], t4, carry);
    let (t5, t6) = mac(a[2], b[3], t5, carry);

    let (t3, carry) = mac_one(a[3], b[0], t3);
    let (t4, carry) = mac(a[3], b[1], t4, carry);
    let (t5, carry) = mac(a[3], b[2], t5, carry);
    let (t6, t7) = mac(a[3], b[3], t6, carry);

    ([t0, t1, t2, t3], [t4, t5, t6, t7])
}

/// The 512-bit square: the six cross products once, doubled, then the four squares
#[cfg(not(target_arch = "riscv64"))]
#[inline(always)]
fn square_wide(a: &[u64; 4]) -> ([u64; 4], [u64; 4]) {
    let (t1, carry) = product(a[0], a[1]);
    let (t2, carry) = mac_one(a[0], a[2], carry);
    let (t3, t4) = mac_one(a[0], a[3], carry);

    let (t3, carry) = mac_one(a[1], a[2], t3);
    let (t4, t5) = mac(a[1], a[3], t4, carry);

    let (t5, t6) = mac_one(a[2], a[3], t5);

    let t7 = t6 >> 63;
    let t6 = t6 << 1 | t5 >> 63;
    let t5 = t5 << 1 | t4 >> 63;
    let t4 = t4 << 1 | t3 >> 63;
    let t3 = t3 << 1 | t2 >> 63;
    let t2 = t2 << 1 | t1 >> 63;
    let t1 = t1 << 1;

    let (t0, carry) = product(a[0], a[0]);
    let (t1, carry) = adc(t1, carry, false);
    let (t2, carry) = mac(a[1], a[1], t2, carry as u64);
    let (t3, carry) = adc(t3, carry, false);
    let (t4, carry) = mac(a[2], a[2], t4, carry as u64);
    let (t5, carry) = adc(t5, carry, false);
    let (t6, carry) = mac(a[3], a[3], t6, carry as u64);
    let (t7, _) = adc(t7, carry, false);

    ([t0, t1, t2, t3], [t4, t5, t6, t7])
}

#[inline(always)]
fn add_mask(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    #[cfg(target_arch = "riscv64")]
    let ([r0, r1, r2, r3], mask) = carry::add_mask(*a, b);
    #[cfg(not(target_arch = "riscv64"))]
    let ([r0, r1, r2, r3], carry) = {
        let (r0, carry) = a[0].overflowing_add(b[0]);
        let (r1, carry) = adc(a[1], b[1], carry);
        let (r2, carry) = adc(a[2], b[2], carry);
        let (r3, carry) = adc(a[3], b[3], carry);
        ([r0, r1, r2, r3], carry)
    };
    #[cfg(not(target_arch = "riscv64"))]
    let mask = (carry as u64).wrapping_neg();
    ([r0, r1, r2, r3], mask)
}

#[inline(always)]
fn triple(a: &[u64; 4]) -> [u64; 4] {
    let (twice, first) = add_mask(a, a);
    let ([r0, r1, r2, r3], second) = add_mask(&twice, a);
    let correction = (first & C) + (second & C);
    let (r0, carry) = r0.overflowing_add(correction);
    settle([r0, r1, r2, r3], carry as u64)
}

/// `a + b` folded below `2^256`.
///
/// A carry of `2^256` (for every other pair of uniform operands) is `C`, added to the lowest
/// limb without a branch. That addition carries only if the limb is `2^64 - C` or more: the
/// cold path.
#[inline(always)]
fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let ([r0, r1, r2, r3], mask) = add_mask(a, b);
    let (r0, overflow) = r0.overflowing_add(mask & C);
    if overflow {
        return carry_up(r0, r1, r2, r3, 1);
    }
    [r0, r1, r2, r3]
}

/// Return the wrapping difference and an all-ones borrow mask.
#[inline(always)]
fn subtract(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    #[cfg(target_arch = "riscv64")]
    let ([r0, r1, r2, r3], mask) = carry::sub_mask(*a, b);
    #[cfg(not(target_arch = "riscv64"))]
    let ([r0, r1, r2, r3], borrow) = {
        let (r0, borrow) = a[0].overflowing_sub(b[0]);
        let (r1, borrow) = sbb(a[1], b[1], borrow);
        let (r2, borrow) = sbb(a[2], b[2], borrow);
        let (r3, borrow) = sbb(a[3], b[3], borrow);
        ([r0, r1, r2, r3], borrow)
    };
    #[cfg(not(target_arch = "riscv64"))]
    let mask = (borrow as u64).wrapping_neg();
    ([r0, r1, r2, r3], mask)
}

#[inline(always)]
fn fold_borrow([r0, r1, r2, r3]: [u64; 4], correction: u64) -> [u64; 4] {
    let (r0, underflow) = r0.overflowing_sub(correction);
    if underflow {
        return borrow_up(r0, r1, r2, r3);
    }
    [r0, r1, r2, r3]
}

#[inline(always)]
fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (r, mask) = subtract(a, b);
    fold_borrow(r, mask & C)
}

/// `a * small` folded below `2^256`.
///
/// The top limb of the product is below `small`, and times `C` below `2^65`: it goes into the
/// lowest limb, and what it carries (0, 1 or 2) into the second, as in `settle`.
#[inline(always)]
fn mul_small(a: &[u64; 4], small: u32) -> [u64; 4] {
    let small = small as u64;
    let (r0, carry) = product(a[0], small);
    let (r1, carry) = mac_one(a[1], small, carry);
    let (r2, carry) = mac_one(a[2], small, carry);
    let (r3, top) = mac_one(a[3], small, carry);
    let (r0, carry) = mac_one(top, C, r0);
    let (sum, overflow) = r1.overflowing_add(carry);
    if overflow {
        return carry_up(r0, r1, r2, r3, carry);
    }
    [r0, sum, r2, r3]
}

/// Whether `a` is at least `p`, i.e. not canonical
#[inline(always)]
const fn is_at_least_p(a: &[u64; 4]) -> bool {
    (a[3] & a[2] & a[1]) == u64::MAX && a[0] >= P0
}

/// The canonical representative
#[inline(always)]
fn canonical(a: &[u64; 4]) -> [u64; 4] {
    if is_at_least_p(a) {
        [a[0] - P0, 0, 0, 0]
    } else {
        *a
    }
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct FieldElement4x64(pub(super) [u64; 4]);

impl core::fmt::Debug for FieldElement4x64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("0x")?;
        #[allow(deprecated)]
        for b in self.to_bytes().as_slice().iter() {
            f.write_fmt(format_args!("{b:02x}"))?;
        }
        Ok(())
    }
}

impl FieldElement4x64 {
    pub(super) const ZERO: Self = Self([0; 4]);
    pub(super) const ONE: Self = Self([1, 0, 0, 0]);
    pub(super) const BETA: Self = Self::from_bytes_unchecked(&[
        0x7a, 0xe9, 0x6a, 0x2b, 0x65, 0x7c, 0x07, 0x10, 0x6e, 0x64, 0x47, 0x9e, 0xac, 0x34, 0x34,
        0xe9, 0x9c, 0xf0, 0x49, 0x75, 0x12, 0xf5, 0x89, 0x95, 0xc1, 0x39, 0x6c, 0x28, 0x71, 0x95,
        0x01, 0xee,
    ]);

    /// The element of big-endian bytes, any 256-bit integer
    #[inline(always)]
    pub(super) const fn from_bytes_unchecked(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let mut limb = 0u64;
            let mut j = 0;
            while j < 8 {
                limb = limb << 8 | bytes[8 * (3 - i) + j] as u64;
                j += 1;
            }
            limbs[i] = limb;
            i += 1;
        }
        Self(limbs)
    }

    #[inline(always)]
    #[cfg(all(feature = "secp256k1-recovery-witness", target_arch = "riscv64", target_os = "none", not(debug_assertions)))]
    pub(super) fn from_witness_limbs(limbs: [u64; 4]) -> Option<Self> {
        (!is_at_least_p(&limbs)).then_some(Self(limbs))
    }

    /// The element of canonical big-endian bytes, `None` for the modulus or above
    #[inline(always)]
    pub(super) fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        // aligned word loads and `bswap64`, where the constant function assembles 32 bytes
        let value = Self(crate::byte_order64::be_bytes_to_le_limbs(bytes));
        if is_at_least_p(&value.0) {
            None
        } else {
            Some(value)
        }
    }

    /// The canonical big-endian bytes
    #[inline(always)]
    pub(super) fn to_bytes(self) -> FieldBytes {
        let mut bytes = FieldBytes::default();
        self.write_bytes((&mut bytes[..]).try_into().expect("32 bytes"));
        bytes
    }

    /// The canonical big-endian bytes into `bytes`
    #[inline(always)]
    fn write_bytes(self, bytes: &mut [u8; 32]) {
        crate::byte_order64::le_limbs_to_be_bytes(&canonical(&self.0), bytes);
    }

    #[inline(always)]
    pub(super) fn mul_in_place(&mut self, rhs: &Self) {
        self.0 = mul_reduced(&self.0, &rhs.0);
    }

    #[inline(always)]
    pub(super) fn square_in_place(&mut self) {
        self.0 = square_reduced(&self.0);
    }

    #[inline(always)]
    pub(super) fn mul_int_in_place(&mut self, rhs: u32) {
        self.0 = match rhs {
            3 => triple(&self.0),
            8 => {
                let twice = add(&self.0, &self.0);
                let four = add(&twice, &twice);
                add(&four, &four)
            }
            _ => mul_small(&self.0, rhs),
        };
    }

    #[inline(always)]
    pub(super) fn add_in_place(&mut self, rhs: &Self) {
        self.0 = add(&self.0, &rhs.0);
    }

    #[inline(always)]
    pub(super) fn add_int_in_place(&mut self, rhs: u32) {
        self.0 = add(&self.0, &[rhs as u64, 0, 0, 0]);
    }

    #[inline(always)]
    pub(super) fn double_in_place(&mut self) {
        self.0 = add(&self.0, &self.0);
    }

    #[cfg(any(test, feature = "secp256k1-recovery-witness"))]
    #[inline(always)]
    pub(in crate::secp256k1) fn same_residue(&self, rhs: &Self) -> bool {
        #[cold]
        #[inline(never)]
        fn compare_weak(a: [u64; 4], b: [u64; 4]) -> bool {
            canonical(&a) == canonical(&b)
        }

        let a = self.0;
        let b = rhs.0;
        // Two different representatives differ by p, which changes
        // the low limb. Equal low limbs need no reduction.
        if a[0] != b[0] {
            return compare_weak(a, b);
        }
        a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
    }

    // Each wrap subtracts C. Folding both at once needs at most one
    // borrow from the next limb because 2C fits in a word.
    #[cfg(any(test, feature = "secp256k1-recovery-witness"))]
    #[inline(always)]
    pub(in crate::secp256k1) fn sub_two(&mut self, b: &Self, c: &Self) {
        let (r, first) = subtract(&self.0, &b.0);
        let (r, second) = subtract(&r, &c.0);
        self.0 = fold_borrow(r, (first & C) + (second & C));
    }

    #[inline(always)]
    pub(super) fn sub_in_place(&mut self, rhs: &Self) {
        self.0 = sub(&self.0, &rhs.0);
    }

    /// The magnitude is that of the representations with lazy reduction: not used here
    #[inline(always)]
    pub(super) fn negate_in_place(&mut self, _magnitude: u32) {
        self.0 = sub(&[0; 4], &self.0);
    }

    /// The canonical representative: only the encodings, the parity and the stored form need it
    #[inline(always)]
    pub(super) fn normalize_in_place(&mut self) {
        self.0 = canonical(&self.0);
    }

    /// Zero is `0` or `p`. The lowest limb tells which one the element can be, and for most
    /// elements it is neither.
    #[inline(always)]
    pub(super) fn normalizes_to_zero(&self) -> bool {
        let a = &self.0;
        if a[0] == 0 {
            (a[1] | a[2] | a[3]) == 0
        } else if a[0] == P0 {
            (a[1] & a[2] & a[3]) == u64::MAX
        } else {
            false
        }
    }

    /// Parity of the canonical representative
    #[inline(always)]
    pub(super) fn is_odd(&self) -> bool {
        canonical(&self.0)[0] & 1 != 0
    }

    /// The limbs of an element are its stored form, canonical for the tables
    #[inline(always)]
    pub(super) const fn from_storage_5x52(storage: FieldStorage5x52) -> Self {
        Self(storage.0)
    }

    #[inline(always)]
    fn pow2k_in_place(&mut self, k: usize) {
        let mut i = 0;
        while i < k {
            self.square_in_place();
            i += 1;
        }
    }

    /// `self^(p - 2)`, the inverse (zero for zero) by multiplications only: what the RV64
    /// Earthbender guest runs, as the Euclidean algorithm of `field_inverse` divides words
    pub(super) fn invert_in_place(&mut self) {
        let x1 = *self;

        self.pow2k_in_place(1);
        self.mul_in_place(&x1);
        let x2 = *self;

        self.pow2k_in_place(1);
        self.mul_in_place(&x1);
        let x3 = *self;

        self.pow2k_in_place(3);
        self.mul_in_place(&x3);

        self.pow2k_in_place(3);
        self.mul_in_place(&x3);

        self.pow2k_in_place(2);
        self.mul_in_place(&x2);
        let x11 = *self;

        self.pow2k_in_place(11);
        self.mul_in_place(&x11);
        let x22 = *self;

        self.pow2k_in_place(22);
        self.mul_in_place(&x22);
        let x44 = *self;

        self.pow2k_in_place(44);
        self.mul_in_place(&x44);
        let x88 = *self;

        self.pow2k_in_place(88);
        self.mul_in_place(&x88);

        self.pow2k_in_place(44);
        self.mul_in_place(&x44);

        self.pow2k_in_place(3);
        self.mul_in_place(&x3);

        self.pow2k_in_place(23);
        self.mul_in_place(&x22);
        self.pow2k_in_place(5);
        self.mul_in_place(&x1);
        self.pow2k_in_place(3);
        self.mul_in_place(&x2);
        self.pow2k_in_place(2);
        self.mul_in_place(&x1);
    }
}

#[cfg(all(test, not(target_arch = "riscv64")))]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    #[test]
    fn four_limb_arithmetic_matches_integer_reduction() {
        let p = (BigUint::from(1u8) << 256usize) - C;
        let cases = [
            [0; 4],
            [1, 0, 0, 0],
            [u64::MAX; 4],
            [P0 - 1, u64::MAX, u64::MAX, u64::MAX],
            [P0, u64::MAX, u64::MAX, u64::MAX],
            [C - 1, 0, 0, 0],
            [0, 1, 0, 0],
            [0, 0, 1, u64::MAX],
            FieldElement4x64::BETA.0,
        ];
        let integer = |a: [u64; 4]| BigUint::from_bytes_le(&a.map(u64::to_le_bytes).concat());
        let residue = |a: FieldElement4x64| BigUint::from_bytes_be(&a.to_bytes());
        for a in cases {
            let av = integer(a) % &p;
            let mut x = FieldElement4x64(a);
            x.square_in_place();
            assert_eq!(residue(x), &av * &av % &p);
            let mut x = FieldElement4x64(a);
            x.invert_in_place();
            assert_eq!(residue(x), av.modpow(&(&p - 2u8), &p));
            for n in [0, 1, 2, 3, 7, 8, 9, u32::MAX] {
                let mut x = FieldElement4x64(a);
                x.mul_int_in_place(n);
                assert_eq!(residue(x), &av * n % &p);
            }
            for b in cases {
                let bv = integer(b) % &p;
                assert_eq!(FieldElement4x64(a).same_residue(&FieldElement4x64(b)), av == bv);
                for c in cases {
                    let cv = integer(c) % &p;
                    let mut r = FieldElement4x64(a);
                    r.sub_two(&FieldElement4x64(b), &FieldElement4x64(c));
                    assert_eq!(residue(r), (&av + &p + &p - &bv - cv) % &p);
                }
                let mut x = FieldElement4x64(a);
                let rhs = FieldElement4x64(b);
                x.mul_in_place(&rhs);
                assert_eq!(residue(x), &av * &bv % &p);
                x = FieldElement4x64(a);
                x.add_in_place(&rhs);
                assert_eq!(residue(x), (&av + &bv) % &p);
                x = FieldElement4x64(a);
                x.sub_in_place(&rhs);
                assert_eq!(residue(x), (&av + &p - &bv) % &p);
            }
        }
    }
}
