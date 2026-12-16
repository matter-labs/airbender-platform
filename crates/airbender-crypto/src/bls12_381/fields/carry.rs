// B = 2^64. Each step adds one or two a_i b terms and m p, then
// drops the cancelled limb. The new t stays below sum(b) + p.
// For Fq, 3p < B^6. For Fr we use one term and 2p < B^4.
// After the last step t < p + sum(a b)/R < 2p.
use ark_ff::{BigInt, Fp, MontBackend, MontConfig};
pub type Fq = Fp<MontBackend<FqConfig, 6>, 6>;
pub struct FqConfig;
mod fq {
    use super::{BigInt, Fq as F, FqConfig as C, MontConfig};
    use ark_bls12_381::FqConfig as Orig;
    type Elem = [u64; 6];
    type Acc = [u64; 7];
    const P: Elem = Orig::MODULUS.0;
    #[inline(always)]
    fn add(mut t: Elem, b: &Elem) -> Elem {
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                ".insn r 0x2b, 2, 0, {t0}, {t0}, {b0}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {b4}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {b5}",
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                t5=inout(reg) t[5],
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                b4=in(reg) b[4],
                b5=in(reg) b[5],
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn sub(mut t: Elem, b: &Elem) -> (Elem, bool) {
        let carry: u64;
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                ".insn r 0x2b, 2, 2, {t0}, {t0}, {b0}",
                ".insn r 0x2b, 2, 3, {t1}, {t1}, {b1}",
                ".insn r 0x2b, 2, 3, {t2}, {t2}, {b2}",
                ".insn r 0x2b, 2, 3, {t3}, {t3}, {b3}",
                ".insn r 0x2b, 2, 3, {t4}, {t4}, {b4}",
                ".insn r 0x2b, 2, 3, {t5}, {t5}, {b5}",
                ".insn r 0x2b, 2, 1, {carry}, zero, zero",
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                t5=inout(reg) t[5],
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                b4=in(reg) b[4],
                b5=in(reg) b[5],
                carry=out(reg) carry,
                options(pure, nomem, nostack));
        }
        (t, carry == 0)
    }
    #[inline(always)]
    fn reduce(t: Elem) -> Elem {
        let (a, borrow) = sub(t, &P);
        if borrow {
            t
        } else {
            a
        }
    }
    #[inline(always)]
    fn first(a: u64, b: &Elem) -> Acc {
        let mut t = [0; 7];
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {t0}, {a}, {b0}",
                "mul {t1}, {a}, {b1}",
                "mul {t2}, {a}, {b2}",
                "mul {t3}, {a}, {b3}",
                "mul {t4}, {a}, {b4}",
                "mul {t5}, {a}, {b5}",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                "mulhu {v}, {a}, {b4}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {v}",
                "mulhu {v}, {a}, {b5}",
                ".insn r 0x2b, 2, 1, {t6}, zero, {v}",
                a=in(reg) a,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                b4=in(reg) b[4],
                b5=in(reg) b[5],
                t0=out(reg) t[0],
                t1=out(reg) t[1],
                t2=out(reg) t[2],
                t3=out(reg) t[3],
                t4=out(reg) t[4],
                t5=out(reg) t[5],
                t6=out(reg) t[6],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn mac(mut t: Acc, a: u64, b: &Elem) -> Acc {
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t0}, {t0}, {v}",
                "mul {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {v}",
                "mul {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mul {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mul {v}, {a}, {b4}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                "mul {v}, {a}, {b5}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {v}",
                ".insn r 0x2b, 2, 1, {t6}, {t6}, zero",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                "mulhu {v}, {a}, {b4}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {v}",
                "mulhu {v}, {a}, {b5}",
                ".insn r 0x2b, 2, 1, {t6}, {t6}, {v}",
                a=in(reg) a,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                b4=in(reg) b[4],
                b5=in(reg) b[5],
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                t5=inout(reg) t[5],
                t6=inout(reg) t[6],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn cancel(mut t: Acc) -> Elem {
        let b = &P;
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {a}, {t0}, {inv}",
                ".insn r 0x2b, 2, 2, zero, {t0}, {one}",
                "mul {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {v}",
                "mul {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mul {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mul {v}, {a}, {b4}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                "mul {v}, {a}, {b5}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {v}",
                ".insn r 0x2b, 2, 1, {t6}, {t6}, zero",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                "mulhu {v}, {a}, {b4}",
                ".insn r 0x2b, 2, 1, {t5}, {t5}, {v}",
                "mulhu {v}, {a}, {b5}",
                ".insn r 0x2b, 2, 1, {t6}, {t6}, {v}",
                a=out(reg) _,
                inv=in(reg) Orig::INV,
                one=in(reg) 1u64,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                b4=in(reg) b[4],
                b5=in(reg) b[5],
                t0=in(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                t5=inout(reg) t[5],
                t6=inout(reg) t[6],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        [t[1], t[2], t[3], t[4], t[5], t[6]]
    }
    impl MontConfig<6> for C {
        const MODULUS: BigInt<6> = Orig::MODULUS;
        const GENERATOR: F = F::new_unchecked(Orig::GENERATOR.0);
        const TWO_ADIC_ROOT_OF_UNITY: F = F::new_unchecked(Orig::TWO_ADIC_ROOT_OF_UNITY.0);
        const SMALL_SUBGROUP_BASE: Option<u32> = Orig::SMALL_SUBGROUP_BASE;
        const SMALL_SUBGROUP_BASE_ADICITY: Option<u32> = Orig::SMALL_SUBGROUP_BASE_ADICITY;
        const LARGE_SUBGROUP_ROOT_OF_UNITY: Option<F> = Some(F::new_unchecked(
            Orig::LARGE_SUBGROUP_ROOT_OF_UNITY.unwrap().0,
        ));
        #[inline(always)]
        fn add_assign(a: &mut F, b: &F) {
            a.0 .0 = reduce(add(a.0 .0, &b.0 .0));
        }
        #[inline(always)]
        fn sub_assign(a: &mut F, b: &F) {
            let (t, borrow) = sub(a.0 .0, &b.0 .0);
            a.0 .0 = if borrow { add(t, &P) } else { t };
        }
        #[inline(always)]
        fn double_in_place(a: &mut F) {
            a.0 .0 = reduce(add(a.0 .0, &a.0 .0));
        }
        #[inline(always)]
        fn square_in_place(a: &mut F) {
            let b = *a;
            Self::mul_assign(a, &b);
        }
        #[inline(never)]
        fn mul_assign(a: &mut F, b: &F) {
            let x = &a.0 .0;
            let y = &b.0 .0;
            let t = cancel(first(x[0], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[1], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[2], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[3], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[4], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[5], y));
            a.0 .0 = reduce(t);
        }
        #[inline(never)]
        fn sum_of_products<const M: usize>(a: &[F; M], b: &[F; M]) -> F {
            if M != 2 {
                return a.iter().zip(b).map(|(x, y)| *x * y).sum();
            }
            let x = &a[0].0 .0;
            let y = &b[0].0 .0;
            let u = &a[1].0 .0;
            let v = &b[1].0 .0;
            let t = cancel(mac(first(x[0], y), u[0], v));
            let t = cancel(mac(
                mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[1], y),
                u[1],
                v,
            ));
            let t = cancel(mac(
                mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[2], y),
                u[2],
                v,
            ));
            let t = cancel(mac(
                mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[3], y),
                u[3],
                v,
            ));
            let t = cancel(mac(
                mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[4], y),
                u[4],
                v,
            ));
            let t = cancel(mac(
                mac([t[0], t[1], t[2], t[3], t[4], t[5], 0], x[5], y),
                u[5],
                v,
            ));
            F::new_unchecked(BigInt(reduce(t)))
        }
    }
}
pub type Fr = Fp<MontBackend<FrConfig, 4>, 4>;
pub struct FrConfig;
mod fr {
    use super::{BigInt, Fr as F, FrConfig as C, MontConfig};
    use ark_bls12_381::FrConfig as Orig;
    type Elem = [u64; 4];
    type Acc = [u64; 5];
    const P: Elem = Orig::MODULUS.0;
    #[inline(always)]
    fn add(mut t: Elem, b: &Elem) -> Elem {
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                ".insn r 0x2b, 2, 0, {t0}, {t0}, {b0}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {b3}",
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn sub(mut t: Elem, b: &Elem) -> (Elem, bool) {
        let carry: u64;
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                ".insn r 0x2b, 2, 2, {t0}, {t0}, {b0}",
                ".insn r 0x2b, 2, 3, {t1}, {t1}, {b1}",
                ".insn r 0x2b, 2, 3, {t2}, {t2}, {b2}",
                ".insn r 0x2b, 2, 3, {t3}, {t3}, {b3}",
                ".insn r 0x2b, 2, 1, {carry}, zero, zero",
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                carry=out(reg) carry,
                options(pure, nomem, nostack));
        }
        (t, carry == 0)
    }
    #[inline(always)]
    fn reduce(t: Elem) -> Elem {
        let (a, borrow) = sub(t, &P);
        if borrow {
            t
        } else {
            a
        }
    }
    #[inline(always)]
    fn first(a: u64, b: &Elem) -> Acc {
        let mut t = [0; 5];
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {t0}, {a}, {b0}",
                "mul {t1}, {a}, {b1}",
                "mul {t2}, {a}, {b2}",
                "mul {t3}, {a}, {b3}",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, zero, {v}",
                a=in(reg) a,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                t0=out(reg) t[0],
                t1=out(reg) t[1],
                t2=out(reg) t[2],
                t3=out(reg) t[3],
                t4=out(reg) t[4],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn mac(mut t: Acc, a: u64, b: &Elem) -> Acc {
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t0}, {t0}, {v}",
                "mul {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {v}",
                "mul {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mul {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, zero",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                a=in(reg) a,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                t0=inout(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        t
    }
    #[inline(always)]
    fn cancel(mut t: Acc) -> Elem {
        let b = &P;
        // SAFETY: register-only arithmetic. Each carry chain starts and ends here.
        unsafe {
            core::arch::asm!(
                "mul {a}, {t0}, {inv}",
                ".insn r 0x2b, 2, 2, zero, {t0}, {one}",
                "mul {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t1}, {t1}, {v}",
                "mul {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mul {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, zero",
                "mulhu {v}, {a}, {b0}",
                ".insn r 0x2b, 2, 0, {t1}, {t1}, {v}",
                "mulhu {v}, {a}, {b1}",
                ".insn r 0x2b, 2, 1, {t2}, {t2}, {v}",
                "mulhu {v}, {a}, {b2}",
                ".insn r 0x2b, 2, 1, {t3}, {t3}, {v}",
                "mulhu {v}, {a}, {b3}",
                ".insn r 0x2b, 2, 1, {t4}, {t4}, {v}",
                a=out(reg) _,
                inv=in(reg) Orig::INV,
                one=in(reg) 1u64,
                b0=in(reg) b[0],
                b1=in(reg) b[1],
                b2=in(reg) b[2],
                b3=in(reg) b[3],
                t0=in(reg) t[0],
                t1=inout(reg) t[1],
                t2=inout(reg) t[2],
                t3=inout(reg) t[3],
                t4=inout(reg) t[4],
                v=out(reg) _,
                options(pure, nomem, nostack));
        }
        [t[1], t[2], t[3], t[4]]
    }
    impl MontConfig<4> for C {
        const MODULUS: BigInt<4> = Orig::MODULUS;
        const GENERATOR: F = F::new_unchecked(Orig::GENERATOR.0);
        const TWO_ADIC_ROOT_OF_UNITY: F = F::new_unchecked(Orig::TWO_ADIC_ROOT_OF_UNITY.0);
        const SMALL_SUBGROUP_BASE: Option<u32> = Orig::SMALL_SUBGROUP_BASE;
        const SMALL_SUBGROUP_BASE_ADICITY: Option<u32> = Orig::SMALL_SUBGROUP_BASE_ADICITY;
        const LARGE_SUBGROUP_ROOT_OF_UNITY: Option<F> = Some(F::new_unchecked(
            Orig::LARGE_SUBGROUP_ROOT_OF_UNITY.unwrap().0,
        ));
        #[inline(always)]
        fn add_assign(a: &mut F, b: &F) {
            a.0 .0 = reduce(add(a.0 .0, &b.0 .0));
        }
        #[inline(always)]
        fn sub_assign(a: &mut F, b: &F) {
            let (t, borrow) = sub(a.0 .0, &b.0 .0);
            a.0 .0 = if borrow { add(t, &P) } else { t };
        }
        #[inline(always)]
        fn double_in_place(a: &mut F) {
            a.0 .0 = reduce(add(a.0 .0, &a.0 .0));
        }
        #[inline(always)]
        fn square_in_place(a: &mut F) {
            let b = *a;
            Self::mul_assign(a, &b);
        }
        #[inline(never)]
        fn mul_assign(a: &mut F, b: &F) {
            let x = &a.0 .0;
            let y = &b.0 .0;
            let t = cancel(first(x[0], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], 0], x[1], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], 0], x[2], y));
            let t = cancel(mac([t[0], t[1], t[2], t[3], 0], x[3], y));
            a.0 .0 = reduce(t);
        }
    }
}
