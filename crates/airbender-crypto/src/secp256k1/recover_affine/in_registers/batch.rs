//! Prepare the affine division hints of a native recovery using one inversion.

use super::{difference, double_of, product, square, square_less, sum, FieldElement as F};
use alloc::vec::Vec;
use core::cell::RefCell;

std::thread_local! {
    static QUOTIENTS: RefCell<Vec<F>> = const { RefCell::new(Vec::new()) };
}

pub(in crate::secp256k1) fn take(numerator: &F, denominator: &F) -> Option<F> {
    QUOTIENTS.with_borrow_mut(|values| {
        let q = values.pop()?;
        if product(&q, denominator).is_equal(numerator) {
            Some(q)
        } else {
            values.clear();
            None
        }
    })
}

pub(super) enum Step {
    Double,
    Add(F, F, bool),
    DoubleAndAdd(F, F, bool),
}

pub(super) fn with_quotients<R>(steps: &[Step], f: impl FnOnce() -> R) -> R {
    struct Restore(Vec<F>);
    impl Drop for Restore {
        fn drop(&mut self) {
            QUOTIENTS.replace(core::mem::take(&mut self.0));
        }
    }
    let _guard = Restore(QUOTIENTS.replace(prepare(steps)));
    f()
}

fn prepare(steps: &[Step]) -> Vec<F> {
    // (x / z², y / z³). Each recorded fraction has denominator z after
    // multiplying by its recorded factor. Stop at any exceptional addition
    // and let the ordinary affine path answer the remaining calls.
    let mut parts = Vec::with_capacity(2 * steps.len());
    let (mut x, mut y, mut z) = (F::ZERO, F::ZERO, F::ONE);
    let mut empty = true;
    for step in steps {
        let (n, d, u) = match *step {
            Step::Double => {
                if empty {
                    continue;
                }
                let mut n = square(&x);
                n.triple_in_place();
                (n, double_of(&y), x)
            }
            Step::Add(a, mut b, negate) | Step::DoubleAndAdd(a, mut b, negate) => {
                if negate {
                    b.negate_in_place(1);
                }
                if empty {
                    (x, y) = (a, b);
                    empty = false;
                    continue;
                }
                let zz = square(&z);
                let u = product(&a, &zz);
                let v = product(&b, &product(&z, &zz));
                (difference(&v, &y), difference(&u, &x), u)
            }
        };
        if d.is_zero() {
            break;
        }
        parts.push((n, d));
        z.mul_in_place(&d);
        let dd = square(&d);
        let xd = product(&x, &dd);
        let yd = product(&y, &product(&d, &dd));
        let xt = square_less(&n, &xd, &product(&u, &dd));
        if matches!(step, Step::DoubleAndAdd(..)) {
            // The second quotient is 2 y_old / (x_t - x_old) in affine
            // coordinates. Its sum with the first is the negated slope.
            let h = difference(&xt, &xd);
            if h.is_zero() {
                break;
            }
            let w = double_of(&yd);
            parts.push((w, h));
            z.mul_in_place(&h);
            let m = sum(&product(&n, &h), &w);
            let hh = square(&h);
            let xh = product(&xd, &hh);
            x = square_less(&m, &xh, &product(&xt, &hh));
            y = difference(
                &product(&m, &difference(&x, &xh)),
                &product(&yd, &product(&h, &hh)),
            );
        } else {
            x = xt;
            y = difference(&product(&n, &difference(&xd, &x)), &yd);
        }
    }
    z.invert_in_place();
    parts
        .into_iter()
        .rev()
        .map(|(n, d)| {
            let q = product(&n, &z);
            z.mul_in_place(&d);
            q
        })
        .collect()
}
