extern crate alloc;

use super::*;
use alloc::vec::Vec;
use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;

// Eisenstein integers a+bω, ω² = -1-ω. The GLV prime generator below
// maps to zero at ω=λ modulo the group order.
#[derive(Clone)]
struct Pair(BigInt, BigInt);

impl Pair {
    fn norm(&self) -> BigInt {
        &self.0 * &self.0 - &self.0 * &self.1 + &self.1 * &self.1
    }

    fn subtract_product(&self, x: &Self, y: &Self) -> Self {
        Self(
            &self.0 - &x.0 * &y.0 + &x.1 * &y.1,
            &self.1 - &x.0 * &y.1 - &x.1 * &y.0 + &x.1 * &y.1,
        )
    }

    fn quotient(&self, other: &Self) -> Self {
        let n = other.norm();
        // Round both coordinates of self * conjugate(other) / n.
        // The remainder has at most 3/4 of the divisor's norm.
        let round = |x: BigInt| {
            if x.sign() == Sign::Minus {
                (x - (&n >> 1usize)) / &n
            } else {
                (x + (&n >> 1usize)) / &n
            }
        };
        Self(
            round(&self.0 * (&other.0 - &other.1) + &self.1 * &other.1),
            round(&self.1 * &other.0 - &self.0 * &other.1),
        )
    }
}

fn coefficients(t: Scalar) -> Option<[i128; 4]> {
    // libsecp256k1's first GLV lattice basis vector (a1, b1).
    let mut previous = Pair(
        BigInt::from(0x3086d221a7d46bcde86c90e49284eb15u128),
        -BigInt::from(0xe4437ed6010e88286f547fa90abfe4c3u128),
    );
    let mut current = Pair(BigInt::from_bytes_be(Sign::Plus, &t.to_repr()), 0.into());
    let mut last = Pair(0.into(), 0.into());
    let mut factor = Pair(1.into(), 0.into());
    // current = factor * t modulo the prime throughout Euclid.
    while current.norm().bits() > 128 {
        let q = previous.quotient(&current);
        let next = previous.subtract_product(&q, &current);
        previous = current;
        current = next;
        let next = last.subtract_product(&q, &factor);
        last = factor;
        factor = next;
    }
    let v = [
        factor.0.to_i128()?,
        factor.1.to_i128()?,
        current.0.to_i128()?,
        current.1.to_i128()?,
    ];
    v.iter()
        .all(|c| c.unsigned_abs() < (1u128 << WITNESS_COEFFICIENT_BITS))
        .then_some(v)
}

#[derive(Default)]
pub(super) struct Writer(pub(super) Vec<u64>);

impl Writer {
    fn append(&mut self, bytes: &[u8; 32]) {
        self.0.extend(
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .rev()
                .map(|b| u64::from_be_bytes(*b)),
        );
    }
}

impl Slopes for Writer {
    fn divide(
        &mut self,
        numerator: FieldElement,
        mut denominator: FieldElement,
    ) -> Result<FieldElement, &'static str> {
        if denominator.normalizes_to_zero() {
            return Err("zero denominator");
        }
        denominator.invert_in_place();
        denominator *= numerator;
        denominator.normalize_in_place();
        self.append(&denominator.to_bytes().into());
        Ok(denominator)
    }
}

/// Construct the payload of a single recovery response. None requests
/// ordinary recovery, including its original field queries.
pub fn construct(
    message: &crate::k256::Scalar,
    signature: &Signature,
    id: RecoveryId,
) -> Option<Vec<u64>> {
    if id.is_x_reduced() {
        return None;
    }
    let (r, s) = Scalar::from_signature(signature);
    let mut p = Affine::decompress(&r.to_repr(), id.is_y_odd())?;
    p.normalize_in_place();
    let key = crate::secp256k1::recover(message, signature, &id).ok()?;
    let mut inv = s;
    inv.invert_in_place();
    let mut ratio = r;
    ratio *= inv;
    let [a, b, c, d] = coefficients(ratio)?;
    let mut scale = combination(a, b);
    scale *= inv;
    if scale.is_zero() {
        return None;
    }
    let mut k = Scalar::from_k256_scalar(*message);
    k *= -scale;
    let mut out = Writer(Vec::with_capacity(640));
    for field in [p.y, key.x, key.y] {
        out.append(&field.to_bytes().into());
    }
    out.append(&scale.to_repr().into());
    for x in [a, b, c, d] {
        out.0.extend([x as u64, (x >> 64) as u64]);
    }
    let sum = affine::ecmult_affine_4d(&p, &key, &[a, b, -c, -d], &k, &mut out).ok()?;
    sum.is_infinity().then_some(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::k256::{ecdsa::SigningKey, Scalar as KScalar};

    #[test]
    fn correct_slopes_for_a_different_key_fail_the_group_check() {
        let signer = SigningKey::from_slice(&[42; 32]).unwrap();
        let message = KScalar::from(31u64);
        let (sig, id) = signer
            .sign_prehash_recoverable(&message.to_bytes())
            .unwrap();
        let packet = construct(&message, &sig, id).unwrap();
        let mut reader = Reader(packet.iter().copied());
        let (r, _) = Scalar::from_signature(&sig);
        let p = point(
            FieldElement::from_bytes(&r.to_repr().into()).unwrap(),
            reader.field().unwrap(),
        )
        .unwrap();
        let mut q = point(reader.field().unwrap(), reader.field().unwrap()).unwrap();
        q.y.negate_in_place(1);
        q.y.normalize_in_place();
        let mut out = Writer(packet[..8].to_vec());
        out.append(&q.y.to_bytes().into());
        out.0.extend_from_slice(&packet[12..24]);
        let scale = Scalar::from_bytes_unchecked(&reader.bytes().unwrap());
        let mut k = Scalar::from_k256_scalar(message);
        k *= -scale;
        let [a, b, c, d] = core::array::from_fn(|_| {
            i128::from(reader.read().unwrap()) | (i128::from(reader.read().unwrap()) << 64)
        });
        affine::ecmult_affine_4d(&p, &q, &[a, b, -c, -d], &k, &mut out).unwrap();
        assert_eq!(
            verify(&message, &sig, id, out.0.into_iter()),
            Err("invalid recovery relation")
        );
    }

    #[test]
    fn infinity_and_nonresidue_request_ordinary_recovery() {
        let gx =
            hex_literal::hex!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        let one = KScalar::ONE.to_bytes();
        let sig = Signature::from_scalars(gx, one).unwrap();
        assert!(construct(&KScalar::ONE, &sig, RecoveryId::new(false, false)).is_none());
        let sig = Signature::from_scalars(KScalar::from(5u64).to_bytes(), one).unwrap();
        assert!(construct(&KScalar::ONE, &sig, RecoveryId::new(false, false)).is_none());
    }
}
