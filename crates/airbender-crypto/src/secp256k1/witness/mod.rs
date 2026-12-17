//! Checked secp256k1 recovery for a tape of 64-bit words. Adapted from
//! airbender-crypto's witnessed recovery (Antipa et al., half-length rewriting,
//! and El Housni and Eagen, composition with the endomorphism).
//!
//! For signature (r,s) and reduced message z, the key Q satisfies
//! sR - zG = rQ. Check R=(r,y) with the requested parity and Q on the curve.
//! For the eigenvalue λ of φ(x,y)=(βx,y), check a nonzero scale v and
//! A=a+bλ=vs, C=c+dλ=vr modulo the group order. The group check is
//! aR+bφ(R)-cQ-dφ(Q)-(vz)G = O. Since r and v are nonzero and the group
//! has prime order, only the true Q passes. The coefficient bounds cover
//! exactly the signed magnitudes consumed by the digit schedule.
//!
//! The packet contains y, Q.x, Q.y, v, four signed 128-bit coefficients
//! and the ordered slope quotients. All numbers are little-endian limbs,
//! with two's complement coefficients and canonical field encodings.

mod affine;
#[cfg(not(target_arch = "riscv64"))]
mod native;
#[cfg(not(target_arch = "riscv64"))]
pub use native::construct;

use super::{field::FieldElement, points::Affine, scalars::Scalar};
use crate::k256::{
    ecdsa::{RecoveryId, Signature},
    elliptic_curve::PrimeField,
    EncodedPoint,
};
const WITNESS_COEFFICIENT_BITS: usize = 80;

trait Slopes {
    fn divide(
        &mut self,
        numerator: FieldElement,
        denominator: FieldElement,
    ) -> Result<FieldElement, &'static str>;
}

struct Reader<I>(I);

impl<I: Iterator<Item = u64>> Reader<I> {
    fn read(&mut self) -> Result<u64, &'static str> {
        self.0.next().ok_or("short recovery witness")
    }

    fn bytes(&mut self) -> Result<[u8; 32], &'static str> {
        let mut bytes = [0; 32];
        for word in bytes.as_chunks_mut::<8>().0.iter_mut().rev() {
            *word = self.read()?.to_be_bytes();
        }
        Ok(bytes)
    }

    #[inline(always)]
    fn field(&mut self) -> Result<FieldElement, &'static str> {
        #[cfg(all(target_arch = "riscv64", target_os = "none", not(debug_assertions)))]
        let value = FieldElement::from_witness_limbs([
            self.read()?,
            self.read()?,
            self.read()?,
            self.read()?,
        ]);
        #[cfg(not(all(target_arch = "riscv64", target_os = "none", not(debug_assertions))))]
        let value = FieldElement::from_bytes(&self.bytes()?);
        value.ok_or("noncanonical recovery field")
    }
}

impl<I: Iterator<Item = u64>> Slopes for Reader<I> {
    #[inline(always)]
    fn divide(
        &mut self,
        numerator: FieldElement,
        denominator: FieldElement,
    ) -> Result<FieldElement, &'static str> {
        // Every caller handles a zero denominator before requesting a slope.
        debug_assert!(!denominator.normalizes_to_zero());
        let slope = self.field()?;
        let mut check = denominator;
        check *= slope;
        #[cfg(all(target_arch = "riscv64", target_os = "none", not(debug_assertions)))]
        let valid = check.0.same_residue(&numerator.0);
        #[cfg(not(all(target_arch = "riscv64", target_os = "none", not(debug_assertions))))]
        let valid = {
            check -= numerator;
            check.normalizes_to_zero()
        };
        if !valid {
            return Err("invalid recovery slope");
        }
        Ok(slope)
    }
}

fn point(x: FieldElement, y: FieldElement) -> Result<Affine, &'static str> {
    let mut lhs = y;
    lhs.square_in_place();
    let mut rhs = x;
    rhs.square_in_place();
    rhs *= x;
    rhs += 7;
    lhs -= rhs;
    if !lhs.normalizes_to_zero() {
        return Err("recovery point off curve");
    }
    Ok(Affine {
        x,
        y,
        infinity: false,
    })
}

fn signed(value: i128) -> Scalar {
    // At most 80 bits, strictly below the scalar modulus.
    let mut bytes = [0u8; 32];
    bytes[16..].copy_from_slice(&value.unsigned_abs().to_be_bytes());
    let scalar = Scalar::from_bytes_unchecked(&bytes);
    if value < 0 {
        -scalar
    } else {
        scalar
    }
}

fn combination(a: i128, b: i128) -> Scalar {
    let mut value = signed(b);
    value *= -Scalar::MINUS_LAMBDA;
    value += signed(a);
    value
}

/// Check a nonempty packet. A bad packet is a proving error, never a
/// signature failure. Only recovery IDs 0 and 1 are eligible.
pub fn verify(
    message: &crate::k256::Scalar,
    signature: &Signature,
    id: RecoveryId,
    words: impl Iterator<Item = u64>,
) -> Result<EncodedPoint, &'static str> {
    if id.is_x_reduced() {
        return Err("unsupported recovery id");
    }
    let mut reader = Reader(words);
    let (r, s) = Scalar::from_signature(signature);
    let x = FieldElement::from_bytes(&r.to_repr().into()).ok_or("invalid recovery x")?;
    let y = reader.field()?;
    if y.is_odd() != id.is_y_odd() {
        return Err("wrong recovery parity");
    }
    let p = point(x, y)?;
    let q = point(reader.field()?, reader.field()?)?;
    let scale =
        Option::<crate::k256::Scalar>::from(crate::k256::Scalar::from_repr(reader.bytes()?.into()))
            .ok_or("noncanonical recovery scale")?;
    let scale = Scalar::from_k256_scalar(scale);
    if scale.is_zero() {
        return Err("zero recovery scale");
    }
    let mut coeff = [0i128; 4];
    for c in &mut coeff {
        *c = i128::from(reader.read()?) | (i128::from(reader.read()?) << 64);
        if c.unsigned_abs() >= 1u128 << WITNESS_COEFFICIENT_BITS {
            return Err("recovery coefficient out of range");
        }
    }
    let [a, b, c, d] = coeff;
    for (mut scalar, expected) in [(s, combination(a, b)), (r, combination(c, d))] {
        scalar *= scale;
        scalar += -expected;
        if !scalar.is_zero() {
            return Err("invalid recovery coefficients");
        }
    }
    let mut k = Scalar::from_k256_scalar(*message);
    k *= -scale;
    let result = affine::ecmult_affine_4d(&p, &q, &[a, b, -c, -d], &k, &mut reader)?;
    if !result.is_infinity() {
        return Err("invalid recovery relation");
    }
    if reader.0.next().is_some() {
        return Err("trailing recovery witness");
    }
    // point() checked the affine equation, so Q is finite and cannot be (0, 0).
    Ok(EncodedPoint::from_affine_coordinates(
        &q.x.to_bytes(),
        &q.y.to_bytes(),
        false,
    ))
}

#[cfg(all(test, not(target_arch = "riscv64")))]
mod tests {
    use super::*;
    use crate::k256::ecdsa::SigningKey;
    #[test]
    fn witnessed_recovery_matches_signer_and_rejects_bad_packets() {
        for i in 1..=16u8 {
            let signer = SigningKey::from_slice(&[i; 32]).unwrap();
            let msg = crate::k256::Scalar::from(u64::from(i - 1) * 77);
            let (signature, id) = signer.sign_prehash_recoverable(&msg.to_bytes()).unwrap();
            let words = construct(&msg, &signature, id).unwrap();
            let result = |w: &[u64]| verify(&msg, &signature, id, w.iter().copied());
            assert_eq!(
                result(&words).unwrap(),
                signer.verifying_key().to_encoded_point(false)
            );
            let bad = |index: usize, x: u64, why| {
                let mut w = words.clone();
                w[index] ^= x;
                assert_eq!(result(&w), Err(why));
            };
            bad(0, 1, "wrong recovery parity");
            bad(4, 1, "recovery point off curve");
            let mut identity = words.clone();
            identity[4..12].fill(0);
            assert_eq!(result(&identity), Err("recovery point off curve"));
            bad(16, 1, "invalid recovery coefficients");
            bad(17, 1 << 16, "recovery coefficient out of range");
            bad(24, 1, "invalid recovery slope");
            let mut w = words.clone();
            w[12..16].fill(0);
            assert_eq!(result(&w), Err("zero recovery scale"));
            w[12..16].fill(u64::MAX);
            assert_eq!(result(&w), Err("noncanonical recovery scale"));
            w[..4].fill(u64::MAX);
            assert_eq!(result(&w), Err("noncanonical recovery field"));
            assert_eq!(
                result(&words[..words.len() - 1]),
                Err("short recovery witness")
            );
            let mut w = words;
            w.push(0);
            assert_eq!(result(&w), Err("trailing recovery witness"));
        }
    }
}
