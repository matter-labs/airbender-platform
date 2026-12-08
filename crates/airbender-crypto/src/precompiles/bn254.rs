//! bn254 G1 addition and multiplication (EIP-196) and the pairing check (EIP-197), on the EVM
//! encoding of the points.

use super::bytereverse;
use crate::ark_ec::CurveGroup;
use crate::ark_ff::PrimeField;
use crate::ark_serialize::{CanonicalSerialize, Valid};

/// The sum of two points, each big-endian `x || y` (all zeroes for the point at infinity).
/// Fails unless both are on the curve.
// The caller maps every failure to its invalid-point error
#[allow(clippy::result_unit_err)]
pub fn bn254_g1_add(coordinates: &[[u8; 64]; 2]) -> Result<[u8; 64], ()> {
    use crate::ark_ec::AffineRepr;
    use crate::ark_ff::PrimeField;
    use crate::ark_serialize::CanonicalDeserialize;
    use crate::bn254::*;

    let mut points = [G1Affine::identity(); 2];
    for (dst, xy) in points.iter_mut().zip(coordinates.iter()) {
        let [mut x, mut y] = xy.as_chunks::<32>().0.try_into().unwrap();

        let is_zero = x.iter().all(|el| *el == 0) && y.iter().all(|el| *el == 0);
        if is_zero {
            continue;
        }

        bytereverse(&mut x);
        bytereverse(&mut y);
        let x_bigint =
            <Fq as PrimeField>::BigInt::deserialize_uncompressed(&x[..]).map_err(|_| ())?;
        let y_bigint =
            <Fq as PrimeField>::BigInt::deserialize_uncompressed(&y[..]).map_err(|_| ())?;
        let x_coordinate = Fq::from_bigint(x_bigint).ok_or(())?;
        let y_coordinate = Fq::from_bigint(y_bigint).ok_or(())?;
        let affine_point = G1Affine::new_unchecked(x_coordinate, y_coordinate);
        affine_point.check().map_err(|_| ())?;
        *dst = affine_point;
    }

    let [a, b] = points;
    let mut result: G1Projective = a.into_group();
    result += &b;
    let result = serialize_projective(result);

    Ok(result)
}

/// `scalar` (big-endian, any 256-bit integer, not reduced) times the point `(x, y)` (both zero
/// for the point at infinity), in the EVM encoding. Fails unless the point is on the curve.
// The caller maps every failure to its invalid-point error
#[allow(clippy::result_unit_err)]
pub fn bn254_g1_mul(x: &[u8; 32], y: &[u8; 32], scalar: &[u8; 32]) -> Result<[u8; 64], ()> {
    use crate::ark_ec::AffineRepr;
    use crate::ark_ff::PrimeField;
    use crate::ark_serialize::CanonicalDeserialize;
    use crate::bn254::*;

    let is_zero = x.iter().all(|el| *el == 0) && y.iter().all(|el| *el == 0);
    if is_zero {
        return Ok([0u8; 64]);
    }
    let mut x = *x;
    let mut y = *y;
    bytereverse(&mut x);
    bytereverse(&mut y);
    let x_bigint = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&x[..]).map_err(|_| ())?;
    let y_bigint = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&y[..]).map_err(|_| ())?;
    let x_coordinate = Fq::from_bigint(x_bigint).ok_or(())?;
    let y_coordinate = Fq::from_bigint(y_bigint).ok_or(())?;
    let affine_point = G1Affine::new_unchecked(x_coordinate, y_coordinate);
    affine_point.check().map_err(|_| ())?;

    let mut scalar = *scalar;
    bytereverse(&mut scalar);
    let scalar =
        <Fr as PrimeField>::BigInt::deserialize_uncompressed(&scalar[..]).map_err(|_| ())?;

    let result = affine_point.mul_bigint(&scalar);
    let result = serialize_projective(result);

    Ok(result)
}

/// The EVM encoding of `point` (all zeroes for the point at infinity)
fn serialize_projective(point: crate::bn254::G1Projective) -> [u8; 64] {
    use crate::ark_ec::AffineRepr;
    use crate::ark_ff::Zero;
    if point.is_zero() {
        // canonical for zero point
        [0u8; 64]
    } else {
        let result = point.into_affine();
        let (x, y) = result.xy().unwrap();
        let x_bigint = x.into_bigint();
        let y_bigint = y.into_bigint();
        let mut result = [0u8; 64];
        x_bigint.serialize_uncompressed(&mut result[0..32]).unwrap();
        bytereverse(&mut result[0..32]);
        y_bigint
            .serialize_uncompressed(&mut result[32..64])
            .unwrap();
        bytereverse(&mut result[32..64]);

        result
    }
}

/// Whether the product of the pairings of the `num_pairs` pairs of `src` (each the EVM encoding
/// of a G1 and a G2 point, 192 bytes) is the identity; `src` is zero-padded if shorter. Fails
/// unless every point is canonical, on its curve and in the subgroup. The pairs are collected in
/// a vector in `allocator`.
// The caller maps every failure to its invalid-point error
#[allow(clippy::result_unit_err)]
#[cfg(any(feature = "alloc", test))]
pub fn bn254_pairing_check<A: core::alloc::Allocator>(
    num_pairs: usize,
    src: &[u8],
    allocator: A,
) -> Result<bool, ()> {
    use crate::ark_ec::pairing::Pairing;
    use crate::ark_ec::AffineRepr;
    use crate::ark_ff::{One, PrimeField, Zero};
    use crate::ark_serialize::CanonicalDeserialize;
    use crate::bn254::curves::{Bn254, G1Affine, G2Affine};
    use crate::bn254::fields::{Fq, Fq2};
    use alloc::vec::Vec;

    if num_pairs == 0 {
        return Ok(true);
    }

    let mut pairs = Vec::with_capacity_in(num_pairs, allocator);
    let mut src_iter = src.iter();

    for _ in 0..num_pairs {
        let mut buffer = [0u8; 192];
        for (dst, src) in buffer.iter_mut().zip(&mut src_iter) {
            *dst = *src;
        }
        let mut it = buffer.as_chunks::<32>().0.iter();
        unsafe {
            let mut g1_x = *it.next().unwrap_unchecked();
            let mut g1_y = *it.next().unwrap_unchecked();

            // NOTE: Ethereum serialization is strange
            let mut g2_x_c1 = *it.next().unwrap_unchecked();
            let mut g2_x_c0 = *it.next().unwrap_unchecked();
            let mut g2_y_c1 = *it.next().unwrap_unchecked();
            let mut g2_y_c0 = *it.next().unwrap_unchecked();

            bytereverse(&mut g1_x);
            bytereverse(&mut g1_y);

            let g1_x =
                <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g1_x[..]).map_err(|_| ())?;
            let g1_y =
                <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g1_y[..]).map_err(|_| ())?;
            let g1_x = Fq::from_bigint(g1_x).ok_or(())?;
            let g1_y = Fq::from_bigint(g1_y).ok_or(())?;

            let g1_point = if g1_x.is_zero() && g1_y.is_zero() {
                G1Affine::zero()
            } else {
                let g1_point = G1Affine::new_unchecked(g1_x, g1_y);
                g1_point.check().map_err(|_| ())?;
                g1_point
            };

            bytereverse(&mut g2_x_c0);
            bytereverse(&mut g2_x_c1);
            bytereverse(&mut g2_y_c0);
            bytereverse(&mut g2_y_c1);

            let g2_x_c0 = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g2_x_c0[..])
                .map_err(|_| ())?;
            let g2_x_c1 = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g2_x_c1[..])
                .map_err(|_| ())?;
            let g2_x_c0 = Fq::from_bigint(g2_x_c0).ok_or(())?;
            let g2_x_c1 = Fq::from_bigint(g2_x_c1).ok_or(())?;

            let g2_x = Fq2::new(g2_x_c0, g2_x_c1);

            let g2_y_c0 = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g2_y_c0[..])
                .map_err(|_| ())?;
            let g2_y_c1 = <Fq as PrimeField>::BigInt::deserialize_uncompressed(&g2_y_c1[..])
                .map_err(|_| ())?;
            let g2_y_c0 = Fq::from_bigint(g2_y_c0).ok_or(())?;
            let g2_y_c1 = Fq::from_bigint(g2_y_c1).ok_or(())?;

            let g2_y = Fq2::new(g2_y_c0, g2_y_c1);

            let g2_point = if g2_x.is_zero() && g2_y.is_zero() {
                G2Affine::zero()
            } else {
                let g2_point = G2Affine::new_unchecked(g2_x, g2_y);
                g2_point.check().map_err(|_| ())?;
                g2_point
            };

            pairs.push((g1_point, g2_point));
        }
    }

    let g1_iter = pairs.iter().map(|(g1, _)| g1);
    let g2_iter = pairs.iter().map(|(_, g2)| g2);
    let result = Bn254::multi_pairing(g1_iter, g2_iter);
    let success = result.0.is_one();
    Ok(success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn test_pairing_inner() {
        let allocator = std::alloc::Global;

        let src = hex!(
            "1c76476f4def4bb94541d57ebba1193381ffa7aa76ada664dd31c16024c43f59"
            "3034dd2920f673e204fee2811c678745fc819b55d3e9d294e45c9b03a76aef41"
            "209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7"
            "04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678"
            "2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d"
            "120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550"
            "111e129f1cf1097710d41c4ac70fcdfa5ba2023c6ff1cbeac322de49d1b6df7c"
            "2032c61a830e3c17286de9462bf242fca2883585b93870a73853face6a6bf411"
            "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
            "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
            "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
            "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
        );

        assert!(bn254_pairing_check(2, src.as_slice(), allocator).unwrap());
    }

    #[test]
    fn add_and_mul_agree() {
        // the generator (1, 2): G + G == 2 * G
        let mut g = [0u8; 64];
        g[31] = 1;
        g[63] = 2;
        let sum = bn254_g1_add(&[g, g]).unwrap();
        let mut two = [0u8; 32];
        two[31] = 2;
        let (x, y) = g.split_at(32);
        let product = bn254_g1_mul(x.try_into().unwrap(), y.try_into().unwrap(), &two).unwrap();
        assert_eq!(sum, product);
        // the point at infinity is the identity
        assert_eq!(bn254_g1_add(&[g, [0u8; 64]]).unwrap(), g);
        // (1, 3) is not on the curve
        let mut off_curve = g;
        off_curve[63] = 3;
        assert!(bn254_g1_add(&[off_curve, g]).is_err());
    }
}
