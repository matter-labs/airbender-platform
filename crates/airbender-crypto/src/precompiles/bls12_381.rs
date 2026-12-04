//! The BLS12-381 precompiles of EIP-2537: the crypto half. The caller checks the input size,
//! charges gas, maps [`Bls12Error`] and writes the result with
//! [`crate::bls12_381::eip2537`]'s serializers.

use crate::ark_ec::{AffineRepr, CurveGroup};
#[cfg(any(feature = "alloc", test))]
use crate::ark_ff::PrimeField;
use crate::bls12_381::*;

/// The size of the EIP-2537 encoding of an MSM scalar
pub const SCALAR_SERIALIZATION_LEN: usize = 32;
/// The size of the EIP-2537 encoding of a base field element
pub const FIELD_ELEMENT_SERIALIZATION_LEN: usize = 64;
/// The size of the EIP-2537 encoding of an `Fq2` element
pub const FIELD_EXT_ELEMENT_SERIALIZATION_LEN: usize = FIELD_ELEMENT_SERIALIZATION_LEN * 2;
/// The size of the EIP-2537 encoding of a G1 point
pub const G1_SERIALIZATION_LEN: usize = FIELD_ELEMENT_SERIALIZATION_LEN * 2;
/// The size of the EIP-2537 encoding of a G2 point
pub const G2_SERIALIZATION_LEN: usize = FIELD_EXT_ELEMENT_SERIALIZATION_LEN * 2;
/// The size of the EIP-2537 encoding of a pair of the G1 MSM: a G1 point and a scalar
pub const G1_MSM_PAIR_LEN: usize = SCALAR_SERIALIZATION_LEN + G1_SERIALIZATION_LEN;
/// The size of the EIP-2537 encoding of a pair of the G2 MSM: a G2 point and a scalar
pub const G2_MSM_PAIR_LEN: usize = SCALAR_SERIALIZATION_LEN + G2_SERIALIZATION_LEN;
/// The size of the EIP-2537 encoding of a pair of the pairing check: a G1 point and a G2 point
pub const BLS12_381_PAIR_LEN: usize = G1_SERIALIZATION_LEN + G2_SERIALIZATION_LEN;

/// The errors of the endpoints (the caller checks the input size)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bls12Error {
    /// A G1 point is not a canonical encoding of a point of the curve
    InvalidG1Point,
    /// A G2 point is not a canonical encoding of a point of the curve
    InvalidG2Point,
    /// A point is not in the prime-order subgroup
    NotInSubgroup,
    /// A field element is not canonical, or does not map to a point
    InvalidFieldElement,
}

// infallible, as scalars are no required to be canonical
#[cfg(any(feature = "alloc", test))]
fn parse_integer(input: &[u8; SCALAR_SERIALIZATION_LEN]) -> <Fr as PrimeField>::BigInt {
    let mut repr = [0u64; 4];
    for (dst, src) in repr.iter_mut().zip(input.as_rchunks::<8>().1.iter().rev()) {
        *dst = u64::from_be_bytes(*src);
    }
    crate::BigInt::new(repr)
}

fn parse_g1(input: &[u8; G1_SERIALIZATION_LEN]) -> Result<G1Affine, Bls12Error> {
    crate::bls12_381::eip2537::parse_g1_bytes(input)
        .map(|(point, _)| point)
        .ok_or(Bls12Error::InvalidG1Point)
}

fn parse_g2(input: &[u8; G2_SERIALIZATION_LEN]) -> Result<G2Affine, Bls12Error> {
    crate::bls12_381::eip2537::parse_g2_bytes(input)
        .map(|(point, _)| point)
        .ok_or(Bls12Error::InvalidG2Point)
}

#[cfg(any(feature = "alloc", test))]
fn parse_g1_with_subgroup_check(
    input: &[u8; G1_SERIALIZATION_LEN],
) -> Result<G1Affine, Bls12Error> {
    let point = parse_g1(input)?;
    if point.is_zero() || point.is_in_correct_subgroup_assuming_on_curve() {
        Ok(point)
    } else {
        Err(Bls12Error::NotInSubgroup)
    }
}

#[cfg(any(feature = "alloc", test))]
fn parse_g2_with_subgroup_check(
    input: &[u8; G2_SERIALIZATION_LEN],
) -> Result<G2Affine, Bls12Error> {
    let point = parse_g2(input)?;
    if point.is_zero() || point.is_in_correct_subgroup_assuming_on_curve() {
        Ok(point)
    } else {
        Err(Bls12Error::NotInSubgroup)
    }
}

/// The sum of two G1 points (which need not be in the subgroup)
pub fn bls12_381_g1_add(
    a: &[u8; G1_SERIALIZATION_LEN],
    b: &[u8; G1_SERIALIZATION_LEN],
) -> Result<G1Affine, Bls12Error> {
    let p0 = parse_g1(a)?;
    let p1 = parse_g1(b)?;

    let result = p0 + p1;
    let result = result.into_affine();

    Ok(result)
}

/// The sum of two G2 points (which need not be in the subgroup)
pub fn bls12_381_g2_add(
    a: &[u8; G2_SERIALIZATION_LEN],
    b: &[u8; G2_SERIALIZATION_LEN],
) -> Result<G2Affine, Bls12Error> {
    let p0 = parse_g2(a)?;
    let p1 = parse_g2(b)?;

    let result = p0 + p1;
    let result = result.into_affine();

    Ok(result)
}

/// The G1 point of a base field element (the SSWU map, then the cofactor clearing)
pub fn bls12_381_map_fp_to_g1(
    fp: &[u8; FIELD_ELEMENT_SERIALIZATION_LEN],
) -> Result<G1Affine, Bls12Error> {
    let field_element =
        crate::bls12_381::eip2537::parse_fq_bytes(fp).ok_or(Bls12Error::InvalidFieldElement)?;
    let Ok(result) = crate::bls12_381::eip2537::map_fp_to_g1(field_element) else {
        return Err(Bls12Error::InvalidFieldElement);
    };
    let result: G1Affine = result;
    let result = result.clear_cofactor();

    Ok(result)
}

/// The G2 point of an `Fq2` element, as [`bls12_381_map_fp_to_g1`]
pub fn bls12_381_map_fp2_to_g2(
    fp2: &[u8; FIELD_EXT_ELEMENT_SERIALIZATION_LEN],
) -> Result<G2Affine, Bls12Error> {
    let field_element =
        crate::bls12_381::eip2537::parse_fq2_bytes(fp2).ok_or(Bls12Error::InvalidFieldElement)?;

    let Ok(result) = crate::bls12_381::eip2537::map_fp2_to_g2(field_element) else {
        return Err(Bls12Error::InvalidFieldElement);
    };
    let result: G2Affine = result;
    let result = result.clear_cofactor();

    Ok(result)
}

#[cfg(any(feature = "alloc", test))]
mod with_alloc {
    use super::*;
    use alloc::vec::Vec;

    fn log2(x: usize) -> u32 {
        if x == 0 {
            0
        } else if x.is_power_of_two() {
            1usize.leading_zeros() - x.leading_zeros()
        } else {
            0usize.leading_zeros() - x.leading_zeros()
        }
    }

    fn ln_without_floats(a: usize) -> usize {
        // log2(a) * ln(2)
        (log2(a) * 69 / 100) as usize
    }

    /// Pippenger multi-scalar multiplication.
    ///
    /// Invariant: `bases.len() == bigints.len()` (asserted at entry).
    /// All indexing below is bounded by `size` which equals both lengths.
    fn msm<G: CurveGroup, A: core::alloc::Allocator + Clone>(
        bases: &[G::Affine],
        mut bigints: Vec<<Fr as PrimeField>::BigInt, A>,
        allocator: A,
    ) -> G {
        assert_eq!(bases.len(), bigints.len());
        let size = bases.len();

        const NUM_BITS: usize = 256;

        // Special-case for small inputs: double-and-add over all bits.
        if size < 4 {
            let mut acc = G::ZERO;
            for bit in (0..NUM_BITS).rev() {
                let word_idx = bit / 64;
                let bit_idx = bit % 64;

                for (base, bigint) in bases.iter().zip(bigints.iter()) {
                    if bigint.0[word_idx] & 1 << bit_idx > 0 {
                        acc += base;
                    }
                }
                if bit > 0 {
                    acc.double_in_place();
                }
            }

            return acc;
        }

        let c = if size < 32 {
            3
        } else {
            ln_without_floats(size) + 2
        };
        assert!(c < 64);

        let zero = G::zero();
        let mut window_start = 0;
        let num_windows = NUM_BITS.div_ceil(c);

        let mut reusable_buckets = Vec::with_capacity_in((1 << c) - 1, allocator.clone());
        reusable_buckets.resize((1 << c) - 1, zero);

        let mut window_sums = Vec::with_capacity_in(num_windows, allocator);
        window_sums.resize(num_windows, zero);

        let lowest_bits_mask = (1u64 << c) - 1;

        #[allow(clippy::needless_range_loop)]
        for window_idx in 0..num_windows {
            let last_window = window_idx == num_windows - 1;

            for (base, bigint) in bases.iter().zip(bigints.iter_mut()) {
                // Extract lowest c bits as the bucket index.
                let scalar: u64 = bigint.as_ref()[0] & lowest_bits_mask;

                use core::ops::ShrAssign;
                bigint.shr_assign(c as u32);

                if scalar != 0 {
                    reusable_buckets[(scalar - 1) as usize] += base;
                }
            }

            // now sum over buckets
            let mut tmp = zero;
            let mut window_result = zero;
            for el in reusable_buckets.iter_mut().rev() {
                tmp += &*el;
                window_result += &tmp;
                if !last_window {
                    *el = zero;
                }
            }
            window_sums[window_idx] = window_result;

            window_start += c;
        }

        assert!(window_start >= 256);

        let lowest = *window_sums.first().unwrap();

        lowest
            + window_sums[1..]
                .iter()
                .rev()
                .fold(zero, |mut total, sum_i| {
                    total += sum_i;
                    for _ in 0..c {
                        total.double_in_place();
                    }
                    total
                })
    }

    /// The G1 MSM of the pairs of `input` (the EIP-2537 encoding of a G1 point and a scalar
    /// each). Fails unless every point is canonical, on the curve and in the subgroup, checked
    /// pair by pair while parsing. The points and scalars are collected in vectors in
    /// `allocator`.
    pub fn bls12_381_g1_msm<A: core::alloc::Allocator + Clone>(
        input: &[[u8; G1_MSM_PAIR_LEN]],
        allocator: A,
    ) -> Result<G1Affine, Bls12Error> {
        let num_pairs = input.len();
        let mut scalars = Vec::with_capacity_in(num_pairs, allocator.clone());
        let mut points = Vec::with_capacity_in(num_pairs, allocator.clone());

        // arkworks MSM allocates inside, so we will do it our way, just parse here
        // G1Projective::msm_bigint(bases, bigints)

        // parse to use Peppinger algorithm
        for pair_encoding in input.iter() {
            let point = parse_g1_with_subgroup_check(
                pair_encoding[0..G1_SERIALIZATION_LEN].try_into().unwrap(),
            )?;
            let scalar = parse_integer(
                pair_encoding
                    [G1_SERIALIZATION_LEN..(G1_SERIALIZATION_LEN + SCALAR_SERIALIZATION_LEN)]
                    .try_into()
                    .unwrap(),
            );
            points.push(point);
            scalars.push(scalar);
        }

        let result: G1Projective = msm(&points, scalars, allocator);

        let result = result.into_affine();

        Ok(result)
    }

    /// The G2 MSM, as [`bls12_381_g1_msm`]
    pub fn bls12_381_g2_msm<A: core::alloc::Allocator + Clone>(
        input: &[[u8; G2_MSM_PAIR_LEN]],
        allocator: A,
    ) -> Result<G2Affine, Bls12Error> {
        let num_pairs = input.len();

        let mut scalars = Vec::with_capacity_in(num_pairs, allocator.clone());
        let mut points = Vec::with_capacity_in(num_pairs, allocator.clone());

        // arkworks MSM allocates inside, so we will do it our way, just parse here
        // G1Projective::msm_bigint(bases, bigints)

        // parse to use Peppinger algorithm
        for pair_encoding in input.iter() {
            let point = parse_g2_with_subgroup_check(
                pair_encoding[0..G2_SERIALIZATION_LEN].try_into().unwrap(),
            )?;
            let scalar = parse_integer(
                pair_encoding
                    [G2_SERIALIZATION_LEN..(G2_SERIALIZATION_LEN + SCALAR_SERIALIZATION_LEN)]
                    .try_into()
                    .unwrap(),
            );
            points.push(point);
            scalars.push(scalar);
        }

        let result: G2Projective = msm(&points, scalars, allocator);

        let result = result.into_affine();

        Ok(result)
    }

    /// Whether the product of the pairings of the pairs of `input` (the EIP-2537 encoding of a
    /// G1 and a G2 point each) is the identity. Fails unless every point is canonical, on its
    /// curve and in the subgroup, checked point by point while parsing. The points are
    /// collected in vectors in `allocator`.
    pub fn bls12_381_pairing_check<A: core::alloc::Allocator + Clone>(
        input: &[[u8; BLS12_381_PAIR_LEN]],
        allocator: A,
    ) -> Result<bool, Bls12Error> {
        use crate::ark_ec::pairing::Pairing;
        use crate::ark_ff::Field;
        use crate::bls12_381::curves::Bls12_381;

        let num_pairs = input.len();
        let mut g1_points = Vec::with_capacity_in(num_pairs, allocator.clone());
        let mut g2_points = Vec::with_capacity_in(num_pairs, allocator.clone());

        // arkworks MSM allocates inside, so we will do it our way, just parse here
        // G1Projective::msm_bigint(bases, bigints)

        // parse to use Peppinger algorithm
        for pair_encoding in input.iter() {
            let g1 = parse_g1_with_subgroup_check(
                pair_encoding[0..G1_SERIALIZATION_LEN].try_into().unwrap(),
            )?;
            let g2 = parse_g2_with_subgroup_check(
                pair_encoding[G1_SERIALIZATION_LEN..(G1_SERIALIZATION_LEN + G2_SERIALIZATION_LEN)]
                    .try_into()
                    .unwrap(),
            )?;
            g1_points.push(g1);
            g2_points.push(g2);
        }

        let pairing_result = <Bls12_381 as Pairing>::multi_pairing(g1_points, g2_points);

        Ok(pairing_result.0 == <Bls12_381 as Pairing>::TargetField::ONE)
    }
}

#[cfg(any(feature = "alloc", test))]
pub use self::with_alloc::{bls12_381_g1_msm, bls12_381_g2_msm, bls12_381_pairing_check};

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::Global;

    fn g1_generator() -> [u8; G1_SERIALIZATION_LEN] {
        let mut out = [0u8; G1_SERIALIZATION_LEN];
        crate::bls12_381::eip2537::serialize_g1_bytes(G1Affine::generator(), &mut out);
        out
    }

    fn g2_generator() -> [u8; G2_SERIALIZATION_LEN] {
        let mut out = [0u8; G2_SERIALIZATION_LEN];
        crate::bls12_381::eip2537::serialize_g2_bytes(G2Affine::generator(), &mut out);
        out
    }

    #[test]
    fn add_and_msm_agree() {
        let g1 = g1_generator();
        let doubled = bls12_381_g1_add(&g1, &g1).unwrap();
        let mut pair = [0u8; G1_MSM_PAIR_LEN];
        pair[..G1_SERIALIZATION_LEN].copy_from_slice(&g1);
        pair[G1_MSM_PAIR_LEN - 1] = 2;
        assert_eq!(bls12_381_g1_msm(&[pair], Global).unwrap(), doubled);
        // five pairs take Pippenger: 2 * 5 == 10
        let mut ten = [0u8; G1_MSM_PAIR_LEN];
        ten[..G1_SERIALIZATION_LEN].copy_from_slice(&g1);
        ten[G1_MSM_PAIR_LEN - 1] = 10;
        assert_eq!(
            bls12_381_g1_msm(&[pair; 5], Global).unwrap(),
            bls12_381_g1_msm(&[ten], Global).unwrap()
        );

        let g2 = g2_generator();
        let doubled = bls12_381_g2_add(&g2, &g2).unwrap();
        let mut pair = [0u8; G2_MSM_PAIR_LEN];
        pair[..G2_SERIALIZATION_LEN].copy_from_slice(&g2);
        pair[G2_MSM_PAIR_LEN - 1] = 2;
        assert_eq!(bls12_381_g2_msm(&[pair], Global).unwrap(), doubled);
    }

    #[test]
    fn pairing_check_of_a_point_and_its_negation() {
        let g1 = g1_generator();
        let g2 = g2_generator();
        let mut minus_g1 = [0u8; G1_SERIALIZATION_LEN];
        crate::bls12_381::eip2537::serialize_g1_bytes(-G1Affine::generator(), &mut minus_g1);
        let mut pairs = [[0u8; BLS12_381_PAIR_LEN]; 2];
        pairs[0][..G1_SERIALIZATION_LEN].copy_from_slice(&g1);
        pairs[0][G1_SERIALIZATION_LEN..].copy_from_slice(&g2);
        pairs[1][..G1_SERIALIZATION_LEN].copy_from_slice(&minus_g1);
        pairs[1][G1_SERIALIZATION_LEN..].copy_from_slice(&g2);
        assert_eq!(bls12_381_pairing_check(&pairs, Global), Ok(true));
        assert_eq!(bls12_381_pairing_check(&pairs[..1], Global), Ok(false));
    }

    #[test]
    fn errors() {
        let mut bad = g1_generator();
        bad[G1_SERIALIZATION_LEN - 1] ^= 1;
        assert_eq!(
            bls12_381_g1_add(&bad, &g1_generator()),
            Err(Bls12Error::InvalidG1Point)
        );
        let mut bad = g2_generator();
        bad[G2_SERIALIZATION_LEN - 1] ^= 1;
        assert_eq!(
            bls12_381_g2_add(&g2_generator(), &bad),
            Err(Bls12Error::InvalidG2Point)
        );
        assert_eq!(
            bls12_381_map_fp_to_g1(&[0xff; FIELD_ELEMENT_SERIALIZATION_LEN]),
            Err(Bls12Error::InvalidFieldElement)
        );
        assert_eq!(
            bls12_381_map_fp2_to_g2(&[0xff; FIELD_EXT_ELEMENT_SERIALIZATION_LEN]),
            Err(Bls12Error::InvalidFieldElement)
        );
        assert!(bls12_381_map_fp_to_g1(&[0; FIELD_ELEMENT_SERIALIZATION_LEN]).is_ok());
    }
}
