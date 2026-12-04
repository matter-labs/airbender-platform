//! KZG point evaluation (EIP-4844): the crypto half of the precompile. The caller checks the input
//! size and the versioned hash, and maps the errors.

use crate::ark_ec::pairing::Pairing;
use crate::ark_ec::{AffineRepr, CurveGroup};
use crate::ark_ff::{Field, PrimeField};

/// A scalar of the KZG proof check (`z` or `y`), as an integer below the group order
pub type KzgScalar = <crate::bls12_381::Fr as PrimeField>::BigInt;

/// The big-endian integer `input` as a scalar (`z` or `y`); fails unless it is below the group
/// order
// We do not need internal representation, just canonical scalar
// The caller maps the failure to its own error
#[allow(clippy::result_unit_err)]
pub fn parse_scalar(input: &[u8; 32]) -> Result<KzgScalar, ()> {
    // Arkworks has strange format for integer serialization, so we do manually
    let result = crate::parse_u256_be(input);
    if result >= crate::bls12_381::Fr::MODULUS {
        Err(())
    } else {
        Ok(result)
    }
}

/// The point of the compressed ZCash/arkworks encoding `input`, checked to be in the subgroup
// The callers map the failure to their own error
#[allow(clippy::result_unit_err)]
pub fn parse_g1_compressed(input: &[u8]) -> Result<crate::bls12_381::G1Affine, ()> {
    // format coincides with one defined in ZCash/Arkworks
    use crate::ark_serialize::CanonicalDeserialize;
    crate::bls12_381::G1Affine::deserialize_compressed(input).map_err(|_| ())
}

/// Whether `proof` shows that the polynomial of `commitment` evaluates to `y` at `z`, with the
/// z multiplication moved from G2 to G1 (see [`crate::bls12_381::verify_kzg_proof`] for the
/// original form of the check)
#[inline(always)]
pub fn verify_kzg_proof(
    commitment: crate::bls12_381::G1Affine,
    proof: crate::bls12_381::G1Affine,
    z: KzgScalar,
    y: KzgScalar,
) -> bool {
    // Original check:
    // e(yG1 - commitment, G2) * e(proof, tauG2 - zG2) == 1.
    //
    // Move the z multiplication from G2 to G1:
    // e(yG1 - commitment - z*proof, G2) * e(proof, tauG2) == 1.
    let mut left_g1 = crate::bls12_381::G1Affine::generator().mul_bigint(&y);
    left_g1 -= &commitment;
    left_g1 -= proof.mul_bigint(&z);

    let left_g1 = left_g1.into_affine();
    let tau_g2_prepared: <crate::bls12_381::curves::Bls12_381 as Pairing>::G2Prepared =
        crate::bls12_381::consts::G2_BY_TAU_POINT.into();

    let gt_el = crate::bls12_381::curves::Bls12_381::multi_pairing(
        [left_g1, proof],
        [
            crate::bls12_381::consts::PREPARED_G2_GENERATOR.clone(),
            tau_g2_prepared,
        ],
    );
    gt_el.0 == <crate::bls12_381::curves::Bls12_381 as Pairing>::TargetField::ONE
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn test_rearranged_kzg_verifier_matches_reference() {
        let commitment =
            hex!("8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7");
        let proof =
            hex!("a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c");
        let z = hex!("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000");
        let y = hex!("1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9");

        let commitment = parse_g1_compressed(&commitment).unwrap();
        let proof = parse_g1_compressed(&proof).unwrap();
        let z = parse_scalar(&z).unwrap();
        let y = parse_scalar(&y).unwrap();

        let local = verify_kzg_proof(commitment, proof, z, y);
        let reference = crate::bls12_381::verify_kzg_proof(commitment, proof, z, y);
        assert!(local, "valid proof should verify");
        assert_eq!(local, reference);

        let unrelated_128_bit_z =
            hex!("000000000000000000000000000000000123456789abcdef0123456789abcdef");
        let unrelated_128_bit_z = parse_scalar(&unrelated_128_bit_z).unwrap();
        assert_eq!(
            verify_kzg_proof(commitment, proof, unrelated_128_bit_z, y),
            crate::bls12_381::verify_kzg_proof(commitment, proof, unrelated_128_bit_z, y)
        );

        let zero_y = parse_scalar(&[0u8; 32]).unwrap();
        assert_eq!(
            verify_kzg_proof(commitment, proof, z, zero_y),
            crate::bls12_381::verify_kzg_proof(commitment, proof, z, zero_y)
        );
    }

    /// Test scalar parsing edge cases
    #[test]
    fn test_parse_scalar_edge_cases() {
        // Test maximum valid scalar (modulus - 1)
        let max_valid = [
            0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1,
            0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert!(parse_scalar(&max_valid).is_ok());

        // Test minimum invalid scalar (modulus)
        let min_invalid = [
            0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1,
            0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x01,
        ];
        assert!(parse_scalar(&min_invalid).is_err());

        // Test zero (always valid)
        let zero = [0u8; 32];
        assert!(parse_scalar(&zero).is_ok());
    }

    /// Test parse_g1_compressed edge cases
    #[test]
    fn test_parse_g1_compressed_edge_cases() {
        // Test valid identity element (point at infinity)
        let identity = [
            0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(
            parse_g1_compressed(&identity).is_ok(),
            "Identity point should be valid"
        );

        // Test wrong input size - too short
        let too_short = [0u8; 47]; // One byte short
        assert!(
            parse_g1_compressed(&too_short).is_err(),
            "Input too short should fail"
        );

        // Test wrong input size - too long
        let too_long = [0u8; 49]; // One byte too long
        assert!(
            parse_g1_compressed(&too_long).is_err(),
            "Input too long should fail"
        );

        // Test all zeros (not a valid compressed point)
        let all_zeros = [0u8; 48];
        assert!(
            parse_g1_compressed(&all_zeros).is_err(),
            "All zeros should be invalid"
        );

        // Test all ones (invalid field element)
        let all_ones = [0xffu8; 48];
        assert!(
            parse_g1_compressed(&all_ones).is_err(),
            "All ones should be invalid"
        );

        // Test invalid compression flag (neither compressed nor uncompressed)
        let invalid_flag = [
            0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(
            parse_g1_compressed(&invalid_flag).is_err(),
            "Invalid compression flag should fail"
        );

        // Test x-coordinate >= field modulus (invalid field element)
        let invalid_x = [
            0x9a, 0x0d, 0x51, 0xcc, 0x7f, 0xa0, 0x52, 0xe0, 0xc9, 0x9d, 0x3e, 0xa2, 0x42, 0x78,
            0x10, 0x5b, 0xf0, 0x1c, 0x29, 0x94, 0x3d, 0xa1, 0x8e, 0xf2, 0x50, 0x51, 0x73, 0x37,
            0x8a, 0x64, 0xa2, 0x61, 0x05, 0x43, 0x48, 0x44, 0x31, 0x15, 0x66, 0x5b, 0x5e, 0x96,
            0x4e, 0x9b, 0x4a, 0x3c, 0x7c, 0x59,
        ];
        assert!(
            parse_g1_compressed(&invalid_x).is_err(),
            "X-coordinate >= field modulus should fail"
        );

        // Test point not on curve (valid x-coordinate but no corresponding y)
        let not_on_curve = [
            0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        ];
        assert!(
            parse_g1_compressed(&not_on_curve).is_err(),
            "Point not on curve should fail"
        );

        // Test identity with wrong infinity flag
        let wrong_infinity = [
            0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(
            parse_g1_compressed(&wrong_infinity).is_err(),
            "Wrong infinity flag should fail"
        );
    }

    /// Test parse_g1_compressed with known valid points
    #[test]
    fn test_parse_g1_compressed_known_valid_points() {
        // Test with the actual BLS12-381 generator point (compressed)
        let generator_compressed = hex!("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
        let result = parse_g1_compressed(&generator_compressed);
        assert!(
            result.is_ok(),
            "BLS12-381 generator should parse successfully"
        );

        // Test a known valid point from test vectors
        let valid_point = hex!("8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7");
        let result = parse_g1_compressed(&valid_point);
        assert!(
            result.is_ok(),
            "Known valid point should parse successfully"
        );

        // Test another known valid point with y-bit set
        let valid_point_y_bit = hex!("a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c");
        let result = parse_g1_compressed(&valid_point_y_bit);
        assert!(
            result.is_ok(),
            "Known valid point with y-bit should parse successfully"
        );
    }

    /// Test parse_g1_compressed error conditions comprehensively
    #[test]
    fn test_parse_g1_compressed_comprehensive_errors() {
        // Test various invalid compression flag combinations
        let invalid_flags = [
            0x00, // No compression bit set
            0x20, // Reserved bit set
            0x60, // Multiple reserved bits
            0xe0, // All flag bits except infinity
        ];

        for &flag in &invalid_flags {
            let mut invalid_point = [0u8; 48];
            invalid_point[0] = flag;
            assert!(
                parse_g1_compressed(&invalid_point).is_err(),
                "Invalid flag 0x{:02x} should fail",
                flag
            );
        }

        // Test infinity point with non-zero coordinates (should fail)
        let mut invalid_infinity = [0u8; 48];
        invalid_infinity[0] = 0xc0; // Infinity flag
        invalid_infinity[47] = 0x01; // Non-zero coordinate
        assert!(
            parse_g1_compressed(&invalid_infinity).is_err(),
            "Infinity point with non-zero coordinates should fail"
        );

        // Test compressed point with both infinity and y-bit flags
        let mut invalid_mixed = [0u8; 48];
        invalid_mixed[0] = 0xf0; // Both infinity and y-bit flags
        assert!(
            parse_g1_compressed(&invalid_mixed).is_err(),
            "Point with both infinity and y-bit flags should fail"
        );
    }
}
