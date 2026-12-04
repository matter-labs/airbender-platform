//! The crypto half of the EVM precompiles. Gas, input padding and length checks, error mapping
//! and output encoding stay with the caller (ZKsync OS's system functions).
//!
//! The endpoints run the plain (unhinted) algorithms, which ZKsync OS ran in place until now; the
//! code moved here unchanged. The pairing checks and the MSMs allocate their pairs with the
//! caller's allocator, behind `alloc`. `secp256k1_ecrecover` needs `secp256k1-static-context`.

mod bls12_381;
mod bn254;
#[cfg(feature = "secp256k1-static-context")]
mod ecrecover;
mod kzg;

pub use self::bls12_381::{
    bls12_381_g1_add, bls12_381_g2_add, bls12_381_map_fp2_to_g2, bls12_381_map_fp_to_g1,
    Bls12Error, BLS12_381_PAIR_LEN, FIELD_ELEMENT_SERIALIZATION_LEN,
    FIELD_EXT_ELEMENT_SERIALIZATION_LEN, G1_MSM_PAIR_LEN, G1_SERIALIZATION_LEN, G2_MSM_PAIR_LEN,
    G2_SERIALIZATION_LEN, SCALAR_SERIALIZATION_LEN,
};
#[cfg(any(feature = "alloc", test))]
pub use self::bls12_381::{bls12_381_g1_msm, bls12_381_g2_msm, bls12_381_pairing_check};
#[cfg(any(feature = "alloc", test))]
pub use self::bn254::bn254_pairing_check;
pub use self::bn254::{bn254_g1_add, bn254_g1_mul};
#[cfg(feature = "secp256k1-static-context")]
pub use self::ecrecover::secp256k1_ecrecover;
pub use self::kzg::{parse_g1_compressed, parse_scalar, verify_kzg_proof, KzgScalar};

/// Reverses a byte array (the EVM encodings are big-endian, arkworks' little-endian)
#[inline(always)]
fn bytereverse(input: &mut [u8]) {
    assert!(input.len().is_multiple_of(2));
    let len = input.len();
    for i in 0..len / 2 {
        input.swap(i, len - 1 - i);
    }
}
