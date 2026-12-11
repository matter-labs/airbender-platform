#![allow(long_running_const_eval)]
#![allow(clippy::precedence)]

mod context;
pub mod field;
pub mod hooks;
#[cfg(all(
    any(feature = "oracle_implementations", test),
    target_pointer_width = "64"
))]
pub mod oracle_implementations;
mod points;
mod recover;
mod recover_affine;
#[cfg(all(feature = "secp256k1-shamir-msm", bigint_delegation))]
mod recover_shamir;
mod recover_witnessed;
pub mod scalars;

#[cfg(test)]
mod test_vectors;

use core::fmt::Debug;
use core::fmt::Display;

/// The `k256` crate, re-exported here and nowhere else in this crate: for the callers of the
/// functions of this module that take its types (`recover` and the functions named after it,
/// [`scalars::Scalar::from_signature`], [`scalars::Scalar::from_k256_scalar`],
/// [`Affine::decompress`]). The functions from bytes (`recover_from_bytes` and the functions
/// named after it, `verify_prehash`) need none of it.
pub use ::k256;

pub use context::ECMultContext;
pub use hooks::RecoveryWitness;
/// The affine point type, named by the hooks (`Secp256k1Hooks::recovery_witness`) and returned by the recovery
pub use points::Affine;
pub use recover::recover_from_bytes_with_context;
pub use recover::recover_from_bytes_with_context_and_hooks;
pub use recover::recover_with_context;
pub use recover::recover_with_context_and_hooks;
pub use recover::{RECOVERY_ID_X_IS_REDUCED, RECOVERY_ID_Y_IS_ODD};
pub use recover_witnessed::WITNESS_COEFFICIENT_BITS;

#[cfg(feature = "secp256k1-static-context")]
pub use recover::{
    recover, recover_from_bytes, recover_from_bytes_with_hooks, recover_with_hooks,
    verify_prehash_with_hooks,
};

#[derive(Debug, PartialEq)]
pub enum Secp256k1Err {
    OperationOverflow,
    InvalidParams,
    RecoveredInfinity,
    /// The witness of the recovery (`hooks::RecoveryWitness`) does not check out
    InvalidWitness,
}

/// The order of the secp256k1 curve, divided by two. Signatures that should be checked according
/// to EIP-2 should have an S value less than or equal to this.
///
/// `57896044618658097711785492504343953926418782139537452191302581570759080747168`
pub const SECP256K1N_HALF: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

pub const SECP256K1N_HALF_U256: ruint::aliases::U256 =
    ruint::aliases::U256::from_be_bytes(SECP256K1N_HALF);

impl Display for Secp256k1Err {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OperationOverflow => write!(f, "secp256k1: restoring x-coordinate overflowed"),
            Self::InvalidParams => write!(
                f,
                "secp256k1: could not decompress signature to curve point"
            ),
            Self::RecoveredInfinity => write!(f, "secp256k1: recovered the point at infinity"),
            Self::InvalidWitness => write!(f, "secp256k1: the witness of the recovery is wrong"),
        }
    }
}

#[cfg(feature = "secp256k1-static-context")]
pub fn ecrecover_test() {
    use crate::sha3::Keccak256;
    use crate::MiniDigest;
    use k256::{
        ecdsa::{hazmat::bits2field, SigningKey},
        elliptic_curve::{group::GroupEncoding, ops::Reduce},
        Scalar,
    };
    let message = "In the beginning the Universe was created.
    This had made many people very angry and has been widely regarded as a bad move";
    let private_key = SigningKey::from_bytes(
        &[
            136, 84, 181, 46, 13, 86, 203, 113, 63, 17, 137, 177, 95, 211, 104, 70, 112, 232, 200,
            156, 225, 27, 123, 207, 243, 114, 4, 216, 148, 242, 81, 154,
        ]
        .into(),
    )
    .unwrap();
    let digest = {
        let mut hasher = Keccak256::new();
        hasher.update(message);
        let res = hasher.finalize();
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(res.as_ref());
        hash_bytes
    };

    let public_key = private_key.verifying_key().as_affine();

    let (signature, recovery_id) = private_key.sign_prehash_recoverable(&digest).unwrap();
    let msg = <Scalar as Reduce<k256::U256>>::reduce_bytes(
        &bits2field::<k256::Secp256k1>(&digest)
            .map_err(|_| ())
            .unwrap(),
    );

    let recovered_key = recover(&msg, &signature, &recovery_id).unwrap();

    assert_eq!(recovered_key.to_bytes(), public_key.to_bytes());
}

/// Verify prehashed ECDSA. Malformed inputs return None, false claims Some(false).
#[cfg(feature = "secp256k1-static-context")]
pub fn verify_prehash(msg: &[u8; 32], sig: &[u8; 64], pubkey: &[u8; 64]) -> Option<bool> {
    recover::verify_prehash_with_hooks(msg, sig, pubkey, &mut hooks::DefaultSecp256k1Hooks)
}

#[cfg(all(test, feature = "secp256k1-static-context"))]
mod test {
    use super::*;

    #[test]
    fn run_outside() {
        ecrecover_test();
    }
}
