//! secp256k1 public key recovery, the crypto half of the `ecrecover` precompile.

use crate::secp256k1::hooks::Secp256k1Hooks;

/// The uncompressed public key that signed `digest` with `(r, s)` and the recovery ID `rec_id`
/// (0 or 1). Fails if the signature is malformed or recovers no key. With hooks, the field and
/// scalar inversions and square roots go through them (e.g. the caller's checked oracle hints);
/// without, they are computed in place.
// The caller maps every failure to an empty output
#[allow(clippy::result_unit_err)]
pub fn secp256k1_ecrecover<H: Secp256k1Hooks>(
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    rec_id: u8,
    hooks: Option<&mut H>,
) -> Result<crate::k256::EncodedPoint, ()> {
    use crate::k256::{
        ecdsa::{hazmat::bits2field, RecoveryId, Signature},
        elliptic_curve::ops::Reduce,
        Scalar,
    };

    let signature = Signature::from_scalars(*r, *s).map_err(|_| ())?;
    let recovery_id = RecoveryId::try_from(rec_id).map_err(|_| ())?;

    let message = <Scalar as Reduce<crate::k256::U256>>::reduce_bytes(
        &bits2field::<crate::k256::Secp256k1>(digest).map_err(|_| ())?,
    );

    let res = match hooks {
        Some(hooks) => {
            crate::secp256k1::recover_with_hooks(&message, &signature, &recovery_id, hooks)
        }
        None => crate::secp256k1::recover(&message, &signature, &recovery_id),
    };

    let Ok(pk) = res else {
        return Err(());
    };

    // represent as bytes, and we do not need compression
    let encoded = pk.to_encoded_point(false);

    Ok(encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp256k1::hooks::DefaultSecp256k1Hooks;
    use hex_literal::hex;

    #[test]
    fn recovers_the_geth_test_key_with_and_without_hooks() {
        let digest = hex!("38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e");
        let r = hex!("38d18acb67d25c8bb9942764b62f18e17054f66a817bd4295423adf9ed98873e");
        let s = hex!("789d1dd423d25f0772d2748d60f7e4b81bb14d086eba8e8e8efb6dcff8a4ae02");
        let plain = secp256k1_ecrecover::<DefaultSecp256k1Hooks>(&digest, &r, &s, 0, None).unwrap();
        let hooked =
            secp256k1_ecrecover(&digest, &r, &s, 0, Some(&mut DefaultSecp256k1Hooks)).unwrap();
        assert_eq!(plain, hooked);

        use crate::sha3::Keccak256;
        use crate::MiniDigest;
        let address_hash = Keccak256::digest(&plain.as_bytes()[1..]);
        assert_eq!(
            address_hash[12..],
            hex!("ceaccac640adf55b2028469bd36ba501f28b699d")
        );

        // a zero signature recovers nothing
        assert!(
            secp256k1_ecrecover::<DefaultSecp256k1Hooks>(&digest, &[0; 32], &[0; 32], 0, None)
                .is_err()
        );
    }
}
