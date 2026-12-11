//! Smoke tests of the hinted precompile endpoints through the public API, on the fields of the
//! build: the arkworks ones, or the emulated delegation's with `bigint_delegation`.
#![cfg(all(feature = "oracle_implementations", target_pointer_width = "64"))]

use airbender_crypto::ark_ec::{AffineRepr, CurveGroup};
use airbender_crypto::ark_ff::{BigInteger, PrimeField};
use airbender_crypto::bls12_381::eip2537::{
    serialize_fq2_bytes, serialize_fq_bytes, serialize_g1_bytes, serialize_g2_bytes,
};
use airbender_crypto::hints::{record_hints, record_hints_packed, HintError, NoHints};
use airbender_crypto::precompiles::{
    bls12_381_g1_add, bls12_381_g1_msm, bls12_381_g2_add, bls12_381_g2_msm,
    bls12_381_map_fp2_to_g2, bls12_381_map_fp_to_g1, bls12_381_pairing_check, bn254_g1_add,
    bn254_g1_mul, bn254_pairing_check, kzg_verify_proof,
};
use airbender_crypto::{bls12_381, bn254};
use airbender_oracle::{PackedWordChannelOracle, WordChannel};
use hex_literal::hex;
use std::collections::VecDeque;

/// Checks that the hinted call takes hints and that it and the plain one succeed alike: with
/// the recorder of the guest with the delegation, and on the packed transport of the 64-bit
/// guests, whose advice words (the native answers, two to a word wherever the call reads two at
/// once) are recorded as the call reads and then replayed to it, all of them and no more
macro_rules! agrees {
    (|$oracle:ident| $call:expr, $plain:expr $(,)?) => {{
        let plain = $plain;
        assert!(plain.is_ok());
        let (hinted, tape) = record_hints(|$oracle| $call);
        assert!(!tape.is_empty());
        assert_eq!(hinted, plain);

        let (hinted, packed) = record_hints_packed(|$oracle| $call);
        assert_eq!(hinted, plain);
        // fewer advice words than response words: at most one for a word, at least one for two
        assert!(packed.len() < tape.len() && 2 * packed.len() >= tape.len());
        const NEXT_ADVICE: u64 = 0x5eed_5eed_5eed_5eed;
        let mut guest = PackedWordChannelOracle::<_, HintError>::new(Tape(
            packed.into_iter().chain([NEXT_ADVICE]).collect(),
        ));
        let replayed = {
            let $oracle = &mut guest;
            $call
        };
        assert_eq!(replayed, plain);
        assert_eq!(guest.channel().0, [NEXT_ADVICE]);
    }};
}

/// The advice tape of a packed guest: queries are not answered
struct Tape(VecDeque<u64>);

impl WordChannel for Tape {
    fn write_word(&mut self, _word: usize) {}

    fn read_word(&mut self) -> usize {
        self.0.pop_front().expect("the advice tape is exhausted") as usize
    }
}

fn bn254_point(k: u64) -> [u8; 64] {
    let point = (bn254::G1Affine::generator() * bn254::Fr::from(k)).into_affine();
    let mut encoded = [0u8; 64];
    encoded[..32].copy_from_slice(&point.x.into_bigint().to_bytes_be());
    encoded[32..].copy_from_slice(&point.y.into_bigint().to_bytes_be());
    encoded
}

fn g1(k: u64) -> [u8; 128] {
    let mut encoded = [0u8; 128];
    let point = (bls12_381::G1Affine::generator() * bls12_381::Fr::from(k)).into_affine();
    serialize_g1_bytes(point, &mut encoded);
    encoded
}

fn g2(k: u64) -> [u8; 256] {
    let mut encoded = [0u8; 256];
    let point = (bls12_381::G2Affine::generator() * bls12_381::Fr::from(k)).into_affine();
    serialize_g2_bytes(point, &mut encoded);
    encoded
}

#[test]
fn bn254_endpoints_with_hints_match() {
    let points = [bn254_point(1), bn254_point(2)];
    agrees!(
        |oracle| bn254_g1_add(&points, Some(oracle)),
        bn254_g1_add(&points, None::<&mut NoHints>)
    );
    let point = bn254_point(3);
    let (x, y) = (
        point[..32].try_into().unwrap(),
        point[32..].try_into().unwrap(),
    );
    let scalar = [0x5a; 32];
    agrees!(
        |oracle| bn254_g1_mul(x, y, &scalar, Some(oracle)),
        bn254_g1_mul(x, y, &scalar, None::<&mut NoHints>)
    );
}

#[test]
fn bls12_381_endpoints_with_hints_match() {
    let (a, b) = (g1(1), g1(2));
    agrees!(
        |oracle| bls12_381_g1_add(&a, &b, Some(oracle)),
        bls12_381_g1_add(&a, &b, None::<&mut NoHints>)
    );
    let (a, b) = (g2(1), g2(2));
    agrees!(
        |oracle| bls12_381_g2_add(&a, &b, Some(oracle)),
        bls12_381_g2_add(&a, &b, None::<&mut NoHints>)
    );

    let mut fp = [0u8; 64];
    serialize_fq_bytes(bls12_381::Fq::from(7u64), &mut fp);
    agrees!(
        |oracle| bls12_381_map_fp_to_g1(&fp, Some(oracle)),
        bls12_381_map_fp_to_g1(&fp, None::<&mut NoHints>)
    );
    let mut fp2 = [0u8; 128];
    let value = bls12_381::Fq2::new(bls12_381::Fq::from(7u64), bls12_381::Fq::from(11u64));
    serialize_fq2_bytes(value, &mut fp2);
    agrees!(
        |oracle| bls12_381_map_fp2_to_g2(&fp2, Some(oracle)),
        bls12_381_map_fp2_to_g2(&fp2, None::<&mut NoHints>)
    );
}

#[cfg(feature = "secp256k1-static-context")]
#[test]
fn ecrecover_with_hints_matches() {
    use airbender_crypto::precompiles::secp256k1_ecrecover;
    use airbender_crypto::secp256k1::k256::ecdsa::SigningKey;

    let digest = [0x25; 32];
    let key = SigningKey::from_bytes(&[1; 32].into()).unwrap();
    let (signature, recovery_id) = key.sign_prehash_recoverable(&digest).unwrap();
    let bytes = signature.to_bytes();
    let r: [u8; 32] = bytes[..32].try_into().unwrap();
    let s: [u8; 32] = bytes[32..].try_into().unwrap();
    let odd = recovery_id.is_y_odd();
    let plain = secp256k1_ecrecover(&digest, &r, &s, odd, None::<&mut NoHints>).map(|key| key.0);
    let public_key = key.verifying_key().to_encoded_point(false);
    assert_eq!(plain.unwrap()[..], public_key.as_bytes()[1..]);
    agrees!(
        |oracle| secp256k1_ecrecover(&digest, &r, &s, odd, Some(oracle)).map(|key| key.0),
        plain
    );
}

/// The EIP-197 encoding of a pair (the imaginary parts of the G2 coordinates first)
fn bn254_pair(p: bn254::G1Affine, q: bn254::G2Affine) -> Vec<u8> {
    [p.x, p.y, q.x.c1, q.x.c0, q.y.c1, q.y.c0]
        .iter()
        .flat_map(|element| element.into_bigint().to_bytes_be())
        .collect()
}

#[test]
fn bn254_pairing_with_hints_matches() {
    let g1 = |k: u64| (bn254::G1Affine::generator() * bn254::Fr::from(k)).into_affine();
    let g2 = |k: u64| (bn254::G2Affine::generator() * bn254::Fr::from(k)).into_affine();
    // the identity (the residue witness) and not the identity (the exact final exponentiation)
    for (pairs, expected) in [
        (vec![(g1(6), g2(1)), (-g1(2), g2(3))], true),
        (vec![(g1(6), g2(1))], false),
    ] {
        let src: Vec<u8> = pairs.iter().flat_map(|&(p, q)| bn254_pair(p, q)).collect();
        let n = pairs.len();
        let plain = bn254_pairing_check(n, &src, None::<&mut NoHints>);
        assert_eq!(plain, Ok(expected));
        agrees!(|oracle| bn254_pairing_check(n, &src, Some(oracle)), plain);
    }
}

#[test]
fn bls12_381_msm_and_pairing_with_hints_match() {
    // the affine chain of one pair, and the buckets of four
    for n in [1u64, 4] {
        let input: Vec<u8> = (1..=n)
            .flat_map(|k| [g1(k).as_slice(), &[0xa5; 32]].concat())
            .collect();
        let input = input.as_chunks::<160>().0;
        agrees!(
            |oracle| bls12_381_g1_msm(input.iter().copied(), Some(oracle)),
            bls12_381_g1_msm(input.iter().copied(), None::<&mut NoHints>)
        );
    }
    let input = [g2(3).as_slice(), &[0xa5; 32]].concat();
    let input = input.as_chunks::<288>().0;
    agrees!(
        |oracle| bls12_381_g2_msm(input.iter().copied(), Some(oracle)),
        bls12_381_g2_msm(input.iter().copied(), None::<&mut NoHints>)
    );

    let mut negated = [0u8; 128];
    serialize_g1_bytes(-bls12_381::G1Affine::generator(), &mut negated);
    for (input, expected) in [
        ([g1(1).as_slice(), &g2(1), &negated, &g2(1)].concat(), true),
        ([g1(1).as_slice(), &g2(1)].concat(), false),
    ] {
        let input = input.as_chunks::<384>().0;
        let plain = bls12_381_pairing_check(input.iter().copied(), None::<&mut NoHints>);
        assert_eq!(plain, Ok(expected));
        agrees!(
            |oracle| bls12_381_pairing_check(input.iter().copied(), Some(oracle)),
            plain
        );
    }
}

#[test]
fn kzg_with_hints_matches() {
    // ethereum/c-kzg-4844 a751e2d92abcd63b01d1400789789f5ea289a8b0,
    // tests/verify_kzg_proof/kzg-mainnet/verify_kzg_proof_case_{correct,incorrect}_proof_2_3
    let commitment = hex!("a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06");
    let z = hex!("5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62");
    let y = hex!("5ee1e9a4a06a02ca6ea14b0ca73415a8ba0fba888f18dde56df499b480d4b9e0");
    for (proof, expected) in [
        (hex!("a1fcd37a924af9ec04143b44853c26f6b0738f6e15a3e0755057e7d5460406c7e148adb0e2d608982140d0ae42fe0b3b"), true),
        (hex!("b3477fc9a5bfab5fdb5523251818ee5a6d52613c59502a3d2df58217f4e366cd9ef37dee55bf2c705a2b08e7808b6fa0"), false),
    ] {
        let plain = kzg_verify_proof(&commitment, &proof, &z, &y, None::<&mut NoHints>);
        assert_eq!(plain, Ok(expected));
        agrees!(|oracle| kzg_verify_proof(&commitment, &proof, &z, &y, Some(oracle)), plain);
    }
}

/// ModExp with a modulus of one 256-bit digit (the wide quotients) and longer ones (the
/// reductions, whose quotients and remainders also have odd numbers of words)
#[test]
fn modexp_with_hints_matches() {
    use airbender_crypto::modexp::modexp;

    // the significant bytes: either path may pad its result with leading zeroes
    fn significant(bytes: &[u8]) -> Result<Vec<u8>, ()> {
        let zeroes = bytes.iter().take_while(|byte| **byte == 0).count();
        Ok(bytes[zeroes..].to_vec())
    }
    let bytes = |seed: u8, len: usize| -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(0x9d).wrapping_add(seed) | 1)
            .collect()
    };
    for (base_len, exp_len, modulus_len) in [(32, 3, 32), (20, 32, 31), (64, 5, 64), (100, 3, 99)] {
        let base = bytes(0x11, base_len);
        let exp = bytes(0x35, exp_len);
        let modulus = bytes(0x57, modulus_len);
        agrees!(
            |oracle| significant(&modexp(&base, &exp, &modulus, Some(oracle))),
            significant(&modexp(&base, &exp, &modulus, None::<&mut NoHints>)),
        );
    }
}
