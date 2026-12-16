pub mod consts;
pub mod curves;
pub mod eip2537;
pub mod fields;

pub use self::curves::{g1, g2, G1Affine, G1Projective, G2Affine, G2Projective};
pub use self::fields::{Fq, Fq12, Fq2, Fq6, Fr};

pub(crate) use self::curves::util;

use crate::ark_ec::pairing::Pairing;
use crate::ark_ec::AffineRepr;
use crate::ark_ff::{Field, PrimeField};
use consts::{G2_BY_TAU_POINT, PREPARED_G2_GENERATOR};

#[inline(always)]
pub fn verify_kzg_proof(
    commitment: G1Affine,
    proof: G1Affine,
    z: <Fr as PrimeField>::BigInt,
    y: <Fr as PrimeField>::BigInt,
) -> bool {
    // e(y - P, G₂) * e(proof, X - z) == 1
    let mut y_minus_p = G1Affine::generator().mul_bigint(&y);
    y_minus_p -= &commitment;

    let mut g2_el: G2Projective = G2_BY_TAU_POINT.into();
    let z_in_g2 = G2Affine::generator().mul_bigint(&z);
    g2_el -= z_in_g2;

    use crate::ark_ec::CurveGroup;
    let y_minus_p_prepared: G1Affine = y_minus_p.into_affine();
    let g2_el: <curves::Bls12_381 as Pairing>::G2Prepared = g2_el.into_affine().into();

    let gt_el = curves::Bls12_381::multi_pairing(
        [y_minus_p_prepared, proof],
        [PREPARED_G2_GENERATOR.clone(), g2_el],
    );
    gt_el.0 == <curves::Bls12_381 as Pairing>::TargetField::ONE
}
#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn verify_blob_residue(
    commitment: G1Affine,
    proof: G1Affine,
    z: <Fr as PrimeField>::BigInt,
    y: <Fr as PrimeField>::BigInt,
    c: Fq12,
) -> bool {
    // Move -z to G1 so both G2 line sequences are fixed by the SRS.
    use crate::ark_ec::CurveGroup;
    let a = joint_opening(y.0, z.0, proof) - commitment;
    curves::Bls12_381::check_residue(a.into_affine(), proof, &PREPARED_TAU, c)
}

#[cfg(target_arch = "riscv64")]
include!("tau.rs");

#[cfg(target_arch = "riscv64")]
fn joint_opening(y: [u64; 4], z: [u64; 4], proof: G1Affine) -> G1Projective {
    use ark_ff::{AdditiveGroup, Zero};
    // HIGH = [2^128]G, BOTH = HIGH + G. The challenge is the low 128 bits of the hash.
    const HIGH: G1Affine = G1Affine::new_unchecked(ark_ff::MontFp!("268943416020825159495388671559352776122902010402914019857025941310685990034083900575525806952217447718432404605311"),ark_ff::MontFp!("3389737193571441006516353042275412973923667762597466252971095411221998250448868026396988429392098450239662070058862"));
    const BOTH: G1Affine = G1Affine::new_unchecked(ark_ff::MontFp!("3073781972169757221129598453875720608716775063000266550503338513662432727495738902864456265823069827074056314600147"),ark_ff::MontFp!("670036241821658608814469513508906394034587503731013486210454945099575214417927641424880380467201724555845171756476"));

    assert_eq!(z[2] | z[3], 0);
    let g = G1Affine::generator();
    let neg = -proof;
    let table = [
        G1Projective::zero(),
        g.into_group(),
        HIGH.into_group(),
        BOTH.into_group(),
        neg.into_group(),
        neg + g,
        neg + HIGH,
        neg + BOTH,
    ];
    let mut acc = G1Projective::zero();
    for i in (0..128).rev() {
        let j = i / 64;
        let bit = |v: u64| (v >> (i % 64)) as usize & 1;
        let digit = bit(y[j]) | bit(y[j + 2]) << 1 | bit(z[j]) << 2;
        acc.double_in_place();
        if digit != 0 {
            acc += &table[digit];
        }
    }
    acc
}
