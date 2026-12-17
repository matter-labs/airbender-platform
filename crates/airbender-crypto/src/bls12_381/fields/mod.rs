// #[cfg(any(all(target_arch = "riscv32", bigint_delegation), test))]
// pub mod fq;
// #[cfg(any(all(target_arch = "riscv32", bigint_delegation), test))]
// pub use self::fq::{init, Fq};

#[cfg(bigint_delegation)]
pub mod fq;
#[cfg(bigint_delegation)]
pub use self::fq::Fq;

#[cfg(all(not(bigint_delegation), any(earthbender_carry_ops, all(test, fp_lazy_reduction))))]
mod fq64;

#[cfg(earthbender_carry_ops)]
pub use fq64::Fq;

#[cfg(not(any(bigint_delegation, earthbender_carry_ops)))]
pub use ark_bls12_381::Fq;

#[cfg(not(bigint_delegation))]
pub use ark_bls12_381::Fr;

#[cfg(bigint_delegation)]
pub mod fr;
#[cfg(bigint_delegation)]
pub use self::fr::Fr;

pub mod fq2;
pub use self::fq2::*;

pub mod fq6;
pub use self::fq6::*;

pub mod fq12;
pub use self::fq12::*;

assert_tower_layout!(Fq, Fq2, Fq6, Fq12);
