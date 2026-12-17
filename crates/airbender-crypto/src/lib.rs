#![doc = include_str!("../README.md")]
#![cfg_attr(not(test), no_std)]
#![allow(static_mut_refs)]
#![allow(clippy::uninit_assumed_init)]
#![allow(clippy::new_without_default)]
// `ECMultContext::new_in` and the allocating precompile endpoints need it, behind `alloc` (or
// `cfg(test)`). Declaring it unconditionally trips `unused_features` on builds without them.
#![cfg_attr(any(feature = "alloc", test), feature(allocator_api))]
// The crate is `no_std`, so `context.rs`'s `use alloc::boxed::Box` needs the
// crate linked explicitly. Without this, `--features alloc` does not build at all.
// Tests use `alloc` too (the oracle side of `hints`).
// The emulation of the bigint delegation (off `riscv32`) keeps its scratch space per thread
// (`std::thread_local!`): a host process computes on several threads, the guest on one. The
// `std` feature links `std` too, for `hints` to tell that a panic is unwinding, and so does
// the oracle side (`oracle_implementations`, a host's), which keeps the trace of a checked
// Miller loop per thread between the loop's two queries.
#[cfg(any(feature = "alloc", test))]
extern crate alloc;
#[cfg(all(
    any(
        feature = "std",
        feature = "oracle_implementations",
        emulated_bigint_delegation
    ),
    not(test)
))]
extern crate std;

// The blake2s delegation is implemented by Airbender's `blake2s_u32` for the 32-bit RISC-V
// machine, and nothing here emulates it: the feature selects it for that machine only.
#[cfg(all(blake_delegation, not(target_arch = "riscv32")))]
compile_error!(
    "the `blake_delegation` feature is the blake2s delegation of the 32-bit RISC-V machine and \
     is not emulated: it builds for `riscv32` only (`proving` enables it; on another target \
     select `bigint_delegation` and `keccak_delegation`, which are emulated there)"
);
#[cfg(all(emulated_bigint_delegation, target_os = "none"))]
compile_error!(
    "the emulation of the bigint delegation keeps its scratch space per thread and needs `std`: \
     off `riscv32`, `bigint_delegation` builds for targets with an operating system only"
);

// The features of the RV64 machine of Earthbender: for `riscv64` only (`build.rs` sets their cfgs
// for that target alone, so the checks are on the features), and for a build that takes no
// delegation of the Airbender machine.
#[cfg(all(feature = "earthbender_guest", not(target_arch = "riscv64")))]
compile_error!(
    "the `earthbender_guest` feature selects the paths of a guest of the RV64 machine of \
     Earthbender: it builds for `riscv64` only"
);
#[cfg(all(feature = "earthbender_carry_ops", not(target_arch = "riscv64")))]
compile_error!(
    "the `earthbender_carry_ops` feature selects the carry-flag instructions of the RV64 machine \
     of Earthbender, which are not emulated: it builds for `riscv64` only"
);
#[cfg(all(feature = "randomized_field_arithmetic", not(fp_lazy_reduction)))]
compile_error!(
    "`randomized_field_arithmetic` is for 64-bit targets without `bigint_delegation`: the checks are on the Montgomery limbs of arkworks' fields"
);

#[cfg(all(feature = "earthbender_keccak_delegation", not(target_arch = "riscv64")))]
compile_error!(
    "the `earthbender_keccak_delegation` feature selects the Keccak-256 of the RV64 machine of \
     Earthbender, which is not emulated: it builds for `riscv64` only"
);
#[cfg(all(
    feature = "earthbender_guest",
    any(bigint_delegation, keccak_delegation, blake_delegation)
))]
compile_error!(
    "`earthbender_guest` and `earthbender_keccak_delegation` select the RV64 machine of Earthbender, \
     which has none of the delegations of the Airbender machine: do not combine them with \
     `bigint_delegation`, `keccak_delegation`, `blake_delegation` or `proving`"
);

// Compile-time checks of the memory layout of the extension field towers and of the affine points,
// which are not `repr(C)`: oracles read these values where they are in the memory of the RISC-V
// guest. The components of an extension field element are back to back, `c0` first, without
// padding, recursively, and an affine point is `x`, then `y`, then the flag of the point at
// infinity.
macro_rules! assert_tower_layout {
    ($fq:ty, $fq2:ty, $fq6:ty, $fq12:ty) => {
        const _: () = {
            use core::mem::{offset_of, size_of};
            assert!(offset_of!($fq2, c0) == 0 && offset_of!($fq2, c1) == size_of::<$fq>());
            assert!(size_of::<$fq2>() == 2 * size_of::<$fq>());
            assert!(offset_of!($fq6, c0) == 0 && offset_of!($fq6, c1) == size_of::<$fq2>());
            assert!(offset_of!($fq6, c2) == 2 * size_of::<$fq2>());
            assert!(size_of::<$fq6>() == 3 * size_of::<$fq2>());
            assert!(offset_of!($fq12, c0) == 0 && offset_of!($fq12, c1) == size_of::<$fq6>());
            assert!(size_of::<$fq12>() == 2 * size_of::<$fq6>());
        };
    };
}

macro_rules! assert_affine_layout {
    ($point:ty, $coordinate:ty) => {
        const _: () = {
            use core::mem::{offset_of, size_of};
            assert!(offset_of!($point, x) == 0);
            assert!(offset_of!($point, y) == size_of::<$coordinate>());
            assert!(offset_of!($point, infinity) == 2 * size_of::<$coordinate>());
        };
    };
}
pub mod affine_glv;
// The fields of the bigint delegation, for the builds that select it (see `build.rs`) and for
// the tests, which compare them with the software ones.
#[allow(clippy::all)]
#[allow(unused_imports)]
#[cfg(any(bigint_delegation, feature = "testing", test))]
pub mod ark_ff_delegation;
// The bigint delegation: the operation itself on `riscv32` with `bigint_delegation`, and its
// software model in every other build, behind `bigint_op_delegation_raw`.
#[allow(clippy::all)]
#[allow(unused_imports, dead_code)]
mod bigint_delegation;
pub mod blake2f;
#[allow(unexpected_cfgs)]
pub mod blake2s;
// Used by the precompiles and ModExp on RV32 only
#[cfg(any(target_arch = "riscv32", test))]
mod byte_order;
// The same for the 64-bit words of an RV64 guest, with the byte reversal of the Earthbender machine
pub mod byte_order64;
pub mod bytes32;
#[cfg(test)]
mod delegation_counts;
pub(crate) mod extension_tower;
#[cfg(any(target_pointer_width = "64", test))]
pub mod field_inverse;
pub mod hinted_ops;
pub mod hints;
pub(crate) mod jacobian;
#[cfg(any(fp_lazy_reduction, test))]
mod lazy_fp;
// the chains of the fields of 64-bit targets, and of the `U256` of modexp wherever it is not
// the delegated one
#[cfg(any(not(bigint_delegation), test))]
pub mod limb_carry;
pub mod modexp;
pub mod oracle_common;
pub mod precompiles;
#[cfg(all(fp_lazy_reduction, any(feature = "randomized_field_arithmetic", test)))]
pub mod randomized_field_arithmetic;
pub mod scratch;
pub use self::bytes32::Bytes32;
#[allow(clippy::all)]
pub mod bls12_381;
#[allow(clippy::all)]
pub mod bn254;
mod glv_decomposition;
pub mod ripemd160;
pub mod secp256k1;
pub mod secp256r1;
pub mod sha256;
pub mod sha3;

#[cfg(bigint_delegation)]
pub use self::ark_ff_delegation::{BigInt, BigInteger};

#[cfg(not(bigint_delegation))]
pub use self::ark_ff::{BigInt, BigInteger};

#[cfg(bigint_delegation)]
pub use crate::ark_ff_delegation::Fp;

#[cfg(not(bigint_delegation))]
pub use ark_ff::Fp;

mod raw_delegation_interface;

pub use blake2 as blake2_ext;

pub use ark_ec;
pub use ark_ff;
pub use ark_serialize;

pub use self::raw_delegation_interface::{
    bigint_op_delegation_raw, bigint_op_delegation_with_carry_bit_raw,
};

// TODO: Keep this compatibility shim while external call sites migrate away from
// explicit initialization requirements.
pub fn init_lib() {}

/// The operations of the bigint delegation
#[derive(Clone, Copy)]
pub enum BigIntOps {
    Add = 0,
    Sub = 1,
    SubAndNegate = 2,
    MulLow = 3,
    MulHigh = 4,
    Eq = 5,
    MemCpy = 7,
}

pub trait MiniDigest: Sized {
    type HashOutput;

    fn new() -> Self;
    fn digest(input: impl AsRef<[u8]>) -> Self::HashOutput;
    fn update(&mut self, input: impl AsRef<[u8]>);
    fn finalize(self) -> Self::HashOutput;
    fn finalize_reset(&mut self) -> Self::HashOutput;

    // Allow to reorder and avoid copying in finalize - output - reset operations sequence if hasher supports
    // such case due to it's internal structure
    #[inline(always)]
    fn finalize_reset_with_closure<FN: FnOnce(&Self::HashOutput)>(&mut self, closure: FN) {
        let t = self.finalize_reset();
        (closure)(&t);
    }
}

///
/// Parse the byte array as a BE 32-byte BigInt.
/// If length is less than 32 bytes, it will be left-padded (most significant bytes) with zeroes.
///
pub fn parse_u256_be<const N: usize>(input: &[u8; N]) -> BigInt<4> {
    assert!(N <= 32);
    // Arkworks has strange format for integer serialization, so we do manually
    let mut repr = [0u64; 4];
    let mut repr_index = 0usize;
    let mut offset = input.len();
    while offset >= 8 {
        offset -= 8;
        repr[repr_index] = u64::from_be_bytes(input[offset..offset + 8].try_into().unwrap());
        repr_index += 1;
    }
    if offset != 0 {
        let mut buff = [0u8; 8];
        buff[8 - offset..].copy_from_slice(&input[..offset]);
        repr[repr_index] = u64::from_be_bytes(buff);
    }
    BigInt::new(repr)
}

#[cfg(test)]
mod signature_tests;
