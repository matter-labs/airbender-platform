// Keccak-256 is the sponge of the keccak delegation where `keccak_delegation` selects it, on
// every target, and the sponge of the RV64 Earthbender guest where `earthbender_keccak_delegation`
// selects it (`riscv64` only; the two exclude each other). Without either the implementation
// is the software one of the target: `delegated` over the software model of the permutation
// on `riscv32`, and the `sha3` crate elsewhere.
#[cfg(not(any(
    keccak_delegation,
    earthbender_keccak_delegation,
    target_arch = "riscv32"
)))]
mod naive;
#[cfg(not(any(
    keccak_delegation,
    earthbender_keccak_delegation,
    target_arch = "riscv32"
)))]
pub use self::naive::Keccak256;

// The core in the layout of the keccak delegation. The permutation is the delegation on
// `riscv32` with `keccak_delegation`, and its software model in every other build (the C
// bindings expose the core natively).
pub mod delegated;

#[cfg(any(keccak_delegation, target_arch = "riscv32"))]
pub use self::delegated::Keccak256;

// The RV64 Earthbender guest: a sponge around a Keccak-f[1600] in RV64 assembly. The sponge alone
// also builds for the host tests, over a software permutation.
#[cfg(any(earthbender_keccak_delegation, test))]
mod rv64;
// (`keccak_delegation` with it is a compile error of `lib.rs`: the only one of that build)
#[cfg(all(earthbender_keccak_delegation, not(keccak_delegation)))]
pub use self::rv64::Keccak256;
#[cfg(earthbender_keccak_delegation)]
pub use self::rv64::{
    keccak_f1600, keccak_f1600_complemented, Assembly, Keccak256Core, KeccakF1600,
    COMPLEMENTED_LANES,
};

// TODO: Add a platform-native guest integration harness for delegated Keccak tests.
