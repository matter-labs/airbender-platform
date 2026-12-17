//! The cfgs that the sources test for the delegations of the Airbender machine, and for the
//! representations that follow from them.
//!
//! A delegation is selected by its feature alone, on every target. The machine that has the
//! delegations is the 32-bit RISC-V one: on `riscv32` a selected delegation is the real one,
//! and on every other target it is emulated in software with the same representations, which is
//! how a host runs and tests the code of the RV32 guest. No target is taken for a guest by its
//! architecture: `riscv64` is a 64-bit target like any other, with the software arithmetic of
//! one unless a feature selects a delegation, which is emulated there too, or selects the RV64
//! machine of Earthbender (below).
//!
//! - `cfg(bigint_delegation)`: the `bigint_delegation` feature. The bigint delegation does the
//!   field arithmetic, and the fields, scalars and big integers have its representations.
//! - `cfg(emulated_bigint_delegation)`: `cfg(bigint_delegation)` off `riscv32`. The emulation
//!   keeps its scratch space per thread (and links `std` for that): a host process computes on
//!   several threads, the guest on one.
//! - `cfg(keccak_delegation)`: the `keccak_delegation` feature. Keccak-256 is the sponge in the
//!   layout of the keccak delegation (`sha3::delegated`), which permutes the state.
//! - `cfg(emulated_keccak_delegation)`: `cfg(keccak_delegation)` off `riscv32`: the permutation
//!   is the software model of the delegation.
//! - `cfg(blake_delegation)`: the `blake_delegation` feature. Blake2s is the delegation of its
//!   round function, which Airbender's `blake2s_u32` implements. It is not emulated here: the
//!   feature is a compile error off `riscv32` (see `lib.rs`).
//!
//! The RV64 machine of Earthbender has its own features, which are not emulated anywhere:
//!
//! - `cfg(earthbender_guest)`: the `earthbender_guest` feature on `riscv64`. The build is a guest
//!   of that machine and takes the paths written for it.
//! - `cfg(earthbender_keccak_delegation)`: the `earthbender_keccak_delegation` feature on
//!   `riscv64`. Keccak-256 is the sponge of the RV64 Earthbender guest (`sha3::rv64`).
//!
//! - `cfg(earthbender_carry_ops)`: the `earthbender_carry_ops` feature on `riscv64`. The limb
//!   arithmetic of the 64-bit fields takes that machine's carry-flag instructions (`ADDS`,
//!   `ADDC`, `SUBS`, `SUBC`: an add or a subtract with carry is one instruction) and the
//!   routines built on them (`limb_carry`). Without it the same code is portable Rust, on
//!   `riscv64` too.
//!
//! Each of these cfgs implies `riscv64`: this script sets them for that target only, and on any other
//! one the features are a compile error (`lib.rs`, which tests the features themselves for
//! that). They exclude the delegations of the Airbender machine.
//!
//! The `proving` feature is the set of the RV32 guest: the three delegations,
//! `hinted_operations` and `secp256k1-static-context`. With `blake_delegation` in it, it builds
//! for `riscv32` only; a host that runs the code of that guest selects `bigint_delegation` and
//! `keccak_delegation`.
//!
//! Sources never test `feature = "bigint_delegation"`, `feature = "keccak_delegation"` or
//! `feature = "blake_delegation"` directly, and no representation depends on `cfg(test)`: the
//! unit tests run on the fields of the build, so each configuration is tested by building it.
//!
//! The four configurations of the fields of a native build (`hinted_operations` is independent
//! of the delegation; the oracle side that answers the hints is `oracle_implementations`):
//!
//! | Features | Fields | For |
//! | --- | --- | --- |
//! | none | software, 64-bit | forward execution without an oracle |
//! | `hinted_operations` | software, 64-bit | the twin of a 64-bit guest |
//! | `bigint_delegation` | emulated delegation | the RV32 arithmetic without an oracle |
//! | `bigint_delegation`, `hinted_operations` | emulated delegation | the twin of the `riscv32` guest |
//!
//! And the representation of the secp256k1 base field that follows from them:
//!
//! - `cfg(secp256k1_field_4x64)`: four saturated 64-bit limbs (`field_4x64`), on 64-bit targets
//!   without `cfg(bigint_delegation)`.
//! - `cfg(fp_lazy_reduction)`: the products of the bn254 and bls12-381 extension towers reduce
//!   once per coefficient (`lazy_fp`), on the same targets: their base fields are arkworks' `Fp`
//!   there.
//! - `cfg(secp256k1_weak_field)`: an element is any representative below `2^256` and has no
//!   magnitude, so the formulas neither track magnitudes nor normalize: that field or the
//!   delegated one. Without it the field has lazy reduction with magnitudes (`field_10x26`, on
//!   32-bit targets without the delegation).

use std::env;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(bigint_delegation)");
    println!("cargo::rustc-check-cfg=cfg(emulated_bigint_delegation)");
    println!("cargo::rustc-check-cfg=cfg(keccak_delegation)");
    println!("cargo::rustc-check-cfg=cfg(emulated_keccak_delegation)");
    println!("cargo::rustc-check-cfg=cfg(blake_delegation)");
    println!("cargo::rustc-check-cfg=cfg(earthbender_guest)");
    println!("cargo::rustc-check-cfg=cfg(earthbender_keccak_delegation)");
    println!("cargo::rustc-check-cfg=cfg(earthbender_carry_ops)");
    println!("cargo::rustc-check-cfg=cfg(secp256k1_field_4x64)");
    println!("cargo::rustc-check-cfg=cfg(secp256k1_weak_field)");
    println!("cargo::rustc-check-cfg=cfg(fp_lazy_reduction)");

    let feature = |name: &str| env::var_os(format!("CARGO_FEATURE_{name}")).is_some();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets the target architecture");
    // The delegations are operations of the 32-bit RISC-V machine: real there, emulated elsewhere
    let has_delegation = arch == "riscv32";

    let bigint_delegation = feature("BIGINT_DELEGATION");
    if bigint_delegation {
        println!("cargo::rustc-cfg=bigint_delegation");
        if !has_delegation {
            println!("cargo::rustc-cfg=emulated_bigint_delegation");
        }
    }
    if feature("KECCAK_DELEGATION") {
        println!("cargo::rustc-cfg=keccak_delegation");
        if !has_delegation {
            println!("cargo::rustc-cfg=emulated_keccak_delegation");
        }
    }
    if feature("BLAKE_DELEGATION") {
        println!("cargo::rustc-cfg=blake_delegation");
    }
    // The features of the RV64 machine of Earthbender select nothing on another target, where
    // `lib.rs` refuses them
    if arch == "riscv64" {
        if feature("EARTHBENDER_GUEST") {
            println!("cargo::rustc-cfg=earthbender_guest");
        }
        if feature("EARTHBENDER_KECCAK_DELEGATION") {
            println!("cargo::rustc-cfg=earthbender_keccak_delegation");
        }
        if feature("EARTHBENDER_CARRY_OPS") {
            println!("cargo::rustc-cfg=earthbender_carry_ops");
        }
    }
    let pointer_width =
        env::var("CARGO_CFG_TARGET_POINTER_WIDTH").expect("cargo sets the pointer width");
    let field_4x64 = !bigint_delegation && pointer_width == "64";
    if field_4x64 {
        println!("cargo::rustc-cfg=secp256k1_field_4x64");
        println!("cargo::rustc-cfg=fp_lazy_reduction");
    }
    if bigint_delegation || field_4x64 {
        println!("cargo::rustc-cfg=secp256k1_weak_field");
    }
}
