# airbender-crypto [![Build status](https://github.com/matter-labs/airbender-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/matter-labs/airbender-platform/actions/workflows/ci.yml) [![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](https://github.com/matter-labs/airbender-platform#license) ![rust nightly required](https://img.shields.io/badge/rust-nightly-blue.svg?label=Required%20Rust) ![host and guest](https://img.shields.io/badge/runtime-host%20%2B%20guest-green.svg)

**Documentation:** [API docs](https://matter-labs.github.io/airbender-platform/api/airbender_crypto/) | [Crypto guide](https://matter-labs.github.io/airbender-platform/latest/04-crypto-on-guest-and-host.html)

> [!WARNING]
> airbender-platform project is under active development and is in alpha state. Use at your own risk.

> [!NOTE]
> **Support crate.** For guest programs, enable the `crypto` feature on [`airbender-sdk`](https://matter-labs.github.io/airbender-platform/api/airbender_sdk/) to access crypto through `airbender::crypto`. For host programs, this crate can be used directly.

`airbender-crypto` provides shared crypto primitives for Airbender host and guest programs. The same Rust API can be used on both sides, while guest builds can opt into delegated backends for proving-oriented workloads.

## What It Provides

- Hashing modules such as `sha256`, `sha3`, `ripemd160`, and `blake2s`.
- Curve and field modules including `secp256k1`, `secp256r1`, `bn254`, and `bls12_381`.
- Re-exports of supporting crates such as `k256`, `p256`, and arkworks types used by the Airbender integrations.
- Hints: values a prover supplies through an oracle and the guest checks (`hints`), the crypto halves of the EVM precompiles that use them (`precompiles`), and ModExp (`modexp`). See [Hints and precompiles](#hints-and-precompiles).

## Features

- `proving`: the set of the `riscv32` Airbender guest: the three delegations below, `hinted_operations` and `secp256k1-static-context`. It builds for `riscv32` only, as `blake_delegation` does.
- `bigint_delegation`, `keccak_delegation`, `blake_delegation`: the delegations of the Airbender machine, each selected by its feature on every target. On `riscv32` a selected delegation is the real one; on any other target it is emulated in software, so the RV32 code runs natively.
  - `bigint_delegation`: the bigint delegation does the field arithmetic, and the fields have its representations. Usable without `proving` and with or without `hinted_operations`. Its emulation keeps a scratch space per thread and needs `std`.
  - `keccak_delegation`: Keccak-256 is the sponge of the keccak delegation (`sha3::delegated`).
  - `blake_delegation`: Blake2s-256 and the Merkle path hasher are the delegation of the round function, which Airbender's `blake2s_u32` implements. It is not emulated: the feature is a compile error off `riscv32`.
- `hinted_operations`: the hinted paths of the primitives, which take oracle witnesses (`hints`). Independent of `bigint_delegation`: the answers are read in the representation of the fields of the build.
- `oracle_implementations`: the oracle side on a native host, which computes the witnesses (`*/oracle_implementations`, `oracle_common`) and records the hint tape; it allocates. It reads the querier's memory through Airbender's `QuerierMemory` (`riscv_transpiler::oracle`), so it depends on the simulator crate: host builds only.
- `oracle_processor`: `hints::CryptoHints`, the oracle side as an `OracleQueryProcessor` of Airbender's `QueryDispatcher`.
- `earthbender_guest`, `earthbender_keccak_delegation`: the RV64 machine of Earthbender. Both build for `riscv64` only and never together with a delegation of the Airbender machine: a compile error otherwise. Neither is emulated on another target.
  - `earthbender_guest`: the build is a guest of that machine (RV64I that multiplies with `MUL` and `MULHU` only, one thread, no interrupts) and takes the paths written for it where they differ from those of a 64-bit host: the secp256k1 base field inverts by exponentiation, as the safegcd needs signed double-width products.
  - `earthbender_keccak_delegation`: Keccak-256 is the sponge of the RV64 Earthbender guest (`sha3::rv64`), around a Keccak-f[1600] in RV64 assembly today; the keccak delegation of that machine goes here once it has one. It enables `earthbender_guest`: the assembly holds lanes in `gp` and `tp`, which only a machine without interrupts and threads allows.
- No target is taken for a guest by its architecture. Without the Earthbender features `riscv64` is a 64-bit target like any other: it builds the 64-bit software arithmetic, hashes with the `sha3` crate and reads hints in the native representation (`hints::HintTarget::Native`) unless a feature selects a delegation of the Airbender machine, which is emulated there as on a host. The sources test `cfg(bigint_delegation)`, `cfg(keccak_delegation)`, `cfg(blake_delegation)`, `cfg(earthbender_guest)` and `cfg(earthbender_keccak_delegation)` (see `build.rs`), never the features, except for the compile errors of `lib.rs`.
- `alloc`: `ECMultContext::new_in` and `TryExtend` for `Vec`; no endpoint allocates.
- Default features keep host usage available and enable the secp256k1 static context and the hinted operations.

## Usage

```toml
[dependencies]
airbender-crypto = { git = "https://github.com/matter-labs/airbender-platform", branch = "main" }
```

Use `features = ["proving"]` for `riscv32` guest builds, or enable the `crypto` feature on `airbender-sdk` if you want the same API through the SDK re-export.

## Hints and precompiles

A hint is a value the prover supplies through an oracle and the guest checks before use: an
inverse by one multiplication, a square root by one squaring, a pairing residue witness by its
equation. A wrong answer fails the computation or is ignored (unused bn254 G2 slope words); it
never changes a result.

Every endpoint (the `precompiles` functions and `modexp::modexp`) takes `Option<&mut O>` with
`O: MemoryOracle` (from `airbender-oracle`, whose `Error` type is the oracle's). `Some(oracle)` runs
the hinted path, which asks the same queries as zksync-os (in the same order, except that the bn254
pairing check asks its residue witness before the hints of the pairs, which it then takes a chunk
of pairs at a time); `None::<&mut NoHints>` runs the plain path. Both give the same result (for
`modexp`, after `modexp::write_modexp_output` pads it). The hinted paths need `hinted_operations`;
without it the endpoints panic when given an oracle. `precompiles` covers ecrecover, bn254
(EIP-196/197), BLS12-381 (EIP-2537) and KZG point evaluation (EIP-4844); `airbender-crypto-c`
exposes them to C. Nothing allocates: ModExp's operands are bounded by EIP-7823, and the pairing
checks and the MSMs parse their pairs into stack buffers (`scratch`) sized by the most pairs a
transaction can pay for under the gas cap of EIP-7825 (`precompiles::MAX_TX_GAS` and the
`MAX_*_PAIRS` constants); more pairs fail before anything is parsed.

The oracle side of every hint lives in the `oracle_implementations` module of its primitive
(`secp256k1`, `bn254`, `bls12_381`, `modexp`), behind the `oracle_implementations` feature; what
they share (the residue witnesses, the operands read from the querier's memory, the recorder) is
in `oracle_common`. The answers are in the representation of the querier's target
(`hints::HintTarget`): a querier in this process, or the RISC-V guest with `bigint_delegation`.

A query is two words written to the non-determinism CSR: the query ID, then the address of a
request in guest memory. The answer is raw `u32` words, one CSR read each, with no framing (a
64-bit guest without the delegation reads them packed, two to an advice word wherever a hint takes
two at once: `airbender_oracle::PackedWordChannelOracle`, recorded by `record_hints_packed`). The
query IDs of the hints are allocated in `airbender_oracle::query_ids`. Field hints use `0x4005_0011`, and their
elements are the raw Montgomery limbs of the guest's delegated fields; the ModExp queries are
described in `src/modexp/README.md`.

ecrecover takes the recovered key from the oracle with a short 4-dimensional decomposition of the
signature (`FieldHintOp::Secp256k1RecoveryWitness`), and checks it with about a fifth fewer group
operations than computing it. A witness that does not check out panics, as any wrong hint does; the
oracle answers "no witness" for a key at infinity, and the key is then computed. The bn254 `G1`
multiplication takes its product the same way (`FieldHintOp::Bn254G1MulWitness`, checked by
`affine_glv::check_mul_witness` with about two thirds of the group operations), and computes it
if the oracle answers "no witness".

Functions that take a divider or a hinted inverse (`*_with_divider`, `into_affine_with_inverse`,
`hinted_ops::to_affine_with_inverse`) assume their points are on the curve. The byte-level
endpoints check this when decoding, and the MSMs and pairing checks also check the subgroup.

### Recording hints

With `oracle_implementations` on a 64-bit host, `record_hints` returns the tape the guest will read:

```text
let (sum, tape) = record_hints(|oracle| bn254_g1_add(&points, Some(oracle)));
assert_eq!(sum, bn254_g1_add(&points, None::<&mut NoHints>));
```

Recorders on different threads are independent, also with the emulated delegation of a host
build with `bigint_delegation`: its scratch space is per thread.

### Testing

Unit and integration tests run on the fields of the build, so each configuration is tested by
building it. The tests of hints, precompiles and ModExp need the oracle side:

```sh
# The twin of a 64-bit guest: 64-bit software fields, hints
cargo test -p airbender-crypto --features oracle_implementations
# The twin of the riscv32 guest: the emulated bigint delegation, hints
cargo test -p airbender-crypto --features oracle_implementations,bigint_delegation
# Without hints, on either arithmetic
cargo test -p airbender-crypto --no-default-features --features forward,secp256k1-static-context
cargo test -p airbender-crypto --no-default-features --features forward,secp256k1-static-context,bigint_delegation
```

`tests/multi_miller.rs` is for the software fields only. Add `keccak_delegation` to run Keccak-256
on the emulated keccak delegation too; `proving` itself does not build on a host.

Debug builds run fewer property-test cases for the hint-heavy endpoints; `--release` runs them all.
The crate depends on no host tooling (simulator, prover): the tests that run a RISC-V guest
live in `airbender-host/tests`. `crypto_blake2s_guest.rs` there needs the program built by
`blake2s/test_program/dump_bin.sh`.

## License

Licensed under either [Apache License, Version 2.0](https://github.com/matter-labs/airbender-platform/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/matter-labs/airbender-platform/blob/main/LICENSE-MIT) at your option.

