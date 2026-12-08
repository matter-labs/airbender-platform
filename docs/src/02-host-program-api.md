# Host Program API

The host is where you load your guest program, feed it inputs, and decide whether to just run it or generate a proof. Everything here is normal Rust, no RISC-V, no `no_std`.

## Add Dependency

```toml
[dependencies]
airbender-host = { path = "../../crates/airbender-host" }
```

GPU support is enabled by default. If you only need the dev prover, disable default features:

```toml
[dependencies]
airbender-host = { path = "../../crates/airbender-host", default-features = false }
```

Always use `--release` when building or running host binaries.

## Core Workflow

Load the program, push inputs, run it, then prove and verify. Runners and provers are reusable: build them once, call `run()`/`prove()` as many times as you need.

```rust
use airbender_host::{
    Inputs, Program, Prover, Result, Runner, SecurityLevel, VerificationRequest, Verifier,
};

fn run() -> Result<()> {
    // Load guest artifacts from the dist directory
    let program = Program::load("../guest/dist/app")?;

    // Serialize inputs - order must match guest read() calls
    let mut inputs = Inputs::new();
    inputs.push(&10u32)?;

    // Run the guest
    let runner = program.transpiler_runner().build()?;
    let execution = runner.run(inputs.words())?;
    println!("output x10={}", execution.receipt.output[0]);

    // Prove execution
    let security = SecurityLevel::default();
    let prover = program.dev_prover().with_security(security).build()?;
    let prove_result = prover.prove(inputs.words())?;

    // Verify the proof
    let verifier = program.dev_verifier().build()?;
    let vk = verifier.generate_vk(security)?;
    verifier.verify(
        &prove_result.proof,
        &vk,
        VerificationRequest::dev(inputs.words(), &55u32),
    )?;
    Ok(())
}
```

## Inputs

`Inputs` serializes host data into the `u32` word stream that the guest reads.

**Push order matters.** Guest-side `read::<T>()` calls consume values in the exact order they were pushed. If you push a `u32` then a `Vec<u8>`, the guest must read a `u32` first and a `Vec<u8>` second. A mismatch will cause a decode error on the guest side.

- `push(&value)` - serialize any `serde::Serialize` type via the Airbender codec
- `push_bytes(&bytes)` - push raw bytes using the wire framing protocol
- `words()` - access the underlying `u32` word stream
- `write_hex_file(path)` - write a CLI-compatible hex input file (for use with `--input`)

## Running

`Program::transpiler_runner()` returns a builder for transpiler-based execution:

```rust
let runner = program.transpiler_runner()
    .with_cycles(1_000_000)  // optional cycle limit
    .with_jit()              // optional JIT on x86_64
    .build()?;
let result = runner.run(inputs.words())?;
```

The default cycle limit is high enough for most programs. JIT is faster but disables cycle marker collection.

## Proving

Three prover backends are available:

```rust
// Dev - no real cryptography, for local testing
let prover = program.dev_prover()
    .with_security(SecurityLevel::default())
    .build()?;

// GPU - full proving, requires NVIDIA GPU with 32GB+ VRAM
let prover = program.gpu_prover()
    .with_level(ProverLevel::RecursionUnified)
    .build()?;

// CPU - mainly for debugging circuits (base layer by default; recursion
// levels are supported but very slow).
let prover = program.cpu_prover()
    .with_worker_threads(8)
    .build()?;
```

Real CPU and GPU provers run the GKR-based `prover_pipeline` from `zksync-airbender`
(`av_gkr_compiler`); only the 100-bit security configuration ships, so
`SecurityLevel::default()` is the single accepted value. All provers share the same
interface: `prover.prove(inputs.words())`. `ProveResult::program_cycles` is the program's
own cycle count at every level; `ProveResult::final_layer_cycles` is the cycle count of the
final proven layer (the program itself for `ProverLevel::Base`, the last recursion verifier
otherwise).

Real provers run the program to its end by default, with no cycle stop. The CPU prover
accepts an explicit stop through `with_cycles(n)`, where `n` is at most `MAX_CYCLES_BOUND`
(`u32::MAX`); larger values are rejected at `build()`. The program must reach its exit point
within the stop: `prove` returns an error, not a proof, when execution stops before it.

## Verification

```rust
// Dev verification
let verifier = program.dev_verifier().build()?;
let vk = verifier.generate_vk(SecurityLevel::default())?;
verifier.verify(&proof, &vk, VerificationRequest::dev(inputs.words(), &expected))?;

// Real verification (GPU-generated proofs)
let verifier = program.real_verifier(ProverLevel::RecursionUnified).build()?;
let vk = verifier.generate_vk(SecurityLevel::default())?;
verifier.verify(&proof, &vk, VerificationRequest::real(&expected))?;
```

Verification can optionally enforce expected public outputs (`x10..x17`) in addition to proof validity. Proofs and verification keys encode their security level and proof level, and verification rejects mismatched artifacts. Verification-key generation takes `SecurityLevel` explicitly so generic dev/real flows do not rely on hidden verifier-side defaults.

A real verification key (`RealVk`) only pins the program (keccak of `app.bin` / `app.text`) and the proof level: the recursion pipeline recomputes the trusted per-layer parameters from the program and the checked-in recursion verifier binaries at verification time, so real verification always needs the program's `dist/` next to the proof (`cargo airbender verify-proof --app-bin ...`).

### Recursion verifier programs (`FSV_DIR`)

Real proving and verification load the recursion verifier programs (`fsv_*.elf`) at runtime. By default they are read from the `zksync-airbender` checkout the binary was built from (`tools/gkr_verifier/full_statement_verifiers` under `~/.cargo/git/checkouts/`). To run a binary on another machine, for example from a Docker image, ship a copy of that checkout's `full_statement_verifiers/ethproofs_soundcalc/` folder with it and set `FSV_DIR` to the directory that contains the copied `ethproofs_soundcalc/`. This is an interim requirement until the programs are embedded in the binary.

## Receipt Output

After execution or proving, the `Receipt` contains the guest's output:

- `receipt.output` - registers `x10..x17` (8 words). This is where `#[airbender::main]` return values and `guest::commit(...)` land.
- `receipt.output_extended` - registers `x10..x25` (16 words, includes recursion-chain fields).

For non-JIT transpiler runs, `ExecutionResult::cycle_markers` contains the captured marker snapshots. JIT runs return `None`.

## Common Mistakes

- **Input order mismatch:** the host pushes values in a different order than the guest reads them. The guest will get a codec decode error.
- **Forgetting `--release`:** host binaries are significantly slower in debug mode. Proving can be orders of magnitude slower.
- **GPU features disabled:** if you installed `airbender-host` with `default-features = false`, GPU prover/verifier methods won't be available. Re-enable with `features = ["gpu-prover"]`.

## Examples

See full host-side usage in:

- [`examples/fibonacci/host`](https://github.com/matter-labs/airbender-platform/tree/main/examples/fibonacci/host)
- [`examples/u256-add/host`](https://github.com/matter-labs/airbender-platform/tree/main/examples/u256-add/host)
- [`examples/std-btreemap/host`](https://github.com/matter-labs/airbender-platform/tree/main/examples/std-btreemap/host)
- [`examples/cycle-markers/host`](https://github.com/matter-labs/airbender-platform/tree/main/examples/cycle-markers/host)
- [`examples/revm-basic/host`](https://github.com/matter-labs/airbender-platform/tree/main/examples/revm-basic/host)
