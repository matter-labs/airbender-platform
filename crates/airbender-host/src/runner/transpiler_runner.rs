use super::{resolve_cycles, ExecutionResult, FlamegraphConfig, Runner};
use crate::error::{HostError, Result};
use crate::machine::RamSize;
use crate::machine::{MachineProfile, TranspilerDecoderConfig};
use crate::receipt::Receipt;
use field::baby_bear::base::BabyBearField;
use riscv_transpiler::abstractions::non_determinism::QuasiUARTSource;
use riscv_transpiler::common_constants::{
    rom::ROM_SECOND_WORD_BITS, INITIAL_TIMESTAMP, TIMESTAMP_STEP,
};
use riscv_transpiler::cycle::CycleMarkerHooks;
use riscv_transpiler::ir::DecodingOptions;
use riscv_transpiler::jit::JitRunnerRam;
#[cfg(target_arch = "x86_64")]
use riscv_transpiler::jit::{DefaultContextImpl, JittedCode, MopField};
use riscv_transpiler::vm::{
    DelegationsCounters, FlamegraphConfig as VmFlamegraphConfig, NonDeterminismCSRSource,
    RamWithRomRegion, SimpleTape, State, VmFlamegraphProfiler, VM,
};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Default RAM size (bytes) the transpiler VM is given; matches the prover's
/// default `JitRunnerRam::Medium` configuration.
pub const DEFAULT_RAM_BOUND_BYTES: usize = JitRunnerRam::Medium as u64 as usize;

/// Builder for creating a configured transpiler runner.
pub struct TranspilerRunnerBuilder {
    app_bin_path: PathBuf,
    cycles: Option<usize>,
    text_path: Option<PathBuf>,
    flamegraph: Option<FlamegraphConfig>,
    decoder: TranspilerDecoderConfig,
    use_jit: bool,
    ram_bound: usize,
}

impl TranspilerRunnerBuilder {
    pub fn new(app_bin_path: impl AsRef<Path>) -> Self {
        Self {
            app_bin_path: app_bin_path.as_ref().to_path_buf(),
            cycles: None,
            text_path: None,
            flamegraph: None,
            decoder: TranspilerDecoderConfig::default(),
            use_jit: false,
            ram_bound: DEFAULT_RAM_BOUND_BYTES,
        }
    }

    /// Size of the RAM image the machine runs with. Defaults to 1 GiB.
    pub fn with_ram_size(mut self, ram_size: RamSize) -> Self {
        self.ram_bound = ram_size.to_jit().ram_size();
        self
    }

    pub fn with_cycles(mut self, cycles: usize) -> Self {
        self.cycles = Some(cycles);
        self
    }

    pub fn maybe_cycles(self, cycles: Option<usize>) -> Self {
        match cycles {
            Some(v) => self.with_cycles(v),
            None => self,
        }
    }

    pub fn with_text_path(mut self, text_path: impl AsRef<Path>) -> Self {
        self.text_path = Some(text_path.as_ref().to_path_buf());
        self
    }

    pub fn maybe_text_path(self, text_path: Option<impl AsRef<Path>>) -> Self {
        match text_path {
            Some(v) => self.with_text_path(v),
            None => self,
        }
    }

    pub fn with_flamegraph(mut self, flamegraph: FlamegraphConfig) -> Self {
        self.flamegraph = Some(flamegraph);
        self
    }

    /// Total RAM (in bytes, power of two) available to the program. Defaults to
    /// 1 GiB. The JIT path rounds the value up to the nearest supported
    /// configuration (32 MiB, 128 MiB, 1 GiB or 4 GiB).
    pub fn with_ram_bound(mut self, ram_bound: usize) -> Self {
        self.ram_bound = ram_bound;
        self
    }

    /// Selects one of the platform-supported machine profiles for bytecode preprocessing.
    ///
    /// The default is [`MachineProfile::FullUnsigned`], which preserves the historical
    /// `airbender-host` transpiler behavior. Non-default profiles currently require
    /// interpreter execution; combining them with [`Self::with_jit`] returns an error.
    pub fn with_machine_profile(mut self, profile: MachineProfile) -> Self {
        self.decoder = TranspilerDecoderConfig::from_profile(profile);
        self
    }

    /// Selects a raw upstream decoder configuration.
    ///
    /// This method intentionally exposes `riscv_transpiler` internals and is not
    /// covered by Airbender Platform's stability guarantees. It is intended for
    /// advanced users who already accept that upstream Airbender APIs can change
    /// without a platform-level compatibility layer. Raw decoders currently require
    /// interpreter execution; combining them with [`Self::with_jit`] returns an error.
    /// If the decoder emits instructions that the host runner does not implement,
    /// execution may panic instead of returning a structured error.
    ///
    /// `name` is used only for diagnostics, so callers should pass a short domain
    /// name that will make sense in error messages.
    pub fn with_unstable_raw_decoder<D>(mut self, name: &'static str) -> Self
    where
        D: DecodingOptions,
    {
        self.decoder = TranspilerDecoderConfig::unstable_raw::<D>(name);
        self
    }

    pub fn with_jit(mut self) -> Self {
        self.use_jit = true;
        self
    }

    pub fn build(self) -> Result<TranspilerRunner> {
        // Airbender's standalone JIT entry point accepts raw bytecode and is currently
        // tailored for the full unsigned configuration. Enabling JIT for other profiles
        // requires profile-aware support in Airbender itself so execution cannot bypass
        // the decoder semantics that the interpreter path applies here.
        if self.use_jit && self.decoder.stable_profile != Some(MachineProfile::FullUnsigned) {
            return Err(HostError::Transpiler(format!(
                "JIT execution is currently available only for the full unsigned machine profile; configured decoder is {}",
                self.decoder.name()
            )));
        }

        if self.use_jit && cfg!(not(target_arch = "x86_64")) {
            return Err(HostError::Transpiler(
                "JIT execution is only available on x86_64 targets".to_string(),
            ));
        }

        if !self.ram_bound.is_power_of_two() {
            return Err(HostError::Transpiler(format!(
                "ram bound must be a power of two, got {}",
                self.ram_bound
            )));
        }

        let app_bin_path = resolve_app_bin_path(&self.app_bin_path)?;
        let app_text_path = self
            .text_path
            .as_deref()
            .map(resolve_text_path)
            .unwrap_or_else(|| resolve_text_path(&derive_text_path(&app_bin_path)))?;
        let cycles = resolve_cycles(self.cycles)?;

        Ok(TranspilerRunner {
            app_bin_path,
            app_text_path,
            cycles,
            flamegraph: self.flamegraph,
            decoder: self.decoder,
            use_jit: self.use_jit,
            ram_bound: self.ram_bound,
        })
    }
}

/// Transpiler based execution runner.
pub struct TranspilerRunner {
    app_bin_path: PathBuf,
    app_text_path: PathBuf,
    cycles: usize,
    flamegraph: Option<FlamegraphConfig>,
    decoder: TranspilerDecoderConfig,
    use_jit: bool,
    ram_bound: usize,
}

impl Runner for TranspilerRunner {
    fn run(&self, input_words: &[u32]) -> Result<ExecutionResult> {
        self.run_with_source(QuasiUARTSource::new_with_reads(input_words.to_vec()))
    }
}

impl TranspilerRunner {
    /// Execute the program against an arbitrary non-determinism source instead
    /// of a pre-recorded word stream.
    ///
    /// This intentionally exposes the `riscv_transpiler` non-determinism trait
    /// (re-exported as [`crate::raw::NonDeterminismCSRSource`]) and is not
    /// covered by Airbender Platform's stability guarantees. It is meant for
    /// hosts whose oracle answers guest queries on the fly (for example while
    /// recording the word stream a later proving run replays).
    pub fn run_with_source<ND: NonDeterminismCSRSource>(
        &self,
        mut source: ND,
    ) -> Result<ExecutionResult> {
        if self.flamegraph.is_some() {
            return self.run_without_jit_with_flamegraph(&mut source);
        }

        if self.use_jit {
            return self.run_with_jit(&mut source);
        }

        self.run_without_jit_internal(&mut source, None)
    }

    #[cfg(target_arch = "x86_64")]
    fn run_with_jit<ND: NonDeterminismCSRSource>(
        &self,
        non_determinism_source: &mut ND,
    ) -> Result<ExecutionResult> {
        let bin_words = read_u32_words(&self.app_bin_path)?;
        let text_words = read_u32_words(&self.app_text_path)?;

        let cycles_bound = match u32::try_from(self.cycles) {
            Ok(value) => Some(value),
            Err(_) => {
                tracing::warn!(
                    "cycles limit {} exceeds u32::MAX; running transpiler without a cycle bound",
                    self.cycles
                );
                None
            }
        };

        let (state, _memory) = JittedCode::<DefaultContextImpl<ND>>::run_alternative_simulator(
            &text_words,
            non_determinism_source,
            &bin_words,
            cycles_bound,
            MopField::BabyBear,
            jit_ram_config(self.ram_bound),
        );
        let cycles_executed = ((state.timestamp - INITIAL_TIMESTAMP) / TIMESTAMP_STEP) as usize;

        Ok(ExecutionResult {
            receipt: Receipt::from_registers(state.materialized_registers()),
            cycles_executed,
            reached_end: true,
            final_pc: state.pc,
            cycle_markers: None,
        })
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn run_with_jit<ND: NonDeterminismCSRSource>(
        &self,
        _non_determinism_source: &mut ND,
    ) -> Result<ExecutionResult> {
        Err(HostError::Transpiler(
            "JIT execution is only available on x86_64 targets".to_string(),
        ))
    }

    fn run_without_jit_with_flamegraph<ND: NonDeterminismCSRSource>(
        &self,
        non_determinism_source: &mut ND,
    ) -> Result<ExecutionResult> {
        let flamegraph = self
            .flamegraph
            .as_ref()
            .ok_or_else(|| HostError::Transpiler("flamegraph options are missing".to_string()))?;

        let symbols_path = flamegraph
            .elf_path
            .clone()
            .unwrap_or_else(|| derive_elf_path(&self.app_bin_path));
        let mut profiler_config = VmFlamegraphConfig::new(symbols_path, flamegraph.output.clone());
        profiler_config.frequency_recip = flamegraph.sampling_rate;
        profiler_config.reverse_graph = flamegraph.inverse;
        let mut profiler = VmFlamegraphProfiler::new(profiler_config).map_err(|err| {
            HostError::Transpiler(format!("failed to initialize flamegraph profiler: {err}"))
        })?;

        self.run_without_jit_internal(non_determinism_source, Some(&mut profiler))
    }

    fn run_without_jit_internal<ND: NonDeterminismCSRSource>(
        &self,
        non_determinism_source: &mut ND,
        profiler: Option<&mut VmFlamegraphProfiler>,
    ) -> Result<ExecutionResult> {
        let bin_words = read_u32_words(&self.app_bin_path)?;
        let text_words = read_u32_words(&self.app_text_path)?;
        let instructions = self.decoder.preprocess(&text_words);
        let instruction_tape = SimpleTape::new(&instructions);
        let mut ram = RamWithRomRegion::<{ ROM_SECOND_WORD_BITS }>::from_rom_content(
            &bin_words,
            self.ram_bound,
        );
        let mut state = State::initial_with_counters(DelegationsCounters::default());

        let (reached_end, cycle_markers) = CycleMarkerHooks::with(|| match profiler {
            Some(profiler) => {
                VM::<DelegationsCounters, CycleMarkerHooks>::run_basic_unrolled_with_flamegraph::<
                    _,
                    _,
                    _,
                    BabyBearField,
                >(
                    &mut state,
                    &mut ram,
                    &mut (),
                    &instruction_tape,
                    self.cycles,
                    non_determinism_source,
                    profiler,
                )
                .map_err(|err| {
                    HostError::Transpiler(format!("failed to generate flamegraph: {err}"))
                })
            }
            None => Ok(
                VM::<DelegationsCounters, CycleMarkerHooks>::run_basic_unrolled::<
                    _,
                    _,
                    _,
                    BabyBearField,
                >(
                    &mut state,
                    &mut ram,
                    &mut (),
                    &instruction_tape,
                    self.cycles,
                    non_determinism_source,
                ),
            ),
        });
        let reached_end = reached_end?;

        let cycles_executed = ((state.timestamp - INITIAL_TIMESTAMP) / TIMESTAMP_STEP) as usize;
        let registers = state.registers.map(|register| register.value);

        Ok(ExecutionResult {
            receipt: Receipt::from_registers(registers),
            cycles_executed,
            reached_end,
            final_pc: state.pc,
            cycle_markers: Some(cycle_markers.into()),
        })
    }
}

/// Smallest JIT RAM configuration that fits `ram_bound` bytes.
#[cfg(target_arch = "x86_64")]
fn jit_ram_config(ram_bound: usize) -> JitRunnerRam {
    const CONFIGS: [JitRunnerRam; 4] = [
        JitRunnerRam::Tiny,
        JitRunnerRam::Small,
        JitRunnerRam::Medium,
        JitRunnerRam::Full,
    ];
    CONFIGS
        .into_iter()
        .find(|config| config.ram_size() >= ram_bound)
        .unwrap_or(JitRunnerRam::Full)
}

fn resolve_app_bin_path(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        return Err(HostError::Transpiler(format!(
            "binary not found: {}",
            path.display()
        )));
    }

    path.canonicalize().map_err(|err| {
        HostError::Transpiler(format!(
            "failed to canonicalize binary path {}: {err}",
            path.display()
        ))
    })
}

fn resolve_text_path(path: &Path) -> Result<PathBuf> {
    if !path.exists() {
        return Err(HostError::Transpiler(format!(
            "text file not found: {}",
            path.display()
        )));
    }

    path.canonicalize().map_err(|err| {
        HostError::Transpiler(format!(
            "failed to canonicalize text path {}: {err}",
            path.display()
        ))
    })
}

fn derive_text_path(bin_path: &Path) -> PathBuf {
    let mut text_path = bin_path.to_path_buf();
    text_path.set_extension("text");
    text_path
}

fn derive_elf_path(bin_path: &Path) -> PathBuf {
    let mut elf_path = bin_path.to_path_buf();
    elf_path.set_extension("elf");
    elf_path
}

fn read_u32_words(path: &Path) -> Result<Vec<u32>> {
    let mut file = std::fs::File::open(path).map_err(|err| {
        HostError::Transpiler(format!("failed to open {}: {err}", path.display()))
    })?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|err| {
        HostError::Transpiler(format!("failed to read {}: {err}", path.display()))
    })?;

    if bytes.len() % 4 != 0 {
        return Err(HostError::Transpiler(format!(
            "file length is not a multiple of 4: {}",
            path.display()
        )));
    }

    let mut words = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.as_chunks::<4>().0 {
        words.push(u32::from_le_bytes(*chunk));
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::TranspilerRunnerBuilder;
    use crate::runner::Runner;
    use crate::MachineProfile;
    use riscv_transpiler::ir::DebugReducedMachineDecoderConfig;
    use std::path::Path;

    const MARKER_OPCODE: u32 = 0x7ff01073; // csrrw x0, 2047, x0
    const ADDI_OPCODE: u32 = 0x00100093; // addi x1, x0, 1
    const LOOP_OPCODE: u32 = 0x0000006f; // jal x0, 0

    // TODO: Evaluate how low-level do we want tests to be
    #[test]
    fn collects_cycle_markers_for_interpreter_runs() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let bin_path = dir.path().join("app.bin");
        let text_path = dir.path().join("app.text");
        let program = [MARKER_OPCODE, ADDI_OPCODE, MARKER_OPCODE, LOOP_OPCODE];
        write_program(&bin_path, &program);
        write_program(&text_path, &program);

        let runner = TranspilerRunnerBuilder::new(&bin_path)
            .with_text_path(&text_path)
            .with_cycles(program.len())
            .build()
            .expect("build runner");
        let execution = runner.run(&[]).expect("run program");
        let markers = execution.cycle_markers.expect("cycle markers");

        assert!(execution.reached_end);
        assert_eq!(execution.receipt.registers[1], 1);
        assert_eq!(markers.markers.len(), 2);
        assert!(markers.delegation_counter.is_empty());
        let diff = markers.markers[1].diff(&markers.markers[0]);
        assert_eq!(diff.cycles, 1);
        assert!(diff.delegations.is_empty());
    }

    #[test]
    fn interpreter_runs_with_reduced_machine_profile() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let bin_path = dir.path().join("app.bin");
        let text_path = dir.path().join("app.text");
        let program = [ADDI_OPCODE, LOOP_OPCODE];
        write_program(&bin_path, &program);
        write_program(&text_path, &program);

        let runner = TranspilerRunnerBuilder::new(&bin_path)
            .with_text_path(&text_path)
            .with_machine_profile(MachineProfile::Reduced)
            .with_cycles(program.len())
            .build()
            .expect("build runner");
        let execution = runner.run(&[]).expect("run program");

        assert_eq!(execution.receipt.registers[1], 1);
        assert!(execution.cycle_markers.is_some());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn jit_runs_do_not_collect_cycle_markers() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let bin_path = dir.path().join("app.bin");
        let text_path = dir.path().join("app.text");
        let program = [ADDI_OPCODE, LOOP_OPCODE];
        write_program(&bin_path, &program);
        write_program(&text_path, &program);

        let runner = TranspilerRunnerBuilder::new(&bin_path)
            .with_text_path(&text_path)
            .with_cycles(program.len())
            .with_jit()
            .build()
            .expect("build runner");
        // The v3 JIT needs more stack than a test thread's 2 MiB default; upstream runs its
        // own tests with RUST_MIN_STACK set to 1 GiB.
        let execution = std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(move || runner.run(&[]))
            .expect("spawn JIT thread")
            .join()
            .expect("JIT thread panicked")
            .expect("run program");

        assert_eq!(execution.receipt.registers[1], 1);
        assert!(execution.cycle_markers.is_none());
    }

    #[test]
    fn jit_rejects_non_default_machine_profiles() {
        let result = TranspilerRunnerBuilder::new("missing.bin")
            .with_machine_profile(MachineProfile::Reduced)
            .with_jit()
            .build();
        let err = match result {
            Ok(_) => {
                panic!("JIT should reject non-default machine profiles before path resolution")
            }
            Err(err) => err,
        };

        assert_eq!(
            err.to_string(),
            "transpiler error: JIT execution is currently available only for the full unsigned machine profile; configured decoder is reduced"
        );
    }

    #[test]
    fn jit_reports_raw_decoder_name() {
        let result = TranspilerRunnerBuilder::new("missing.bin")
            .with_unstable_raw_decoder::<DebugReducedMachineDecoderConfig>("debug reduced")
            .with_jit()
            .build();
        let err = match result {
            Ok(_) => panic!("JIT should reject raw decoders before path resolution"),
            Err(err) => err,
        };

        assert_eq!(
            err.to_string(),
            "transpiler error: JIT execution is currently available only for the full unsigned machine profile; configured decoder is debug reduced"
        );
    }

    fn write_program(path: &Path, program: &[u32]) {
        let bytes: Vec<u8> = program.iter().flat_map(|word| word.to_le_bytes()).collect();
        std::fs::write(path, bytes).expect("write test program");
    }
}
