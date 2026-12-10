//! CPU-based prover for Airbender programs.
//!
//! # Warning: High Memory Requirement
//!
//! CPU proving typically requires **96 GB or more of RAM** to complete successfully.
//! Running this prover on machines with insufficient memory will cause the process to crash.
//!
//! # When to use the CPU prover
//!
//! Using CPU proving is **very rarely a good idea**. It is primarily a reference
//! implementation and is most useful for debugging circuit constraints. In almost all
//! cases you want either the **dev prover** (for rapid iteration without real proofs)
//! or the **GPU prover** (for production-grade performance). There should be a very
//! specific reason to use the CPU prover before choosing it over the alternatives.

use super::{
    ensure_supported_security, program_source, real_prove_result, ProveResult, Prover, ProverLevel,
    DEFAULT_RAM_BOUND_BYTES, MAX_CYCLES_BOUND,
};
use crate::error::{HostError, Result};
use crate::security::{SecurityLevel, SOUNDNESS_MODE};
use prover_pipeline::{ProgramProver, ProgramProverConfig, ProverBackend, RamSize};
use riscv_transpiler::common_constants::rom::ROM_BYTE_SIZE;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Minimum system RAM (in GB) required to run CPU proving without crashing.
const MIN_RAM_GB: u64 = 96;

/// Minimum system RAM in bytes derived from [`MIN_RAM_GB`].
const MIN_RAM_BYTES: u64 = MIN_RAM_GB * 1024 * 1024 * 1024;

/// Environment variable that, when set to `true`, skips the system RAM check.
const MEM_OVERRIDE_ENV: &str = "AIRBENDER_PLATFORM_CPU_PROVER_MEM_OVERRIDE";

fn check_system_ram() -> Result<()> {
    if std::env::var(MEM_OVERRIDE_ENV).as_deref() == Ok("true") {
        return Ok(());
    }

    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    let total_ram = sys.total_memory();

    if total_ram < MIN_RAM_BYTES {
        let detected_gb = total_ram / (1024 * 1024 * 1024);
        return Err(HostError::Prover(format!(
            "System is expected to have at least {MIN_RAM_GB} GB of ram, but this system only has \
             {detected_gb} GB. On machines with not enough RAM, process might crash. If you want \
             to run it anyway, set `{MEM_OVERRIDE_ENV}=true` and run again"
        )));
    }

    Ok(())
}

/// Builder for creating a configured cached CPU prover.
pub struct CpuProverBuilder {
    app_bin_path: PathBuf,
    worker_threads: Option<usize>,
    cycles: Option<usize>,
    ram_bound: Option<usize>,
    security: SecurityLevel,
    level: ProverLevel,
}

impl CpuProverBuilder {
    pub fn new(app_bin_path: impl AsRef<Path>) -> Self {
        Self {
            app_bin_path: app_bin_path.as_ref().to_path_buf(),
            worker_threads: None,
            cycles: None,
            ram_bound: None,
            security: SecurityLevel::default(),
            level: ProverLevel::Base,
        }
    }

    pub fn with_worker_threads(mut self, worker_threads: usize) -> Self {
        self.worker_threads = Some(worker_threads);
        self
    }

    pub fn maybe_worker_threads(self, worker_threads: Option<usize>) -> Self {
        match worker_threads {
            Some(v) => self.with_worker_threads(v),
            None => self,
        }
    }

    /// Stops execution after at most `cycles` cycles. The program must reach its exit
    /// point within the stop: `prove` returns an error when execution stops before it.
    /// The stop must be between 1 and [`MAX_CYCLES_BOUND`](crate::MAX_CYCLES_BOUND)
    /// (`u32::MAX`); `build` rejects anything else. Without it (the default) the prover
    /// runs the program to its end, with no stop and no such cap.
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

    pub fn with_ram_bound(mut self, ram_bound: usize) -> Self {
        self.ram_bound = Some(ram_bound);
        self
    }

    pub fn maybe_ram_bound(self, ram_bound: Option<usize>) -> Self {
        match ram_bound {
            Some(v) => self.with_ram_bound(v),
            None => self,
        }
    }

    pub fn with_security(mut self, security: SecurityLevel) -> Self {
        self.security = security;
        self
    }

    /// Proof layer to produce. Defaults to [`ProverLevel::Base`]; recursion
    /// levels are supported but very slow on the CPU backend.
    pub fn with_level(mut self, level: ProverLevel) -> Self {
        self.level = level;
        self
    }

    pub fn build(self) -> Result<CpuProver> {
        CpuProver::new(
            &self.app_bin_path,
            self.worker_threads,
            self.cycles,
            self.ram_bound,
            self.security,
            self.level,
        )
    }
}

/// CPU prover wrapper that owns a `prover_pipeline::ProgramProver` on the CPU
/// backend and reuses its worker pool across proofs.
pub struct CpuProver {
    security: SecurityLevel,
    level: ProverLevel,
    prover: Mutex<ProgramProver>,
    next_batch_id: AtomicU64,
}

impl CpuProver {
    fn new(
        app_bin_path: &Path,
        worker_threads: Option<usize>,
        cycles: Option<usize>,
        ram_bound: Option<usize>,
        security: SecurityLevel,
        level: ProverLevel,
    ) -> Result<Self> {
        check_system_ram()?;
        ensure_supported_security(security)?;

        let config = pipeline_config(level, worker_threads, cycles, ram_bound)?;
        let source = program_source(app_bin_path)?;
        let prover = ProgramProver::new(source, config).map_err(HostError::Prover)?;

        Ok(Self {
            security,
            level,
            prover: Mutex::new(prover),
            next_batch_id: AtomicU64::new(0),
        })
    }
}

impl Prover for CpuProver {
    fn prove(&self, input_words: &[u32]) -> Result<ProveResult> {
        let batch_id = self.next_batch_id.fetch_add(1, Ordering::SeqCst);
        let mut prover = self
            .prover
            .lock()
            .map_err(|_| HostError::Prover("CPU prover mutex is poisoned".to_string()))?;
        let artifact = prover
            .prove_words(batch_id, input_words.to_vec())
            .map_err(HostError::Prover)?;
        Ok(real_prove_result(artifact, self.security, self.level))
    }
}

/// The pipeline configuration for a CPU prover built from the given builder options.
fn pipeline_config(
    level: ProverLevel,
    worker_threads: Option<usize>,
    cycles: Option<usize>,
    ram_bound: Option<usize>,
) -> Result<ProgramProverConfig> {
    if matches!(worker_threads, Some(0)) {
        return Err(HostError::Prover(
            "worker thread count must be greater than zero".to_string(),
        ));
    }

    // Without `with_cycles` there is no stop, as on the GPU prover: the program runs
    // to its end.
    let cycles_bound = cycles.map(explicit_cycles_bound).transpose()?;

    let ram_bound = ram_bound.unwrap_or(DEFAULT_RAM_BOUND_BYTES);
    if ram_bound < ROM_BYTE_SIZE {
        return Err(HostError::Prover(format!(
            "ram bound must be at least {} bytes",
            ROM_BYTE_SIZE
        )));
    }

    Ok(ProgramProverConfig {
        soundness_mode: SOUNDNESS_MODE,
        target: level.as_proof_target(),
        backend: ProverBackend::Cpu,
        cycles_bound,
        ram_size: match ram_bound {
            b if b <= 32 << 20 => RamSize::Mib32,
            b if b <= 128 << 20 => RamSize::Mib128,
            b if b <= 1 << 30 => RamSize::Gib1,
            _ => RamSize::Gib4,
        },
        worker_threads,
        replay_threads: None,
        ..ProgramProverConfig::default()
    })
}

/// Checks a `with_cycles` stop against [`MAX_CYCLES_BOUND`], the largest stop the
/// pipeline's `u32` cycle bound can express.
fn explicit_cycles_bound(cycles: usize) -> Result<u32> {
    if cycles == 0 {
        return Err(HostError::Prover(
            "cycles bound must be greater than zero".to_string(),
        ));
    }
    if cycles > MAX_CYCLES_BOUND {
        return Err(HostError::Prover(format!(
            "cycles bound {cycles} exceeds MAX_CYCLES_BOUND ({MAX_CYCLES_BOUND}, u32::MAX): \
             the v3 prover pipeline cannot stop at a later cycle. Omit `with_cycles` to prove \
             the program to its end without a stop"
        )));
    }
    u32::try_from(cycles)
        .map_err(|_| HostError::Prover("cycles bound must fit into u32".to_string()))
}

#[cfg(test)]
mod tests {
    use super::{pipeline_config, ProverLevel, MAX_CYCLES_BOUND};

    fn cycles_bound(cycles: Option<usize>) -> crate::Result<Option<u32>> {
        pipeline_config(ProverLevel::Base, None, cycles, None).map(|config| config.cycles_bound)
    }

    #[test]
    fn default_config_has_no_cycle_stop() {
        assert_eq!(cycles_bound(None).expect("default config"), None);
    }

    #[test]
    fn explicit_cycle_stop_is_passed_up_to_the_limit() {
        assert_eq!(
            cycles_bound(Some(MAX_CYCLES_BOUND)).expect("stop at the limit"),
            Some(MAX_CYCLES_BOUND as u32)
        );
        assert_eq!(cycles_bound(Some(1)).expect("stop at one cycle"), Some(1));
    }

    #[test]
    fn explicit_cycle_stop_past_the_limit_is_rejected() {
        let err = cycles_bound(Some(MAX_CYCLES_BOUND + 1)).expect_err("stop past the limit");
        assert!(err.to_string().contains("with_cycles"), "{err}");
    }

    #[test]
    fn zero_cycle_stop_is_rejected() {
        assert!(cycles_bound(Some(0)).is_err());
    }
}
