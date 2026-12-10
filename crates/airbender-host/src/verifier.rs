use crate::error::{HostError, Result};
use crate::proof::{hash_app_bin, hash_input_words, Proof, RealProof};
use crate::prover::ProverLevel;
use crate::security::SecurityLevel;
use crate::vk::{compute_real_vk, verify_proof, RealVk};
use airbender_core::guest::Commit;
use std::path::{Path, PathBuf};

/// Wrapper around all verification-key flavors.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum VerificationKey {
    Dev(DevVerificationKey),
    Real(RealVerificationKey),
}

impl VerificationKey {
    pub fn security(&self) -> SecurityLevel {
        match self {
            Self::Dev(vk) => vk.security,
            Self::Real(vk) => vk.vk.security,
        }
    }
}

/// Development verification key.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DevVerificationKey {
    pub security: SecurityLevel,
    pub app_bin_hash: [u8; 32],
}

/// Real verification key wrapper (base / recursion-unrolled / recursion-unified).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RealVerificationKey {
    pub vk: RealVk,
}

impl RealVerificationKey {
    pub fn level(&self) -> ProverLevel {
        self.vk.level
    }
}

/// Verification checks requested by the caller.
#[derive(Clone, Copy, Default)]
pub struct VerificationRequest<'a> {
    expected_output: Option<&'a dyn Commit>,
    expected_input_words: Option<&'a [u32]>,
}

impl<'a> VerificationRequest<'a> {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with_expected_output(mut self, expected_output: &'a dyn Commit) -> Self {
        self.expected_output = Some(expected_output);
        self
    }

    pub fn with_expected_input_words(mut self, expected_input_words: &'a [u32]) -> Self {
        self.expected_input_words = Some(expected_input_words);
        self
    }

    pub fn real(expected_output: &'a dyn Commit) -> Self {
        Self::empty().with_expected_output(expected_output)
    }

    pub fn dev(expected_input_words: &'a [u32], expected_output: &'a dyn Commit) -> Self {
        Self::empty()
            .with_expected_input_words(expected_input_words)
            .with_expected_output(expected_output)
    }

    fn expected_output(self) -> Option<&'a dyn Commit> {
        self.expected_output
    }

    fn expected_input_words(self) -> Option<&'a [u32]> {
        self.expected_input_words
    }
}

/// Verifier interface shared by dev and real verifiers.
pub trait Verifier {
    fn generate_vk(&self, security: SecurityLevel) -> Result<VerificationKey>;

    fn verify(
        &self,
        proof: &Proof,
        vk: &VerificationKey,
        request: VerificationRequest<'_>,
    ) -> Result<()>;
}

/// Builder for a development verifier.
pub struct DevVerifierBuilder {
    app_bin_path: PathBuf,
}

impl DevVerifierBuilder {
    pub fn new(app_bin_path: impl AsRef<Path>) -> Self {
        Self {
            app_bin_path: app_bin_path.as_ref().to_path_buf(),
        }
    }

    pub fn build(self) -> Result<DevVerifier> {
        DevVerifier::new(&self.app_bin_path)
    }
}

/// Builder for a real verifier.
pub struct RealVerifierBuilder {
    app_bin_path: PathBuf,
    level: ProverLevel,
}

impl RealVerifierBuilder {
    pub fn new(app_bin_path: impl AsRef<Path>, level: ProverLevel) -> Self {
        Self {
            app_bin_path: app_bin_path.as_ref().to_path_buf(),
            level,
        }
    }

    pub fn build(self) -> Result<RealVerifier> {
        RealVerifier::new(&self.app_bin_path, self.level)
    }
}

/// Development verifier implementation.
pub struct DevVerifier {
    app_bin_hash: [u8; 32],
}

impl DevVerifier {
    fn new(app_bin_path: &Path) -> Result<Self> {
        let app_bin_path = resolve_app_bin_path(app_bin_path)?;
        let app_bin_hash = hash_app_bin(&app_bin_path)?;
        Ok(Self { app_bin_hash })
    }

    pub fn generate_vk(&self, security: SecurityLevel) -> Result<VerificationKey> {
        Ok(VerificationKey::Dev(DevVerificationKey {
            security,
            app_bin_hash: self.app_bin_hash,
        }))
    }
}

impl Verifier for DevVerifier {
    fn generate_vk(&self, security: SecurityLevel) -> Result<VerificationKey> {
        DevVerifier::generate_vk(self, security)
    }

    fn verify(
        &self,
        proof: &Proof,
        vk: &VerificationKey,
        request: VerificationRequest<'_>,
    ) -> Result<()> {
        let proof = match proof {
            Proof::Dev(proof) => proof,
            Proof::Real(_) => {
                return Err(HostError::Verification(
                    "dev verifier cannot verify real proofs".to_string(),
                ));
            }
        };
        let vk = match vk {
            VerificationKey::Dev(vk) => vk,
            VerificationKey::Real(_) => {
                return Err(HostError::Verification(
                    "dev verifier requires a dev verification key".to_string(),
                ));
            }
        };

        ensure_proof_vk_security_matches(proof.security, vk.security)?;

        if vk.app_bin_hash != self.app_bin_hash {
            return Err(HostError::Verification(
                "dev verification key does not match current program".to_string(),
            ));
        }

        if proof.app_bin_hash != self.app_bin_hash {
            return Err(HostError::Verification(
                "dev proof was produced for a different program".to_string(),
            ));
        }

        let expected_input_words = request.expected_input_words().ok_or_else(|| {
            HostError::Verification("dev verification requires expected input words".to_string())
        })?;
        let expected_input_hash = hash_input_words(expected_input_words);
        if proof.input_words_hash != expected_input_hash {
            return Err(HostError::Verification(
                "dev proof input hash does not match expected input words".to_string(),
            ));
        }

        let expected_output = request.expected_output().ok_or_else(|| {
            HostError::Verification("dev verification requires expected output".to_string())
        })?;
        let expected_words = expected_output.commit_words();
        if proof.receipt.output != expected_words {
            return Err(HostError::Verification(format!(
                "public output mismatch: expected {expected_words:?}, got {:?}",
                proof.receipt.output
            )));
        }

        Ok(())
    }
}

/// Real verifier implementation.
pub struct RealVerifier {
    app_bin_path: PathBuf,
    app_bin_hash: [u8; 32],
    level: ProverLevel,
}

impl RealVerifier {
    fn new(app_bin_path: &Path, level: ProverLevel) -> Result<Self> {
        let app_bin_path = resolve_app_bin_path(app_bin_path)?;
        let app_bin_hash = hash_app_bin(&app_bin_path)?;
        Ok(Self {
            app_bin_path,
            app_bin_hash,
            level,
        })
    }

    pub fn generate_vk(&self, security: SecurityLevel) -> Result<VerificationKey> {
        let vk = compute_real_vk(&self.app_bin_path, self.level, security)?;
        Ok(VerificationKey::Real(RealVerificationKey { vk }))
    }
}

impl Verifier for RealVerifier {
    fn generate_vk(&self, security: SecurityLevel) -> Result<VerificationKey> {
        RealVerifier::generate_vk(self, security)
    }

    fn verify(
        &self,
        proof: &Proof,
        vk: &VerificationKey,
        request: VerificationRequest<'_>,
    ) -> Result<()> {
        if request.expected_input_words().is_some() {
            return Err(HostError::Verification(
                "real verifier cannot validate input words".to_string(),
            ));
        }

        let proof = match proof {
            Proof::Real(proof) => proof,
            Proof::Dev(_) => {
                return Err(HostError::Verification(
                    "real verifier cannot verify dev proofs".to_string(),
                ));
            }
        };
        let vk = match vk {
            VerificationKey::Real(RealVerificationKey { vk }) => vk,
            VerificationKey::Dev(_) => {
                return Err(HostError::Verification(
                    "real verifier requires a real verification key".to_string(),
                ));
            }
        };

        if vk.level != proof.level() || self.level != proof.level() {
            return Err(HostError::Verification(format!(
                "proof level {:?} does not match verification key level {:?} / verifier level {:?}",
                proof.level(),
                vk.level,
                self.level
            )));
        }
        ensure_proof_vk_security_matches(proof.security(), vk.security)?;

        verify_proof(
            proof.inner(),
            vk,
            &self.app_bin_path,
            Some(self.app_bin_hash),
            request.expected_output(),
        )?;
        Ok(())
    }
}

/// Verify a real proof envelope against a real verification key.
///
/// The recursion pipeline recomputes the trusted per-layer parameters from the
/// program, so the program's `app.bin` (with its `app.text` sibling) must be
/// supplied. This helper validates proof/VK compatibility, that the program
/// matches the key, and optional expected public output.
pub fn verify_real_proof_with_vk(
    proof: &RealProof,
    vk: &VerificationKey,
    app_bin_path: &Path,
    expected_output: Option<&dyn Commit>,
) -> Result<()> {
    let vk = match vk {
        VerificationKey::Real(RealVerificationKey { vk }) => vk,
        VerificationKey::Dev(_) => {
            return Err(HostError::Verification(
                "real proofs require real verification keys".to_string(),
            ));
        }
    };
    if vk.level != proof.level() {
        return Err(HostError::Verification(format!(
            "proof level {:?} does not match verification key level {:?}",
            proof.level(),
            vk.level
        )));
    }
    ensure_proof_vk_security_matches(proof.security(), vk.security)?;
    verify_proof(proof.inner(), vk, app_bin_path, None, expected_output)?;
    Ok(())
}

fn ensure_proof_vk_security_matches(
    proof_security: SecurityLevel,
    vk_security: SecurityLevel,
) -> Result<()> {
    if proof_security != vk_security {
        return Err(HostError::Verification(format!(
            "proof security {} bits does not match verification key security {} bits",
            proof_security, vk_security
        )));
    }
    Ok(())
}

fn resolve_app_bin_path(path: &Path) -> Result<PathBuf> {
    let path_str = path
        .to_str()
        .ok_or_else(|| HostError::Verification("app path is not valid UTF-8".to_string()))?;
    let base = path_str.strip_suffix(".bin").unwrap_or(path_str);
    let app_bin_path = PathBuf::from(format!("{base}.bin"));
    if !app_bin_path.exists() {
        return Err(HostError::Verification(format!(
            "binary not found: {}",
            app_bin_path.display()
        )));
    }
    Ok(app_bin_path)
}

#[cfg(test)]
mod tests {
    //! Real verification of upstream's committed genuine proofs: the `proof_fixtures`
    //! chain artifacts of `examples/basic_fibonacci` in the pinned zksync-airbender
    //! checkout, verified with the recursion verifier programs embedded in this crate
    //! (`prover_pipeline/embedded_fsv`). A security-level mismatch has no test: the
    //! platform's and the pipeline's security levels each have a single variant at this pin.

    use super::*;
    use crate::security::SOUNDNESS_MODE;
    use full_statement_verifier::host_utils::FsvRecursionChain;
    use full_statement_verifier::recursion_chain::VerifiedProof;
    use prover_pipeline::{ProofArtifact, SoundnessMode};

    /// The genuine `RecursionUnified` proof of the fixture program, proved in `mode`.
    fn fixture_artifact(mode: SoundnessMode) -> ProofArtifact {
        proof_fixtures::read_file(proof_fixtures::chain_artifact(
            mode.file_suffix(),
            "unified",
        ))
    }

    fn real_proof(level: ProverLevel, artifact: ProofArtifact) -> Proof {
        Proof::Real(RealProof::new(SecurityLevel::default(), level, artifact))
    }

    fn genuine_proof() -> Proof {
        real_proof(
            ProverLevel::RecursionUnified,
            fixture_artifact(SOUNDNESS_MODE),
        )
    }

    /// `app.bin` of the program the fixtures prove; `app.text` sits next to it.
    fn fixture_app_bin() -> PathBuf {
        proof_fixtures::root().join("examples/basic_fibonacci/app.bin")
    }

    /// Writes a copy of the fixture program to `dir` with `edit` applied to its `app.bin`
    /// and `app.text` bytes (the loader requires `app.text` to stay a prefix of `app.bin`).
    fn edited_program(dir: &Path, edit: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>)) -> PathBuf {
        let mut bin = std::fs::read(fixture_app_bin()).expect("read app.bin");
        let mut text =
            std::fs::read(fixture_app_bin().with_extension("text")).expect("read app.text");
        edit(&mut bin, &mut text);
        let app_bin = dir.join("app.bin");
        std::fs::write(&app_bin, bin).expect("write app.bin");
        std::fs::write(app_bin.with_extension("text"), text).expect("write app.text");
        app_bin
    }

    /// Native verification needs more stack than a test thread's 2 MiB default (upstream
    /// runs its own tests with RUST_MIN_STACK at 1 GiB).
    fn on_large_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(f)
            .expect("spawn verification thread")
            .join()
            .expect("verification thread panicked")
    }

    /// Verifies `proof` with a [`RealVerifier`] at `level` for the program at `app_bin`,
    /// using the key that verifier generates.
    fn verify(app_bin: PathBuf, level: ProverLevel, proof: Proof) -> Result<()> {
        on_large_stack(move || {
            let verifier = RealVerifierBuilder::new(app_bin, level).build()?;
            let vk = verifier.generate_vk(SecurityLevel::default())?;
            verifier.verify(&proof, &vk, VerificationRequest::empty())
        })
    }

    fn assert_rejected(result: Result<()>, reason: &str) {
        match result {
            Err(HostError::Verification(message)) => assert!(
                message.contains(reason),
                "expected a rejection for {reason:?}, got: {message}"
            ),
            other => panic!("expected a rejection for {reason:?}, got {other:?}"),
        }
    }

    // Recomputing the trusted per-layer parameters dominates the cost of a full
    // verification (minutes in debug builds), and the pipeline caches them per process:
    // the checks that need them share this test.
    #[test]
    fn verifies_genuine_proof_and_rejects_chains_that_are_not_the_programs() {
        verify(
            fixture_app_bin(),
            ProverLevel::RecursionUnified,
            genuine_proof(),
        )
        .expect("the genuine proof must verify");

        // A self-consistent recursion history whose base layer is not the supplied program.
        let mut artifact = fixture_artifact(SOUNDNESS_MODE);
        artifact.chain_end_params[0][0] ^= 1;
        let (base, layers) = artifact
            .chain_end_params
            .split_first()
            .expect("chain has a base layer");
        let mut chain = FsvRecursionChain::begin(base);
        for end_params in layers {
            chain.advance(VerifiedProof::UnifiedWithDelegation, end_params);
        }
        artifact.chain = chain;
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::RecursionUnified,
                real_proof(ProverLevel::RecursionUnified, artifact),
            ),
            "do not match the trusted per-layer end-params",
        );

        // A pessimistic-conjecture proof relabeled as the supported soundness mode: its
        // chain was built from that mode's setups, not the ones recomputed for this mode.
        let mut artifact = fixture_artifact(SoundnessMode::PessimisticConjecture);
        artifact.soundness_mode = SOUNDNESS_MODE;
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::RecursionUnified,
                real_proof(ProverLevel::RecursionUnified, artifact),
            ),
            "do not match the trusted per-layer end-params",
        );
    }

    #[test]
    fn rejects_an_inconsistent_recursion_chain() {
        let mut artifact = fixture_artifact(SOUNDNESS_MODE);
        let mut base = artifact.chain_end_params[0];
        base[0] ^= 1;
        artifact.chain = FsvRecursionChain::begin(&base);
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::RecursionUnified,
                real_proof(ProverLevel::RecursionUnified, artifact),
            ),
            "artifact chain does not match chain_end_params",
        );

        let mut artifact = fixture_artifact(SOUNDNESS_MODE);
        let last = artifact.chain_end_params.len() - 1;
        artifact.chain_end_params[last][0] ^= 1;
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::RecursionUnified,
                real_proof(ProverLevel::RecursionUnified, artifact),
            ),
            "artifact chain does not match chain_end_params",
        );
    }

    #[test]
    fn rejects_another_app_bin() {
        let dir = tempfile::tempdir().expect("create temp dir");
        // Extra data past the text section.
        let other_app_bin = edited_program(dir.path(), |bin, _| bin.extend([1, 0, 0, 0]));

        // A verifier and key for another program reject the proof of this one.
        assert_rejected(
            verify(
                other_app_bin.clone(),
                ProverLevel::RecursionUnified,
                genuine_proof(),
            ),
            "program_bin_keccak does not match",
        );

        // A key for another program does not match the program being verified.
        let other_vk = RealVerifierBuilder::new(&other_app_bin, ProverLevel::RecursionUnified)
            .build()
            .and_then(|verifier| verifier.generate_vk(SecurityLevel::default()))
            .expect("key for the other program");
        let fixture_vk = RealVerifierBuilder::new(fixture_app_bin(), ProverLevel::RecursionUnified)
            .build()
            .and_then(|verifier| verifier.generate_vk(SecurityLevel::default()))
            .expect("key for the fixture program");
        let result = on_large_stack(move || {
            RealVerifierBuilder::new(fixture_app_bin(), ProverLevel::RecursionUnified)
                .build()?
                .verify(&genuine_proof(), &other_vk, VerificationRequest::empty())
        });
        assert_rejected(result, "app.bin hash does not match verification key");

        // The standalone helper (`cargo airbender verify-proof`) rejects another program
        // for the proof's key as well.
        let Proof::Real(proof) = genuine_proof() else {
            unreachable!("genuine_proof is a real proof");
        };
        let result = on_large_stack(move || {
            verify_real_proof_with_vk(&proof, &fixture_vk, &other_app_bin, None)
        });
        assert_rejected(result, "app.bin hash does not match verification key");
    }

    #[test]
    fn rejects_another_app_text() {
        let dir = tempfile::tempdir().expect("create temp dir");
        // Same app.bin, a shorter text section: still another program.
        let other_app_bin = edited_program(dir.path(), |_, text| text.truncate(text.len() - 4));
        assert_rejected(
            verify(
                other_app_bin.clone(),
                ProverLevel::RecursionUnified,
                genuine_proof(),
            ),
            "program_text_keccak does not match",
        );

        let other_vk = RealVerifierBuilder::new(&other_app_bin, ProverLevel::RecursionUnified)
            .build()
            .and_then(|verifier| verifier.generate_vk(SecurityLevel::default()))
            .expect("key for the other program");
        let result = on_large_stack(move || {
            RealVerifierBuilder::new(fixture_app_bin(), ProverLevel::RecursionUnified)
                .build()?
                .verify(&genuine_proof(), &other_vk, VerificationRequest::empty())
        });
        assert_rejected(result, "app.text hash does not match verification key");
    }

    #[test]
    fn rejects_a_prover_level_mismatch() {
        // A verifier and key for base-layer proofs reject the recursion proof.
        assert_rejected(
            verify(fixture_app_bin(), ProverLevel::Base, genuine_proof()),
            "does not match verification key level",
        );
        // So they do when the proof envelope claims the base level for the recursion artifact.
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::Base,
                real_proof(ProverLevel::Base, fixture_artifact(SOUNDNESS_MODE)),
            ),
            "does not match verification key level",
        );
    }

    #[test]
    fn rejects_a_proof_from_another_soundness_mode() {
        // A genuine proof of the same program under the pessimistic-conjecture schedules.
        assert_rejected(
            verify(
                fixture_app_bin(),
                ProverLevel::RecursionUnified,
                real_proof(
                    ProverLevel::RecursionUnified,
                    fixture_artifact(SoundnessMode::PessimisticConjecture),
                ),
            ),
            "SoundnessModeMismatch",
        );
    }
}
