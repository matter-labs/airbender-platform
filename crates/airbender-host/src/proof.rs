use crate::error::Result;
use crate::prover::ProverLevel;
use crate::receipt::Receipt;
use crate::security::SecurityLevel;
use prover_pipeline::ProofArtifact;
use sha3::Digest;
use std::path::Path;

/// Wrapper around all proof flavors produced by host provers.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[allow(clippy::large_enum_variant)] // We don't want to optimize for the efficiency of the dev proof.
pub enum Proof {
    Dev(DevProof),
    Real(RealProof),
}

impl Proof {
    pub fn security(&self) -> SecurityLevel {
        match self {
            Self::Dev(proof) => proof.security,
            Self::Real(proof) => proof.security,
        }
    }

    pub fn debug_info(&self) -> String {
        match self {
            Self::Dev(proof) => format!(
                "dev proof: security={} bits, cycles={}, output={:?}",
                proof.security, proof.cycles, proof.receipt.output
            ),
            Self::Real(proof) => format!(
                "real proof: security={} bits, {}",
                proof.security,
                proof.debug_info()
            ),
        }
    }
}

/// Development proof emitted by the transpiler-based prover.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DevProof {
    pub security: SecurityLevel,
    pub app_bin_hash: [u8; 32],
    pub input_words_hash: [u8; 32],
    pub receipt: Receipt,
    pub cycles: u64,
}

/// Real cryptographic proof emitted by CPU/GPU provers.
///
/// Wraps the `prover_pipeline` proof artifact: the final-layer `ProgramProof`
/// together with its setup caps, the recursion-chain history and the program
/// binding (keccak of `app.bin` / `app.text`).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RealProof {
    security: SecurityLevel,
    level: ProverLevel,
    #[serde(with = "artifact_as_json")]
    inner: ProofArtifact,
}

/// Serializes the proof artifact as JSON text. Its serde layout omits absent fields
/// (`skip_serializing_if`), which only a self-describing format reads back, while
/// proof files are bincode.
mod artifact_as_json {
    use prover_pipeline::ProofArtifact;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        artifact: &ProofArtifact,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let json =
            serde_json::to_string(artifact).map_err(<S::Error as serde::ser::Error>::custom)?;
        serializer.serialize_str(&json)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ProofArtifact, D::Error> {
        let json = String::deserialize(deserializer)?;
        serde_json::from_str(&json).map_err(<D::Error as serde::de::Error>::custom)
    }
}

impl RealProof {
    pub(crate) fn new(security: SecurityLevel, level: ProverLevel, inner: ProofArtifact) -> Self {
        Self {
            security,
            level,
            inner,
        }
    }

    pub fn security(&self) -> SecurityLevel {
        self.security
    }

    pub fn level(&self) -> ProverLevel {
        self.level
    }

    /// Cycles executed by the final proven layer (the program itself for
    /// [`ProverLevel::Base`], the last recursion verifier otherwise).
    pub fn cycles(&self) -> u64 {
        self.inner.cycles
    }

    /// Returns the wrapped proof artifact.
    ///
    /// Using the raw artifact directly is not recommended and is not covered by
    /// the stable `airbender-host` public API. This is exposed for rare cases,
    /// for example when a project depends on both `airbender-host` and direct
    /// Airbender crates at the same time.
    pub fn into_inner(self) -> ProofArtifact {
        self.inner
    }

    pub(crate) fn inner(&self) -> &ProofArtifact {
        &self.inner
    }

    pub(crate) fn debug_info(&self) -> String {
        let counts = &self.inner.proof_counts;
        format!(
            "level={:?}, cycles={}, layers={}, riscv_proofs={}, inits_and_teardowns_proofs={}, delegation_proofs={}, total_ms={}",
            self.level,
            self.inner.cycles,
            self.inner.chain_end_params.len(),
            counts.riscv_proof_count,
            counts.inits_and_teardowns_proof_count,
            counts.delegation_proof_count,
            self.inner.timings_ms.total_ms,
        )
    }
}

pub(crate) fn hash_app_bin(path: &Path) -> Result<[u8; 32]> {
    let bytes = std::fs::read(path)?;
    Ok(sha3::Keccak256::digest(&bytes).into())
}

pub(crate) fn hash_input_words(input_words: &[u32]) -> [u8; 32] {
    let mut hasher = sha3::Keccak256::new();
    for word in input_words {
        hasher.update(word.to_le_bytes());
    }
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::{Proof, RealProof};
    use crate::prover::ProverLevel;
    use crate::security::SecurityLevel;
    use prover_pipeline::ProofArtifact;

    /// A schema-6 RecursionUnified artifact without `l1`, trimmed from an upstream
    /// fixture: the real top-level fields, an empty proof and no setups.
    const MINIMAL_ARTIFACT: &str = include_str!("../testdata/minimal_unified_artifact.json");

    #[test]
    fn real_proof_round_trips_through_bincode() {
        let artifact: ProofArtifact =
            serde_json::from_str(MINIMAL_ARTIFACT).expect("parse fixture artifact");
        assert!(artifact.l1.is_none());
        let proof = Proof::Real(RealProof::new(
            SecurityLevel::Bits100,
            ProverLevel::RecursionUnified,
            artifact,
        ));

        // Encoded and decoded the way cargo-airbender writes and reads proof files.
        let config = bincode::config::standard();
        let bytes = bincode::serde::encode_to_vec(&proof, config).expect("encode proof");
        let (decoded, read): (Proof, usize) =
            bincode::serde::decode_from_slice(&bytes, config).expect("decode proof");
        assert_eq!(read, bytes.len());

        let Proof::Real(decoded) = decoded else {
            panic!("expected a real proof");
        };
        assert_eq!(decoded.security(), SecurityLevel::Bits100);
        assert_eq!(decoded.level(), ProverLevel::RecursionUnified);
        let expected: serde_json::Value =
            serde_json::from_str(MINIMAL_ARTIFACT).expect("parse fixture");
        assert_eq!(
            serde_json::to_value(decoded.inner()).expect("artifact to JSON"),
            expected
        );
    }
}
