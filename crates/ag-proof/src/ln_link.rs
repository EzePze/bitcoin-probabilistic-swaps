use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use ag_crypto::{PointBytes, SessionId};
use k256::{ProjectivePoint, Scalar};

use crate::{LightningDlogSha256LinkProof, ProofError};

pub use ag_ln_link_groth16::{
    Groth16ArtifactManifest, Groth16Artifacts, HTLC_DLOG_LINK_CIRCUIT_ID,
    HTLC_DLOG_LINK_PUBLIC_INPUTS, HTLC_DLOG_LINK_SCHEME, HTLC_DLOG_LINK_STATEMENT_BYTES,
    HtlcDlogLinkBench, HtlcDlogLinkProof, artifact_manifest, payment_hash_for_scalar,
    read_artifact_manifest, verify_artifact_manifest, verify_verifying_key_against_manifest,
};

pub const LIGHTNING_TICKET_LINK_ROLE: &[u8] = b"AG/LNLink/Ticket";
pub const LIGHTNING_PRIZE_LINK_ROLE: &[u8] = b"AG/LNLink/Prize";

#[derive(Clone, Copy, Debug)]
pub struct LightningDlogSha256LinkStatement<'a> {
    pub sid: &'a SessionId,
    pub role: &'a [u8],
    pub point: &'a ProjectivePoint,
    pub payment_hash: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug)]
pub struct LightningDlogSha256LinkWitness<'a> {
    pub scalar: &'a Scalar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Groth16WitnessBackend {
    Auto,
    Wasm,
    Cpp,
}

impl Groth16WitnessBackend {
    fn from_env() -> Self {
        match std::env::var("AG_LN_LINK_GROTH16_WITNESS_BACKEND") {
            Ok(value) if value.eq_ignore_ascii_case("wasm") => Self::Wasm,
            Ok(value) if value.eq_ignore_ascii_case("cpp") => Self::Cpp,
            _ => Self::Auto,
        }
    }
}

pub fn prove_lightning_dlog_sha256_link(
    statement: &LightningDlogSha256LinkStatement<'_>,
    witness: &LightningDlogSha256LinkWitness<'_>,
) -> Result<LightningDlogSha256LinkProof, ProofError> {
    let artifacts = default_groth16_artifacts();
    let work_dir = default_groth16_work_dir(statement);
    prove_lightning_dlog_sha256_link_groth16(statement, witness, &artifacts, work_dir)
}

pub fn prove_lightning_dlog_sha256_link_groth16(
    statement: &LightningDlogSha256LinkStatement<'_>,
    witness: &LightningDlogSha256LinkWitness<'_>,
    artifacts: &Groth16Artifacts,
    work_dir: impl AsRef<Path>,
) -> Result<LightningDlogSha256LinkProof, ProofError> {
    let groth_statement = groth16_statement(statement);
    let groth_witness = ag_ln_link_groth16::HtlcDlogLinkWitness {
        scalar: ag_crypto::ScalarBytes::encode(witness.scalar),
    };
    let witness_backend = Groth16WitnessBackend::from_env();
    let cpp_witness = default_groth16_cpp_witness();
    let use_cpp = match witness_backend {
        Groth16WitnessBackend::Cpp => true,
        Groth16WitnessBackend::Wasm => false,
        Groth16WitnessBackend::Auto => cpp_witness.is_file(),
    };
    let (proof, _) = if use_cpp {
        ag_ln_link_groth16::prove_with_cpp_witness(
            artifacts,
            cpp_witness,
            work_dir,
            &groth_statement,
            &groth_witness,
        )
    } else {
        ag_ln_link_groth16::prove_with_arkworks(
            artifacts,
            work_dir,
            &groth_statement,
            &groth_witness,
        )
    }
    .map_err(|err| ProofError::LightningLink(err.to_string()))?;
    Ok(LightningDlogSha256LinkProof {
        sid: *statement.sid,
        role: statement.role.to_vec(),
        proof,
    })
}

pub fn verify_lightning_dlog_sha256_link(
    statement: &LightningDlogSha256LinkStatement<'_>,
    proof: &LightningDlogSha256LinkProof,
) -> Result<bool, ProofError> {
    if proof.sid != *statement.sid || proof.role.as_slice() != statement.role {
        return Ok(false);
    }
    let artifacts = default_groth16_artifacts();
    verify_lightning_dlog_sha256_link_groth16(statement, &proof.proof, &artifacts)
}

pub fn verify_lightning_dlog_sha256_link_groth16(
    statement: &LightningDlogSha256LinkStatement<'_>,
    proof: &HtlcDlogLinkProof,
    artifacts: &Groth16Artifacts,
) -> Result<bool, ProofError> {
    ag_ln_link_groth16::verify_proof_with_artifacts(artifacts, &groth16_statement(statement), proof)
        .map_err(|err| ProofError::LightningLink(err.to_string()))
}

pub fn default_groth16_artifacts() -> Groth16Artifacts {
    let build_dir = std::env::var_os("AG_LN_LINK_GROTH16_ARTIFACT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target/ln-link-groth16"));
    Groth16Artifacts {
        wasm: build_dir.join("htlc_dlog_link_v1_js/htlc_dlog_link_v1.wasm"),
        r1cs: build_dir.join("htlc_dlog_link_v1.r1cs"),
        proving_key: build_dir.join("htlc_dlog_link_v1.pk.bin"),
        verifying_key: build_dir.join("htlc_dlog_link_v1.vk.bin"),
        manifest: build_dir.join("htlc_dlog_link_v1.manifest.json"),
    }
}

pub fn default_groth16_cpp_witness() -> PathBuf {
    std::env::var_os("AG_LN_LINK_GROTH16_CPP_WITNESS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            workspace_root().join("target/ln-link-groth16/htlc_dlog_link_v1_cpp/htlc_dlog_link_v1")
        })
}

fn groth16_statement(
    statement: &LightningDlogSha256LinkStatement<'_>,
) -> ag_ln_link_groth16::HtlcDlogLinkStatement {
    ag_ln_link_groth16::HtlcDlogLinkStatement {
        point: PointBytes::compressed(statement.point),
        payment_hash: *statement.payment_hash,
    }
}

fn default_groth16_work_dir(statement: &LightningDlogSha256LinkStatement<'_>) -> PathBuf {
    let root = std::env::var_os("AG_LN_LINK_GROTH16_WORK_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target/ln-link-groth16/proofs"));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    root.join(format!(
        "{}-{}-{nonce}",
        hex::encode(statement.sid),
        String::from_utf8_lossy(statement.role)
    ))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
