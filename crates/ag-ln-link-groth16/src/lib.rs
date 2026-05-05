use std::{
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use ag_crypto::{CryptoError, PointBytes, ScalarBytes, point_from_scalar, scalar_to_bytes};
use ark_bn254_06::{Bn254, Fr};
use ark_circom::{CircomBuilder, CircomConfig, CircomReduction};
use ark_ff_06::PrimeField;
use ark_groth16_06::{
    Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey, prepare_verifying_key,
};
use ark_serialize_06::{CanonicalDeserialize, CanonicalSerialize};
use ark_std_06::rand::thread_rng;
use k256::{
    AffinePoint, Scalar,
    elliptic_curve::{group::prime::PrimeCurveAffine, sec1::ToEncodedPoint},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const HTLC_DLOG_LINK_SCHEME: &[u8] = b"secp256k1_dlog_sha256_groth16_v1";
pub const HTLC_DLOG_LINK_CIRCUIT_ID: &str = "HtlcDlogLinkV1";
pub const HTLC_DLOG_LINK_STATEMENT_BYTES: usize = 65;
pub const HTLC_DLOG_LINK_PUBLIC_INPUTS: usize = 12;
const BN254_FR_MODULUS_LE: [u8; 32] = [
    0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8, 0x33, 0x28,
    0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
];

#[derive(Debug, Error)]
pub enum Groth16LinkError {
    #[error("crypto failure: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("ark serialization failure: {0}")]
    ArkSerialization(#[from] ark_serialize_06::SerializationError),
    #[error("invalid statement: {0}")]
    InvalidStatement(&'static str),
    #[error("proof failure: {0}")]
    Proof(String),
    #[error("witness generation failure: {0}")]
    Witness(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtlcDlogLinkStatement {
    pub point: PointBytes,
    pub payment_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtlcDlogLinkWitness {
    pub scalar: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtlcDlogLinkProof {
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtlcDlogLinkBench {
    pub config_ms: u128,
    pub witness_ms: u128,
    pub prove_ms: u128,
    pub verify_ms: u128,
    pub proof_bytes: usize,
    pub statement_bytes: usize,
    pub groth16_public_inputs: usize,
    pub diagnostic_public_json_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Groth16ArtifactManifest {
    pub circuit_id: String,
    pub scheme: String,
    pub proof_system: String,
    pub curve: String,
    pub r1cs_sha256: String,
    pub wasm_sha256: String,
    pub proving_key_sha256: String,
    pub verifying_key_sha256: String,
}

#[derive(Clone, Debug)]
pub struct Groth16Artifacts {
    pub wasm: PathBuf,
    pub r1cs: PathBuf,
    pub proving_key: PathBuf,
    pub verifying_key: PathBuf,
    pub manifest: PathBuf,
}

pub struct LoadedGroth16Artifacts {
    pub wasm: PathBuf,
    pub r1cs: PathBuf,
    pub proving_key: ProvingKey<Bn254>,
    pub verifying_key: VerifyingKey<Bn254>,
    pub prepared_verifying_key: PreparedVerifyingKey<Bn254>,
    pub manifest: Groth16ArtifactManifest,
}

pub fn payment_hash_for_scalar(scalar: &Scalar) -> [u8; 32] {
    Sha256::digest(scalar_to_bytes(scalar)).into()
}

pub fn statement_for_scalar(scalar: &Scalar) -> HtlcDlogLinkStatement {
    HtlcDlogLinkStatement {
        point: PointBytes::compressed(&point_from_scalar(scalar)),
        payment_hash: payment_hash_for_scalar(scalar),
    }
}

pub fn witness_for_scalar(scalar: &Scalar) -> HtlcDlogLinkWitness {
    HtlcDlogLinkWitness {
        scalar: ScalarBytes::encode(scalar),
    }
}

pub fn validate_witness(
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(), Groth16LinkError> {
    let scalar = witness.scalar.decode()?;
    if bool::from(scalar.is_zero()) {
        return Err(Groth16LinkError::InvalidStatement("zero scalar witness"));
    }
    if PointBytes::compressed(&point_from_scalar(&scalar)) != statement.point {
        return Err(Groth16LinkError::InvalidStatement(
            "scalar does not match public point",
        ));
    }
    if payment_hash_for_scalar(&scalar) != statement.payment_hash {
        return Err(Groth16LinkError::InvalidStatement(
            "scalar does not match payment hash",
        ));
    }
    Ok(())
}

pub fn circom_input_json(
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<Value, Groth16LinkError> {
    validate_witness(statement, witness)?;
    let scalar = witness.scalar.decode()?;
    let scalar_bytes = scalar_to_bytes(&scalar);
    let point = statement.point.decode()?;
    let affine = AffinePoint::from(point);
    if bool::from(affine.is_identity()) {
        return Err(Groth16LinkError::InvalidStatement("identity point"));
    }
    let encoded = affine.to_encoded_point(false);
    let x: [u8; 32] = encoded.as_bytes()[1..33]
        .try_into()
        .expect("uncompressed x-coordinate is 32 bytes");
    let y: [u8; 32] = encoded.as_bytes()[33..65]
        .try_into()
        .expect("uncompressed y-coordinate is 32 bytes");

    Ok(json!({
        "w": limbs64_le(&scalar_bytes).map(|limb| limb.to_string()),
        "x": limbs64_le(&x).map(|limb| limb.to_string()),
        "y": limbs64_le(&y).map(|limb| limb.to_string()),
        "h": limbs64_le(&statement.payment_hash).map(|limb| limb.to_string()),
    }))
}

pub fn write_circom_input(
    path: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(), Groth16LinkError> {
    let input = circom_input_json(statement, witness)?;
    fs::write(path, serde_json::to_vec_pretty(&input)?)?;
    Ok(())
}

pub fn setup_with_arkworks(
    wasm: impl AsRef<Path>,
    r1cs: impl AsRef<Path>,
    proving_key: impl AsRef<Path>,
    verifying_key: impl AsRef<Path>,
) -> Result<(), Groth16LinkError> {
    let cfg = circom_config(wasm, r1cs)?;
    let builder = CircomBuilder::new(cfg);
    let mut rng = thread_rng();
    let params = Groth16::<Bn254, CircomReduction>::generate_random_parameters_with_reduction(
        builder.setup(),
        &mut rng,
    )
    .map_err(|err| Groth16LinkError::Proof(err.to_string()))?;

    write_arkworks_key(proving_key, &params)?;
    write_arkworks_key(verifying_key, &params.vk)?;
    Ok(())
}

pub fn artifact_manifest(
    artifacts: &Groth16Artifacts,
) -> Result<Groth16ArtifactManifest, Groth16LinkError> {
    Ok(Groth16ArtifactManifest {
        circuit_id: HTLC_DLOG_LINK_CIRCUIT_ID.to_owned(),
        scheme: String::from_utf8_lossy(HTLC_DLOG_LINK_SCHEME).into_owned(),
        proof_system: "Groth16".to_owned(),
        curve: "BN254".to_owned(),
        r1cs_sha256: file_sha256_hex(&artifacts.r1cs)?,
        wasm_sha256: file_sha256_hex(&artifacts.wasm)?,
        proving_key_sha256: file_sha256_hex(&artifacts.proving_key)?,
        verifying_key_sha256: file_sha256_hex(&artifacts.verifying_key)?,
    })
}

pub fn write_artifact_manifest(
    path: impl AsRef<Path>,
    artifacts: &Groth16Artifacts,
) -> Result<(), Groth16LinkError> {
    let manifest = artifact_manifest(artifacts)?;
    fs::write(path, serde_json::to_vec_pretty(&manifest)?)?;
    Ok(())
}

pub fn read_artifact_manifest(
    path: impl AsRef<Path>,
) -> Result<Groth16ArtifactManifest, Groth16LinkError> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub fn verify_artifact_manifest(
    manifest: &Groth16ArtifactManifest,
    artifacts: &Groth16Artifacts,
) -> Result<bool, Groth16LinkError> {
    Ok(manifest == &artifact_manifest(artifacts)?)
}

pub fn verify_artifacts_against_manifest(
    artifacts: &Groth16Artifacts,
) -> Result<Groth16ArtifactManifest, Groth16LinkError> {
    let manifest = read_artifact_manifest(&artifacts.manifest)?;
    validate_manifest_identity(&manifest)?;
    if !verify_artifact_manifest(&manifest, artifacts)? {
        return Err(Groth16LinkError::Proof(
            "Groth16 artifact manifest does not match circuit/key files".to_owned(),
        ));
    }
    Ok(manifest)
}

pub fn verify_verifying_key_against_manifest(
    verifying_key: impl AsRef<Path>,
    manifest: impl AsRef<Path>,
) -> Result<Groth16ArtifactManifest, Groth16LinkError> {
    let manifest = read_artifact_manifest(manifest)?;
    validate_manifest_identity(&manifest)?;
    if manifest.verifying_key_sha256 != file_sha256_hex(verifying_key)? {
        return Err(Groth16LinkError::Proof(
            "Groth16 verifying key does not match manifest".to_owned(),
        ));
    }
    Ok(manifest)
}

pub fn prove_with_arkworks(
    artifacts: &Groth16Artifacts,
    work_dir: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(HtlcDlogLinkProof, HtlcDlogLinkBench), Groth16LinkError> {
    let loaded = load_arkworks_artifacts(artifacts)?;
    prove_with_loaded_arkworks(&loaded, work_dir, statement, witness)
}

pub fn load_arkworks_artifacts(
    artifacts: &Groth16Artifacts,
) -> Result<LoadedGroth16Artifacts, Groth16LinkError> {
    let manifest = verify_artifacts_against_manifest(artifacts)?;
    let verifying_key: VerifyingKey<Bn254> = read_arkworks_key(&artifacts.verifying_key)?;
    let prepared_verifying_key = prepare_verifying_key(&verifying_key);
    Ok(LoadedGroth16Artifacts {
        wasm: artifacts.wasm.clone(),
        r1cs: artifacts.r1cs.clone(),
        proving_key: read_arkworks_key(&artifacts.proving_key)?,
        verifying_key,
        prepared_verifying_key,
        manifest,
    })
}

pub fn prove_with_loaded_arkworks(
    artifacts: &LoadedGroth16Artifacts,
    work_dir: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(HtlcDlogLinkProof, HtlcDlogLinkBench), Groth16LinkError> {
    let work_dir = work_dir.as_ref();
    fs::create_dir_all(work_dir)?;

    let config_start = Instant::now();
    let builder = circom_builder(&artifacts.wasm, &artifacts.r1cs, statement, witness)?;
    let config_time = config_start.elapsed();

    let witness_start = Instant::now();
    let circom = builder
        .build()
        .map_err(|err| Groth16LinkError::Proof(err.to_string()))?;
    let public_inputs = circom
        .get_public_inputs()
        .ok_or(Groth16LinkError::Proof("missing public inputs".to_owned()))?;
    let witness_time = witness_start.elapsed();

    let prove_start = Instant::now();
    let mut rng = thread_rng();
    let proof = Groth16::<Bn254, CircomReduction>::create_random_proof_with_reduction(
        circom,
        &artifacts.proving_key,
        &mut rng,
    )
    .map_err(|err| Groth16LinkError::Proof(err.to_string()))?;
    let prove_time = prove_start.elapsed();

    let verify_start = Instant::now();
    let verified = verify_with_prepared_arkworks_vk(
        &artifacts.prepared_verifying_key,
        &public_inputs,
        &proof,
    )?;
    if !verified {
        return Err(Groth16LinkError::Proof(
            "generated proof did not verify".to_owned(),
        ));
    }
    let verify_time = verify_start.elapsed();

    let proof_raw = serialize_arkworks_object(&proof)?;
    let public_input_strings = public_inputs
        .iter()
        .map(|input| input.into_bigint().to_string())
        .collect::<Vec<_>>();
    fs::write(work_dir.join("proof.bin"), &proof_raw)?;
    fs::write(
        work_dir.join("public.json"),
        serde_json::to_vec_pretty(&public_input_strings)?,
    )?;

    let proof = HtlcDlogLinkProof {
        proof: proof_raw.clone(),
    };
    let bench = HtlcDlogLinkBench {
        config_ms: millis(config_time),
        witness_ms: millis(witness_time),
        prove_ms: millis(prove_time),
        verify_ms: millis(verify_time),
        proof_bytes: proof_raw.len(),
        statement_bytes: HTLC_DLOG_LINK_STATEMENT_BYTES,
        groth16_public_inputs: HTLC_DLOG_LINK_PUBLIC_INPUTS,
        diagnostic_public_json_bytes: fs::metadata(work_dir.join("public.json"))?.len() as usize,
    };
    Ok((proof, bench))
}

pub fn prove_with_cpp_witness(
    artifacts: &Groth16Artifacts,
    cpp_witness_binary: impl AsRef<Path>,
    work_dir: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(HtlcDlogLinkProof, HtlcDlogLinkBench), Groth16LinkError> {
    let loaded = load_arkworks_artifacts(artifacts)?;
    prove_with_loaded_cpp_witness(&loaded, cpp_witness_binary, work_dir, statement, witness)
}

pub fn prove_with_loaded_cpp_witness(
    artifacts: &LoadedGroth16Artifacts,
    cpp_witness_binary: impl AsRef<Path>,
    work_dir: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(HtlcDlogLinkProof, HtlcDlogLinkBench), Groth16LinkError> {
    validate_witness(statement, witness)?;
    let work_dir = work_dir.as_ref();
    fs::create_dir_all(work_dir)?;

    let config_start = Instant::now();
    let builder = CircomBuilder::new(circom_config(&artifacts.wasm, &artifacts.r1cs)?);
    let mut circom = builder.setup();
    let config_time = config_start.elapsed();

    let input_path = work_dir.join("input.json");
    let witness_path = work_dir.join("witness_cpp.wtns");
    write_circom_input(&input_path, statement, witness)?;

    let witness_start = Instant::now();
    run_cpp_witness_binary(cpp_witness_binary, &input_path, &witness_path)?;
    circom.witness = Some(read_wtns_bn254(&witness_path)?);
    let generated_public_inputs = circom
        .get_public_inputs()
        .ok_or(Groth16LinkError::Proof("missing public inputs".to_owned()))?;
    let expected_inputs = public_inputs(statement)?;
    if generated_public_inputs != expected_inputs {
        return Err(Groth16LinkError::Witness(
            "C++ witness public inputs do not match statement".to_owned(),
        ));
    }
    let witness_time = witness_start.elapsed();

    let prove_start = Instant::now();
    let mut rng = thread_rng();
    let proof = Groth16::<Bn254, CircomReduction>::create_random_proof_with_reduction(
        circom,
        &artifacts.proving_key,
        &mut rng,
    )
    .map_err(|err| Groth16LinkError::Proof(err.to_string()))?;
    let prove_time = prove_start.elapsed();

    let verify_start = Instant::now();
    let verified = verify_with_prepared_arkworks_vk(
        &artifacts.prepared_verifying_key,
        &generated_public_inputs,
        &proof,
    )?;
    if !verified {
        return Err(Groth16LinkError::Proof(
            "generated proof did not verify".to_owned(),
        ));
    }
    let verify_time = verify_start.elapsed();

    let proof_raw = serialize_arkworks_object(&proof)?;
    let public_input_strings = generated_public_inputs
        .iter()
        .map(|input| input.into_bigint().to_string())
        .collect::<Vec<_>>();
    fs::write(work_dir.join("proof.bin"), &proof_raw)?;
    fs::write(
        work_dir.join("public.json"),
        serde_json::to_vec_pretty(&public_input_strings)?,
    )?;

    let proof = HtlcDlogLinkProof {
        proof: proof_raw.clone(),
    };
    let bench = HtlcDlogLinkBench {
        config_ms: millis(config_time),
        witness_ms: millis(witness_time),
        prove_ms: millis(prove_time),
        verify_ms: millis(verify_time),
        proof_bytes: proof_raw.len(),
        statement_bytes: HTLC_DLOG_LINK_STATEMENT_BYTES,
        groth16_public_inputs: HTLC_DLOG_LINK_PUBLIC_INPUTS,
        diagnostic_public_json_bytes: fs::metadata(work_dir.join("public.json"))?.len() as usize,
    };
    Ok((proof, bench))
}

#[cfg(test)]
fn verify_proof_with_arkworks(
    verifying_key: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    proof: &HtlcDlogLinkProof,
) -> Result<bool, Groth16LinkError> {
    let vk: VerifyingKey<Bn254> = read_arkworks_key(verifying_key)?;
    let proof: Proof<Bn254> = deserialize_arkworks_object(&proof.proof)?;
    let inputs = public_inputs(statement)?;
    verify_with_arkworks_vk(&vk, &inputs, &proof)
}

pub fn verify_proof_with_artifacts(
    artifacts: &Groth16Artifacts,
    statement: &HtlcDlogLinkStatement,
    proof: &HtlcDlogLinkProof,
) -> Result<bool, Groth16LinkError> {
    let _manifest =
        verify_verifying_key_against_manifest(&artifacts.verifying_key, &artifacts.manifest)?;
    let verifying_key: VerifyingKey<Bn254> = read_arkworks_key(&artifacts.verifying_key)?;
    let prepared_verifying_key = prepare_verifying_key(&verifying_key);
    let proof: Proof<Bn254> = deserialize_arkworks_object(&proof.proof)?;
    let inputs = public_inputs(statement)?;
    verify_with_prepared_arkworks_vk(&prepared_verifying_key, &inputs, &proof)
}

pub fn verify_proof_with_loaded_arkworks(
    artifacts: &LoadedGroth16Artifacts,
    statement: &HtlcDlogLinkStatement,
    proof: &HtlcDlogLinkProof,
) -> Result<bool, Groth16LinkError> {
    let proof: Proof<Bn254> = deserialize_arkworks_object(&proof.proof)?;
    let inputs = public_inputs(statement)?;
    verify_with_prepared_arkworks_vk(&artifacts.prepared_verifying_key, &inputs, &proof)
}

pub fn limbs64_le(bytes_be: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (index, limb) in out.iter_mut().enumerate() {
        let start = 32 - (index + 1) * 8;
        *limb = u64::from_be_bytes(
            bytes_be[start..start + 8]
                .try_into()
                .expect("limb slice is 8 bytes"),
        );
    }
    out
}

fn circom_config(
    wasm: impl AsRef<Path>,
    r1cs: impl AsRef<Path>,
) -> Result<CircomConfig<Fr>, Groth16LinkError> {
    CircomConfig::<Fr>::new(wasm, r1cs).map_err(|err| Groth16LinkError::Proof(err.to_string()))
}

fn circom_builder(
    wasm: impl AsRef<Path>,
    r1cs: impl AsRef<Path>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<CircomBuilder<Fr>, Groth16LinkError> {
    validate_witness(statement, witness)?;
    let mut builder = CircomBuilder::new(circom_config(wasm, r1cs)?);
    push_public_and_private_inputs(&mut builder, statement, witness)?;
    Ok(builder)
}

fn push_public_and_private_inputs(
    builder: &mut CircomBuilder<Fr>,
    statement: &HtlcDlogLinkStatement,
    witness: &HtlcDlogLinkWitness,
) -> Result<(), Groth16LinkError> {
    let scalar = witness.scalar.decode()?;
    for limb in limbs64_le(&scalar_to_bytes(&scalar)) {
        builder.push_input("w", limb);
    }

    let (x, y) = point_coordinate_bytes(statement)?;
    for limb in limbs64_le(&x) {
        builder.push_input("x", limb);
    }
    for limb in limbs64_le(&y) {
        builder.push_input("y", limb);
    }
    for limb in limbs64_le(&statement.payment_hash) {
        builder.push_input("h", limb);
    }
    Ok(())
}

fn public_inputs(statement: &HtlcDlogLinkStatement) -> Result<Vec<Fr>, Groth16LinkError> {
    let (x, y) = point_coordinate_bytes(statement)?;
    let inputs = limbs64_le(&x)
        .into_iter()
        .chain(limbs64_le(&y))
        .chain(limbs64_le(&statement.payment_hash))
        .map(Fr::from)
        .collect();
    Ok(inputs)
}

fn point_coordinate_bytes(
    statement: &HtlcDlogLinkStatement,
) -> Result<([u8; 32], [u8; 32]), Groth16LinkError> {
    let point = statement.point.decode()?;
    let affine = AffinePoint::from(point);
    if bool::from(affine.is_identity()) {
        return Err(Groth16LinkError::InvalidStatement("identity point"));
    }
    let encoded = affine.to_encoded_point(false);
    let x = encoded.as_bytes()[1..33]
        .try_into()
        .expect("uncompressed x-coordinate is 32 bytes");
    let y = encoded.as_bytes()[33..65]
        .try_into()
        .expect("uncompressed y-coordinate is 32 bytes");
    Ok((x, y))
}

#[cfg(test)]
fn verify_with_arkworks_vk(
    vk: &VerifyingKey<Bn254>,
    public_inputs: &[Fr],
    proof: &Proof<Bn254>,
) -> Result<bool, Groth16LinkError> {
    let pvk = prepare_verifying_key(vk);
    verify_with_prepared_arkworks_vk(&pvk, public_inputs, proof)
}

fn verify_with_prepared_arkworks_vk(
    pvk: &PreparedVerifyingKey<Bn254>,
    public_inputs: &[Fr],
    proof: &Proof<Bn254>,
) -> Result<bool, Groth16LinkError> {
    Groth16::<Bn254>::verify_proof(pvk, proof, public_inputs)
        .map_err(|err| Groth16LinkError::Proof(err.to_string()))
}

fn run_cpp_witness_binary(
    cpp_witness_binary: impl AsRef<Path>,
    input_path: &Path,
    witness_path: &Path,
) -> Result<(), Groth16LinkError> {
    let output = Command::new(cpp_witness_binary.as_ref())
        .arg(input_path)
        .arg(witness_path)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(Groth16LinkError::Witness(format!(
        "C++ witness binary failed with status {:?}; stdout: {}; stderr: {}",
        output.status.code(),
        stdout.trim(),
        stderr.trim()
    )))
}

fn read_wtns_bn254(path: impl AsRef<Path>) -> Result<Vec<Fr>, Groth16LinkError> {
    let bytes = fs::read(path)?;
    let mut cursor = Cursor::new(bytes.as_slice());
    let mut magic = [0u8; 4];
    cursor.read_exact(&mut magic)?;
    if &magic != b"wtns" {
        return Err(Groth16LinkError::Witness(
            "invalid witness file magic".to_owned(),
        ));
    }
    let version = read_u32_le(&mut cursor)?;
    if version != 2 {
        return Err(Groth16LinkError::Witness(format!(
            "unsupported witness file version {version}"
        )));
    }
    let section_count = read_u32_le(&mut cursor)?;
    let mut field_byte_len = None;
    let mut witness_count = None;
    let mut witness_values = None;

    for _ in 0..section_count {
        let section_type = read_u32_le(&mut cursor)?;
        let section_len = read_u64_le(&mut cursor)?;
        let section_start = cursor.position();
        match section_type {
            1 => {
                let n8 = read_u32_le(&mut cursor)?;
                if n8 != BN254_FR_MODULUS_LE.len() as u32 {
                    return Err(Groth16LinkError::Witness(format!(
                        "unexpected witness field byte length {n8}"
                    )));
                }
                let mut prime = vec![0u8; n8 as usize];
                cursor.read_exact(&mut prime)?;
                if prime.as_slice() != BN254_FR_MODULUS_LE {
                    return Err(Groth16LinkError::Witness(
                        "witness field modulus is not BN254 Fr".to_owned(),
                    ));
                }
                let count = read_u32_le(&mut cursor)?;
                field_byte_len = Some(n8 as usize);
                witness_count = Some(count as usize);
            }
            2 => {
                let n8 = field_byte_len.ok_or_else(|| {
                    Groth16LinkError::Witness(
                        "witness data section appeared before header section".to_owned(),
                    )
                })?;
                let count = witness_count.ok_or_else(|| {
                    Groth16LinkError::Witness(
                        "witness count missing before data section".to_owned(),
                    )
                })?;
                if section_len != (n8 * count) as u64 {
                    return Err(Groth16LinkError::Witness(format!(
                        "witness data section has length {section_len}, expected {}",
                        n8 * count
                    )));
                }
                let mut values = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut limb = vec![0u8; n8];
                    cursor.read_exact(&mut limb)?;
                    values.push(Fr::from_le_bytes_mod_order(&limb));
                }
                witness_values = Some(values);
            }
            _ => {
                cursor.set_position(section_start + section_len);
            }
        }
        if cursor.position() != section_start + section_len {
            return Err(Groth16LinkError::Witness(format!(
                "witness section {section_type} length mismatch"
            )));
        }
    }

    witness_values.ok_or_else(|| Groth16LinkError::Witness("missing witness data".to_owned()))
}

fn read_u32_le(cursor: &mut Cursor<&[u8]>) -> Result<u32, Groth16LinkError> {
    let mut bytes = [0u8; 4];
    cursor.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(cursor: &mut Cursor<&[u8]>) -> Result<u64, Groth16LinkError> {
    let mut bytes = [0u8; 8];
    cursor.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn write_arkworks_key<T: CanonicalSerialize>(
    path: impl AsRef<Path>,
    object: &T,
) -> Result<(), Groth16LinkError> {
    let mut out = Vec::new();
    object.serialize_uncompressed(&mut out)?;
    fs::write(path, out)?;
    Ok(())
}

fn read_arkworks_key<T: CanonicalDeserialize>(
    path: impl AsRef<Path>,
) -> Result<T, Groth16LinkError> {
    Ok(T::deserialize_uncompressed_unchecked(&fs::read(path)?[..])?)
}

fn serialize_arkworks_object<T: CanonicalSerialize>(
    object: &T,
) -> Result<Vec<u8>, Groth16LinkError> {
    let mut out = Vec::new();
    object.serialize_compressed(&mut out)?;
    Ok(out)
}

fn deserialize_arkworks_object<T: CanonicalDeserialize>(
    bytes: &[u8],
) -> Result<T, Groth16LinkError> {
    Ok(T::deserialize_compressed(bytes)?)
}

fn file_sha256_hex(path: impl AsRef<Path>) -> Result<String, Groth16LinkError> {
    let mut hasher = Sha256::new();
    hasher.update(fs::read(path)?);
    Ok(hex::encode(hasher.finalize()))
}

fn validate_manifest_identity(manifest: &Groth16ArtifactManifest) -> Result<(), Groth16LinkError> {
    if manifest.circuit_id != HTLC_DLOG_LINK_CIRCUIT_ID
        || manifest.scheme != String::from_utf8_lossy(HTLC_DLOG_LINK_SCHEME)
        || manifest.proof_system != "Groth16"
        || manifest.curve != "BN254"
    {
        return Err(Groth16LinkError::Proof(
            "Groth16 artifact manifest has unexpected circuit identity".to_owned(),
        ));
    }
    Ok(())
}

fn millis(duration: Duration) -> u128 {
    duration.as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    use ag_crypto::{sample_scalar, scalar_to_bytes};
    use rand_core::OsRng;
    use tempfile::TempDir;

    #[test]
    fn circom_input_matches_scalar_point_and_hash() {
        let scalar = sample_scalar(&mut OsRng);
        let statement = statement_for_scalar(&scalar);
        let witness = witness_for_scalar(&scalar);
        let input = circom_input_json(&statement, &witness).expect("valid input");

        assert_eq!(input["w"].as_array().expect("w limbs").len(), 4);
        assert_eq!(input["x"].as_array().expect("x limbs").len(), 4);
        assert_eq!(input["y"].as_array().expect("y limbs").len(), 4);
        assert_eq!(input["h"].as_array().expect("hash limbs").len(), 4);
    }

    #[test]
    fn rejects_mismatched_hash() {
        let scalar = sample_scalar(&mut OsRng);
        let mut statement = statement_for_scalar(&scalar);
        statement.payment_hash[0] ^= 1;
        let witness = witness_for_scalar(&scalar);
        assert!(validate_witness(&statement, &witness).is_err());
    }

    #[test]
    fn known_scalar_one_vector_matches_rust_encoding() {
        let scalar = Scalar::from(1u64);
        let statement = statement_for_scalar(&scalar);
        let witness = witness_for_scalar(&scalar);
        let input = circom_input_json(&statement, &witness).expect("valid input");

        assert_eq!(
            hex::encode(scalar_to_bytes(&scalar)),
            "0000000000000000000000000000000000000000000000000000000000000001"
        );
        assert_eq!(
            hex::encode(statement.point.0),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(
            hex::encode(statement.payment_hash),
            "ec4916dd28fc4c10d78e287ca5d9cc51ee1ae73cbfde08c6b37324cbfaac8bc5"
        );
        assert_eq!(
            input["w"],
            json!(["1", "0", "0", "0"]),
            "Circom input uses little-endian 64-bit limbs"
        );
    }

    #[test]
    #[ignore = "requires target/ln-link-groth16 artifacts from scripts/build_artifacts.sh"]
    fn groth16_proof_rejects_mutated_statement_proof_and_vk() {
        let Some(artifacts) = local_test_artifacts() else {
            panic!(
                "missing Groth16 artifacts; run crates/ag-ln-link-groth16/scripts/build_artifacts.sh"
            );
        };
        let loaded = load_arkworks_artifacts(&artifacts).expect("load artifacts");
        let work = TempDir::new().expect("tempdir");
        let scalar = sample_scalar(&mut OsRng);
        let statement = statement_for_scalar(&scalar);
        let witness = witness_for_scalar(&scalar);
        let (proof, _) = prove_with_loaded_arkworks(&loaded, work.path(), &statement, &witness)
            .expect("valid proof");

        assert!(
            verify_proof_with_arkworks(&artifacts.verifying_key, &statement, &proof)
                .expect("valid verification")
        );

        let other_scalar = scalar + Scalar::from(1u64);
        let wrong_point = HtlcDlogLinkStatement {
            point: statement_for_scalar(&other_scalar).point,
            payment_hash: statement.payment_hash,
        };
        assert!(!verify_or_false(
            &artifacts.verifying_key,
            &wrong_point,
            &proof
        ));

        let mut wrong_hash = statement.clone();
        wrong_hash.payment_hash[0] ^= 1;
        assert!(!verify_or_false(
            &artifacts.verifying_key,
            &wrong_hash,
            &proof
        ));

        let mut mutated_proof = proof.clone();
        mutated_proof.proof[0] ^= 1;
        assert!(!verify_or_false(
            &artifacts.verifying_key,
            &statement,
            &mutated_proof
        ));

        let bad_vk_dir = TempDir::new().expect("tempdir");
        let bad_vk = bad_vk_dir.path().join("bad.vk.bin");
        let mut vk_bytes = fs::read(&artifacts.verifying_key).expect("read vk");
        vk_bytes[0] ^= 1;
        fs::write(&bad_vk, vk_bytes).expect("write bad vk");
        assert!(!verify_or_false(&bad_vk, &statement, &proof));
    }

    fn verify_or_false(
        verifying_key: impl AsRef<Path>,
        statement: &HtlcDlogLinkStatement,
        proof: &HtlcDlogLinkProof,
    ) -> bool {
        verify_proof_with_arkworks(verifying_key, statement, proof).unwrap_or(false)
    }

    fn local_test_artifacts() -> Option<Groth16Artifacts> {
        let build_dir = env::var_os("AG_LN_LINK_GROTH16_ARTIFACT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join("target/ln-link-groth16")
            });
        let artifacts = Groth16Artifacts {
            wasm: build_dir.join("htlc_dlog_link_v1_js/htlc_dlog_link_v1.wasm"),
            r1cs: build_dir.join("htlc_dlog_link_v1.r1cs"),
            proving_key: build_dir.join("htlc_dlog_link_v1.pk.bin"),
            verifying_key: build_dir.join("htlc_dlog_link_v1.vk.bin"),
            manifest: build_dir.join("htlc_dlog_link_v1.manifest.json"),
        };
        [
            &artifacts.wasm,
            &artifacts.r1cs,
            &artifacts.proving_key,
            &artifacts.verifying_key,
        ]
        .iter()
        .all(|path| path.exists())
        .then_some(artifacts)
    }
}
