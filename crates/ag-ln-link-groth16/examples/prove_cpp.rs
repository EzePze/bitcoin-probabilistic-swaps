use std::{env, path::PathBuf, time::Instant};

use ag_crypto::sample_scalar;
use ag_ln_link_groth16::{
    Groth16Artifacts, load_arkworks_artifacts, prove_with_loaded_cpp_witness, statement_for_scalar,
    witness_for_scalar,
};
use rand_core::OsRng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = env::current_dir()?;
    let build_dir = root.join("target/ln-link-groth16");
    let run_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| build_dir.join("cpp-run"));
    let cpp_witness = env::var_os("AG_LN_LINK_GROTH16_CPP_WITNESS")
        .map(PathBuf::from)
        .unwrap_or_else(|| build_dir.join("htlc_dlog_link_v1_cpp/htlc_dlog_link_v1"));

    let artifacts = Groth16Artifacts {
        wasm: build_dir.join("htlc_dlog_link_v1_js/htlc_dlog_link_v1.wasm"),
        r1cs: build_dir.join("htlc_dlog_link_v1.r1cs"),
        proving_key: build_dir.join("htlc_dlog_link_v1.pk.bin"),
        verifying_key: build_dir.join("htlc_dlog_link_v1.vk.bin"),
        manifest: build_dir.join("htlc_dlog_link_v1.manifest.json"),
    };

    let load_start = Instant::now();
    let loaded = load_arkworks_artifacts(&artifacts)?;
    let load_ms = load_start.elapsed().as_millis();

    let scalar = sample_scalar(&mut OsRng);
    let statement = statement_for_scalar(&scalar);
    let witness = witness_for_scalar(&scalar);
    let (_proof, bench) =
        prove_with_loaded_cpp_witness(&loaded, cpp_witness, run_dir, &statement, &witness)?;

    println!("backend=circom-cpp-witness+arkworks-groth16");
    println!("load_ms={load_ms}");
    println!("config_ms={}", bench.config_ms);
    println!("witness_ms={}", bench.witness_ms);
    println!("prove_ms={}", bench.prove_ms);
    println!("verify_ms={}", bench.verify_ms);
    println!("proof_bytes={}", bench.proof_bytes);
    println!("statement_bytes={}", bench.statement_bytes);
    println!("groth16_public_inputs={}", bench.groth16_public_inputs);
    println!(
        "diagnostic_public_json_bytes={}",
        bench.diagnostic_public_json_bytes
    );

    Ok(())
}
