use std::{env, path::PathBuf};

use ag_ln_link_groth16::{Groth16Artifacts, setup_with_arkworks, write_artifact_manifest};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = env::current_dir()?;
    let build_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/ln-link-groth16"));

    let wasm = build_dir.join("htlc_dlog_link_v1_js/htlc_dlog_link_v1.wasm");
    let r1cs = build_dir.join("htlc_dlog_link_v1.r1cs");
    let proving_key = build_dir.join("htlc_dlog_link_v1.pk.bin");
    let verifying_key = build_dir.join("htlc_dlog_link_v1.vk.bin");
    let manifest = build_dir.join("htlc_dlog_link_v1.manifest.json");

    setup_with_arkworks(&wasm, &r1cs, &proving_key, &verifying_key)?;
    write_artifact_manifest(
        &manifest,
        &Groth16Artifacts {
            wasm: wasm.clone(),
            r1cs: r1cs.clone(),
            proving_key: proving_key.clone(),
            verifying_key: verifying_key.clone(),
            manifest: manifest.clone(),
        },
    )?;

    println!("proving_key={}", proving_key.display());
    println!("verifying_key={}", verifying_key.display());
    println!("manifest={}", manifest.display());

    Ok(())
}
