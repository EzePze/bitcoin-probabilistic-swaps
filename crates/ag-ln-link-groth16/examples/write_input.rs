use std::{env, path::PathBuf};

use ag_crypto::sample_scalar;
use ag_ln_link_groth16::{statement_for_scalar, witness_for_scalar, write_circom_input};
use rand_core::OsRng;

fn main() {
    let output = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/ln-link-groth16/input.json"));
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent).expect("create output directory");
    }

    let scalar = sample_scalar(&mut OsRng);
    let statement = statement_for_scalar(&scalar);
    let witness = witness_for_scalar(&scalar);
    write_circom_input(&output, &statement, &witness).expect("write circom input");

    println!("input_json={}", output.display());
    println!("point={}", hex::encode(statement.point.0));
    println!("payment_hash={}", hex::encode(statement.payment_hash));
}
