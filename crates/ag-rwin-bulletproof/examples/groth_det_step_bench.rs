use std::env;

use ag_crypto::{fixed_width_bits, point_from_scalar, sample_scalar, tagged_hash};
use ag_rwin_bulletproof::{
    GrothDetRelationConfig, bulletproof_bucket_size,
    groth_det_relation_multiplier_count_with_config, profile_bulletproof_groth_det,
    profile_verify_bulletproof_groth_det,
};
use ag_rwin_core::groth_det_oprf_eval;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn parse_ell_values() -> Vec<u8> {
    let mut values = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--ell" {
            values = args.next().map(|raw| {
                raw.split(',')
                    .filter_map(|item| item.parse::<u8>().ok())
                    .collect::<Vec<_>>()
            });
        }
    }
    values.unwrap_or_else(|| vec![1, 8, 16])
}

fn sweep_windows_requested() -> bool {
    env::args().any(|arg| arg == "--sweep-windows")
}

fn main() {
    let ell_values = parse_ell_values();

    if sweep_windows_requested() {
        println!("ell,fixed_window,variable_window,multipliers,padded_multipliers");
        for ell in ell_values {
            let sid = tagged_hash(b"AG/groth-det-step-bench/sid", &[ell]);
            let mut seed_rng =
                ChaCha20Rng::from_seed(tagged_hash(b"AG/groth-det-step-bench/rng", &[ell]));
            let sk = sample_scalar(&mut seed_rng);
            let pk = point_from_scalar(&sk);
            let target = fixed_width_bits(7, ell);
            let y_win =
                groth_det_oprf_eval(&sid, &sk, &target, ell as u16).expect("groth det eval");
            let y_win_point = point_from_scalar(&y_win);
            for fixed_window in 2..=5 {
                for variable_window in 2..=5 {
                    let multipliers = groth_det_relation_multiplier_count_with_config(
                        &sid,
                        &pk,
                        &y_win_point,
                        ell,
                        &sk,
                        &target,
                        GrothDetRelationConfig {
                            fixed_base_window_bits: fixed_window,
                            variable_base_window_bits: variable_window,
                        },
                    )
                    .expect("relation count");
                    println!(
                        "{ell},{fixed_window},{variable_window},{multipliers},{}",
                        bulletproof_bucket_size(multipliers)
                    );
                }
            }
        }
        return;
    }

    println!(
        "ell,input_ms,transcript_ms,relation_bits_selectors_ms,relation_bits_selectors_muls,relation_tweak_scan_ms,relation_tweak_scan_muls,relation_valid_point_ms,relation_valid_point_muls,relation_pk_check_ms,relation_pk_check_muls,relation_shared_hash_ms,relation_shared_hash_muls,relation_ywin_public_ms,relation_ywin_public_muls,relation_total_ms,gens_ms,prove_ms,serialize_ms,prove_total_ms,verify_parse_ms,verify_transcript_ms,verify_relation_bits_selectors_ms,verify_relation_bits_selectors_muls,verify_relation_tweak_scan_ms,verify_relation_tweak_scan_muls,verify_relation_valid_point_ms,verify_relation_valid_point_muls,verify_relation_pk_check_ms,verify_relation_pk_check_muls,verify_relation_shared_hash_ms,verify_relation_shared_hash_muls,verify_relation_ywin_public_ms,verify_relation_ywin_public_muls,verify_relation_total_ms,verify_gens_ms,verify_ms,verify_total_ms,multipliers,padded_multipliers"
    );

    for ell in ell_values {
        let sid = tagged_hash(b"AG/groth-det-step-bench/sid", &[ell]);
        let mut seed_rng =
            ChaCha20Rng::from_seed(tagged_hash(b"AG/groth-det-step-bench/rng", &[ell]));
        let sk = sample_scalar(&mut seed_rng);
        let pk = point_from_scalar(&sk);
        let target = fixed_width_bits(7, ell);
        let y_win = groth_det_oprf_eval(&sid, &sk, &target, ell as u16).expect("groth det eval");
        let y_win_point = point_from_scalar(&y_win);

        let mut prove_rng =
            ChaCha20Rng::from_seed(tagged_hash(b"AG/groth-det-step-bench/prove", &[ell]));
        let (proof, prove) = profile_bulletproof_groth_det(
            &sid,
            &pk,
            &y_win_point,
            ell,
            &sk,
            &target,
            &mut prove_rng,
        )
        .expect("prove profile");
        let verify = profile_verify_bulletproof_groth_det(&sid, &pk, &y_win_point, ell, &proof)
            .expect("verify profile");

        println!(
            "{ell},{:.3},{:.3},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{},{:.3},{:.3},{:.3},{:.3},{},{}",
            prove.input_ms,
            prove.transcript_init_ms,
            prove.relation.bits_and_selectors_ms,
            prove.relation.bits_and_selectors_muls,
            prove.relation.tweak_scan_ms,
            prove.relation.tweak_scan_muls,
            prove.relation.valid_point_ms,
            prove.relation.valid_point_muls,
            prove.relation.pk_check_ms,
            prove.relation.pk_check_muls,
            prove.relation.shared_point_hash_ms,
            prove.relation.shared_point_hash_muls,
            prove.relation.ywin_public_ms,
            prove.relation.ywin_public_muls,
            prove.relation.total_ms,
            prove.gens_ms,
            prove.prove_ms,
            prove.serialize_ms,
            prove.total_ms,
            verify.parse_ms,
            verify.transcript_init_ms,
            verify.relation.bits_and_selectors_ms,
            verify.relation.bits_and_selectors_muls,
            verify.relation.tweak_scan_ms,
            verify.relation.tweak_scan_muls,
            verify.relation.valid_point_ms,
            verify.relation.valid_point_muls,
            verify.relation.pk_check_ms,
            verify.relation.pk_check_muls,
            verify.relation.shared_point_hash_ms,
            verify.relation.shared_point_hash_muls,
            verify.relation.ywin_public_ms,
            verify.relation.ywin_public_muls,
            verify.relation.total_ms,
            verify.gens_ms,
            verify.verify_ms,
            verify.total_ms,
            prove.multiplier_count,
            prove.padded_multiplier_count,
        );
    }
}
