use std::{fs, path::PathBuf, time::Instant};

use ag_crypto::{
    adapt_signature, build_presign_session, elgamal_decrypt, elgamal_encrypt, elgamal_keygen,
    extract_adaptor_secret_unchecked, fixed_width_bits, oprf_blind_eval, point_from_scalar,
    presig_preverify, presign_aggregate, presign_partial, sample_scalar, tagged_hash,
    verify_bip340_signature,
};
use ag_integration::{
    ArtifactProfile, ScenarioKind, configure_artifact_profile, demo_artifact_config,
    run_simulated_scenario,
};
use ag_proof::{
    CutAndChooseChallenge, CutAndChooseProveInput, ProtocolVariant, REncStatement, REncWitness,
    RWinProof, RWinProveInput, SetupProofEnvelope, begin_rwin_cut_and_choose,
    cut_and_choose_batched_profile, cut_and_choose_profile, finish_rwin_cut_and_choose,
    finish_rwin_cut_and_choose_batched, prove_dlog, prove_renc, prove_setup_envelope,
    sample_cut_and_choose_challenge, verify_dlog, verify_renc,
    verify_rwin_cut_and_choose_batched_with_challenge, verify_rwin_cut_and_choose_with_challenge,
    verify_setup_envelope,
};
use ag_protocol::{encode_cbor, eval_rwin_witness, finalize_rwin_witness, make_rwin_guess_request};
use ag_rwin_bulletproof::{bulletproof_bucket_size, groth_det_relation_multiplier_count};
use clap::{Parser, ValueEnum};
use k256::{ProjectivePoint, Scalar};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::Serialize;
use tempfile::TempDir;
use thiserror::Error;

#[derive(Debug, Error)]
enum BenchError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] ag_crypto::CryptoError),
    #[error("proof error: {0}")]
    Proof(#[from] ag_proof::ProofError),
    #[error("protocol error: {0}")]
    Protocol(#[from] ag_protocol::ProtocolError),
    #[error("bulletproof error: {0}")]
    Bulletproof(#[from] ag_rwin_bulletproof::BulletproofRwinError),
    #[error("integration error: {0}")]
    Integration(#[from] ag_integration::IntegrationError),
}

#[derive(Debug, Parser)]
#[command(
    name = "ag-bench",
    about = "Benchmark emitter for the altruistic gambling artifact"
)]
struct Cli {
    #[arg(
        long,
        value_delimiter = ',',
        help = "Comma-separated ell values to benchmark"
    )]
    ell: Vec<u8>,
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        help = "Comma-separated profiles to benchmark"
    )]
    profile: Vec<ProfileArg>,
    #[arg(
        long,
        default_value_t = ag_proof::DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN,
        help = "Cut-and-choose security parameter; ignored by groth-det-bp"
    )]
    lambda_win: u16,
    #[arg(
        long,
        help = "Skip end-to-end simulated scenarios and emit proof-only metrics"
    )]
    skip_scenarios: bool,
    #[arg(long, default_value = "artifacts/paper")]
    out_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProfileArg {
    GrothDetBp,
    CutAndChoose,
    CutAndChooseBatched,
}

impl From<ProfileArg> for ArtifactProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::GrothDetBp => Self::GrothDetBp,
            ProfileArg::CutAndChoose => Self::CutAndChoose,
            ProfileArg::CutAndChooseBatched => Self::CutAndChooseBatched,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prove_rwin_bench_artifact(
    profile: ArtifactProfile,
    sid: &ag_crypto::SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    lambda_win: u16,
    sk_d: &Scalar,
    y_tgt_bits: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<(SetupProofEnvelope, Option<CutAndChooseChallenge>), BenchError> {
    match profile {
        ArtifactProfile::GrothDetBp => Ok((
            prove_setup_envelope(
                RWinProveInput {
                    protocol_variant: ProtocolVariant::GrothDetBpV1,
                    sid,
                    pk_d,
                    y_win_point,
                    ell,
                    lambda_win,
                    sk_d,
                    y_tgt_bits,
                },
                rng,
            )?,
            None,
        )),
        ArtifactProfile::CutAndChoose => {
            let (_commitment, state) = begin_rwin_cut_and_choose(
                CutAndChooseProveInput {
                    sid,
                    pk_d,
                    y_win_point,
                    ell,
                    lambda_win,
                    sk_d,
                    y_tgt_bits,
                },
                rng,
            )?;
            let challenge = sample_cut_and_choose_challenge(lambda_win, rng)?;
            let proof = finish_rwin_cut_and_choose(state, &challenge, rng)?;
            let profile = cut_and_choose_profile();
            Ok((
                SetupProofEnvelope {
                    protocol_variant: profile.protocol_variant,
                    hg_scheme: profile.hg_scheme,
                    hg_version: profile.hg_version,
                    hwin_version: profile.hwin_version,
                    main_relation_version: profile.main_relation_version,
                    pi_main: RWinProof::CutAndChoose(Box::new(proof)),
                },
                Some(challenge),
            ))
        }
        ArtifactProfile::CutAndChooseBatched => {
            let (_commitment, state) = begin_rwin_cut_and_choose(
                CutAndChooseProveInput {
                    sid,
                    pk_d,
                    y_win_point,
                    ell,
                    lambda_win,
                    sk_d,
                    y_tgt_bits,
                },
                rng,
            )?;
            let challenge = sample_cut_and_choose_challenge(lambda_win, rng)?;
            let proof = finish_rwin_cut_and_choose_batched(state, &challenge, rng)?;
            let profile = cut_and_choose_batched_profile();
            Ok((
                SetupProofEnvelope {
                    protocol_variant: profile.protocol_variant,
                    hg_scheme: profile.hg_scheme,
                    hg_version: profile.hg_version,
                    hwin_version: profile.hwin_version,
                    main_relation_version: profile.main_relation_version,
                    pi_main: RWinProof::CutAndChooseBatched(Box::new(proof)),
                },
                Some(challenge),
            ))
        }
    }
}

fn verify_rwin_bench_artifact(
    profile: ArtifactProfile,
    sid: &ag_crypto::SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    envelope: &SetupProofEnvelope,
    challenge: Option<&CutAndChooseChallenge>,
) -> Result<bool, BenchError> {
    match profile {
        ArtifactProfile::GrothDetBp => Ok(verify_setup_envelope(
            sid,
            pk_d,
            y_win_point,
            ell,
            envelope,
        )?),
        ArtifactProfile::CutAndChoose => {
            let (Some(challenge), RWinProof::CutAndChoose(proof)) = (challenge, &envelope.pi_main)
            else {
                return Ok(false);
            };
            Ok(verify_rwin_cut_and_choose_with_challenge(
                sid,
                pk_d,
                y_win_point,
                challenge,
                proof,
            )?)
        }
        ArtifactProfile::CutAndChooseBatched => {
            let (Some(challenge), RWinProof::CutAndChooseBatched(proof)) =
                (challenge, &envelope.pi_main)
            else {
                return Ok(false);
            };
            Ok(verify_rwin_cut_and_choose_batched_with_challenge(
                sid,
                pk_d,
                y_win_point,
                challenge,
                proof,
            )?)
        }
    }
}

#[derive(Debug, Serialize)]
struct BenchSuite {
    rows: Vec<BenchRow>,
}

#[derive(Debug, Serialize)]
struct BenchRow {
    profile: String,
    ell: u8,
    dlog_prove_ms: f64,
    dlog_verify_ms: f64,
    oprf_req_ms: f64,
    oprf_blind_eval_ms: f64,
    oprf_eval_ms: f64,
    oprf_finalize_ms: f64,
    response_wrap_ms: f64,
    response_unwrap_ms: f64,
    renc_prove_ms: f64,
    renc_verify_ms: f64,
    rwin_cold_prove_ms: f64,
    rwin_prove_ms: f64,
    rwin_verify_ms: f64,
    presign_ms: f64,
    presig_preverify_ms: f64,
    adapt_ms: f64,
    extract_ms: f64,
    final_signature_verify_ms: f64,
    dlog_proof_bytes: usize,
    renc_proof_bytes: usize,
    rwin_proof_bytes: usize,
    rwin_seal_bytes: usize,
    rwin_multiplier_count: usize,
    rwin_bucket_size: usize,
    presig_bytes: usize,
    final_signature_bytes: usize,
    win_comm_dealer_to_party_bytes: u64,
    win_comm_party_to_dealer_bytes: u64,
    win_comm_total_bytes: u64,
    lose_comm_dealer_to_party_bytes: u64,
    lose_comm_party_to_dealer_bytes: u64,
    lose_comm_total_bytes: u64,
    simulated_win_ms: f64,
    simulated_lose_ms: f64,
}

fn main() -> Result<(), BenchError> {
    let cli = Cli::parse();
    let ell_values = if cli.ell.is_empty() {
        vec![8u8, 12, 16]
    } else {
        cli.ell
    };
    let profiles = if cli.profile.is_empty() {
        vec![ArtifactProfile::GrothDetBp]
    } else {
        cli.profile.into_iter().map(ArtifactProfile::from).collect()
    };
    let out_dir = cli.out_dir;
    fs::create_dir_all(&out_dir)?;
    let suite = BenchSuite {
        rows: profiles
            .iter()
            .copied()
            .flat_map(|profile| ell_values.iter().copied().map(move |ell| (profile, ell)))
            .map(|(profile, ell)| run_ell_bench(profile, ell, cli.lambda_win, cli.skip_scenarios))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let json_path = out_dir.join("proof-bench.json");
    let md_path = out_dir.join("proof-bench.md");
    let csv_path = out_dir.join("proof-bench.csv");
    fs::write(&json_path, serde_json::to_vec_pretty(&suite)?)?;
    fs::write(&md_path, render_markdown(&suite))?;
    fs::write(&csv_path, render_csv(&suite))?;
    println!("{}", serde_json::to_string_pretty(&suite)?);
    eprintln!("wrote {}", json_path.display());
    eprintln!("wrote {}", md_path.display());
    eprintln!("wrote {}", csv_path.display());
    Ok(())
}

fn run_ell_bench(
    profile: ArtifactProfile,
    ell: u8,
    lambda_win: u16,
    skip_scenarios: bool,
) -> Result<BenchRow, BenchError> {
    let lambda_win = profile.effective_lambda_win(lambda_win);
    eprintln!(
        "running bench suite for profile={}, ell={ell}, lambda_win={lambda_win}",
        profile.label()
    );
    let target = fixed_width_bits(7, ell);
    let sid = tagged_hash(b"AG/bench/sid", &[ell]);
    let mut rng = ChaCha20Rng::from_seed(tagged_hash(b"AG/bench/rng", &[ell]));
    let sk_d_pay = sample_scalar(&mut rng);
    let sk_d_oprf = sample_scalar(&mut rng);
    let pk_d_pay = point_from_scalar(&sk_d_pay);
    let pk_d_oprf = point_from_scalar(&sk_d_oprf);
    let sk_p = sample_scalar(&mut rng);
    let _pk_p = point_from_scalar(&sk_p);
    let (state, req_point) = make_rwin_guess_request(&target, ell, &mut rng)?;
    let blinded_response_point = oprf_blind_eval(&sk_d_oprf, &req_point);
    let y_win = eval_rwin_witness(&sid, &sk_d_oprf, &target, ell)?;
    let y_win_point = point_from_scalar(&y_win);
    let dlog = prove_dlog(&sid, b"AG/bench/dlog/pay", &pk_d_pay, &sk_d_pay, &mut rng);
    let (z_point, z_scalar) = elgamal_keygen(&mut rng);
    let (ciphertext, alpha) = elgamal_encrypt(&z_point, &blinded_response_point, &mut rng);
    let renc_statement = REncStatement {
        sid: &sid,
        pk_d: &pk_d_oprf,
        z_point: &z_point,
        req: &req_point,
        ct: &ciphertext,
    };
    let renc_witness = REncWitness {
        sk_d: &sk_d_oprf,
        alpha: &alpha,
    };
    let renc = prove_renc(&renc_statement, &renc_witness, &mut rng)?;
    eprintln!(
        "building baseline RWin proof for profile={}, ell={ell}",
        profile.label()
    );
    let baseline_rwin_start = Instant::now();
    let _baseline = prove_rwin_bench_artifact(
        profile,
        &sid,
        &pk_d_oprf,
        &y_win_point,
        ell,
        lambda_win,
        &sk_d_oprf,
        &target,
        &mut rng,
    )?;
    let baseline_rwin_ms = baseline_rwin_start.elapsed().as_secs_f64() * 1000.0;
    let warm_rwin_start = Instant::now();
    let (envelope, challenge) = prove_rwin_bench_artifact(
        profile,
        &sid,
        &pk_d_oprf,
        &y_win_point,
        ell,
        lambda_win,
        &sk_d_oprf,
        &target,
        &mut rng,
    )?;
    let warm_rwin_ms = warm_rwin_start.elapsed().as_secs_f64() * 1000.0;
    let rwin_proof_bytes = encode_cbor(&envelope)?.len();
    let rwin_seal_bytes = setup_seal_bytes(&envelope);
    let (rwin_multiplier_count, rwin_bucket_size) = match profile {
        ArtifactProfile::GrothDetBp => {
            let count = groth_det_relation_multiplier_count(
                &sid,
                &pk_d_oprf,
                &y_win_point,
                ell,
                &sk_d_oprf,
                &target,
            )?;
            (count, bulletproof_bucket_size(count))
        }
        ArtifactProfile::CutAndChoose | ArtifactProfile::CutAndChooseBatched => (0, 0),
    };
    let verify_rwin_ms = avg_ms(3, || {
        let _ = verify_rwin_bench_artifact(
            profile,
            &sid,
            &pk_d_oprf,
            &y_win_point,
            ell,
            &envelope,
            challenge.as_ref(),
        )
        .unwrap();
    });
    eprintln!(
        "baseline RWin proof finished for profile={}, ell={} in {:.3} ms (proof_bytes={}, seal_bytes={}, multipliers={}, bucket={})",
        profile.label(),
        ell,
        baseline_rwin_ms,
        rwin_proof_bytes,
        rwin_seal_bytes,
        rwin_multiplier_count,
        rwin_bucket_size,
    );

    let x0 = sample_scalar(&mut rng);
    let x1 = sample_scalar(&mut rng);
    let r0 = sample_scalar(&mut rng);
    let r1 = sample_scalar(&mut rng);
    let aggregate_key =
        ag_crypto::aggregate_public_key(&[point_from_scalar(&x0), point_from_scalar(&x1)])?;
    let aggregate_nonce = point_from_scalar(&r0) + point_from_scalar(&r1);
    let message = tagged_hash(b"AG/bench/msg", &[ell]);
    let session = build_presign_session(aggregate_key, aggregate_nonce, z_point, &message)?;
    let partial0 = presign_partial(&session, &x0, &r0);
    let partial1 = presign_partial(&session, &x1, &r1);
    let presig = presign_aggregate(&session, &[partial0, partial1])?;

    let dlog_prove_ms = avg_ms(200, || {
        let mut local_rng = ChaCha20Rng::from_seed(tagged_hash(b"AG/bench/dlog-prove", &[ell]));
        let _ = prove_dlog(
            &sid,
            b"AG/bench/dlog/pay",
            &pk_d_pay,
            &sk_d_pay,
            &mut local_rng,
        );
    });
    let dlog_verify_ms = avg_ms(500, || {
        let _ = verify_dlog(&sid, b"AG/bench/dlog/pay", &pk_d_pay, &dlog).unwrap();
    });
    let oprf_req_ms = avg_ms(500, || {
        let mut local_rng = ChaCha20Rng::from_seed(tagged_hash(b"AG/bench/oprf-req", &[ell]));
        let _ = make_rwin_guess_request(&target, ell, &mut local_rng).unwrap();
    });
    let oprf_blind_eval_ms = avg_ms(500, || {
        let _ = oprf_blind_eval(&sk_d_oprf, &req_point);
    });
    let oprf_eval_ms = avg_ms(500, || {
        let _ = eval_rwin_witness(&sid, &sk_d_oprf, &target, ell).unwrap();
    });
    let oprf_finalize_ms = avg_ms(500, || {
        let _ = finalize_rwin_witness(&sid, &state, &blinded_response_point, ell).unwrap();
    });
    let response_wrap_ms = avg_ms(200, || {
        let mut local_rng = ChaCha20Rng::from_seed(tagged_hash(b"AG/bench/elgamal-enc", &[ell]));
        let _ = elgamal_encrypt(&z_point, &blinded_response_point, &mut local_rng);
    });
    let response_unwrap_ms = avg_ms(200, || {
        let _ = elgamal_decrypt(&z_scalar, &ciphertext).unwrap();
    });
    let renc_prove_ms = avg_ms(50, || {
        let mut local_rng = ChaCha20Rng::from_seed(tagged_hash(b"AG/bench/renc-prove", &[ell]));
        let (ciphertext, alpha) =
            elgamal_encrypt(&z_point, &blinded_response_point, &mut local_rng);
        let statement = REncStatement {
            sid: &sid,
            pk_d: &pk_d_oprf,
            z_point: &z_point,
            req: &req_point,
            ct: &ciphertext,
        };
        let witness = REncWitness {
            sk_d: &sk_d_oprf,
            alpha: &alpha,
        };
        let _ = prove_renc(&statement, &witness, &mut local_rng).unwrap();
    });
    let renc_verify_ms = avg_ms(100, || {
        let _ = verify_renc(&renc_statement, &renc).unwrap();
    });
    eprintln!("measuring RWin for ell={ell}");
    let rwin_prove_ms = warm_rwin_ms;
    let rwin_verify_ms = verify_rwin_ms;
    let presign_ms = avg_ms(200, || {
        let aggregate_nonce = point_from_scalar(&r0) + point_from_scalar(&r1);
        let session =
            build_presign_session(aggregate_key, aggregate_nonce, z_point, &message).unwrap();
        let p0 = presign_partial(&session, &x0, &r0);
        let p1 = presign_partial(&session, &x1, &r1);
        let _ = presign_aggregate(&session, &[p0, p1]).unwrap();
    });
    let presig_preverify_ms = avg_ms(500, || {
        let _ =
            presig_preverify(&z_point, &presig, &session.aggregate_key_xonly, &message).unwrap();
    });
    let adapt_ms = avg_ms(200, || {
        let _ = adapt_signature(
            &z_point,
            &z_scalar,
            &presig,
            &session.aggregate_key_xonly,
            &message,
        )
        .unwrap();
    });
    let final_sig = adapt_signature(
        &z_point,
        &z_scalar,
        &presig,
        &session.aggregate_key_xonly,
        &message,
    )?;
    let extract_ms = avg_ms(200, || {
        let _ = extract_adaptor_secret_unchecked(&z_point, &presig, &final_sig).unwrap();
    });
    let final_signature_verify_ms = avg_ms(500, || {
        verify_bip340_signature(&session.aggregate_key_xonly, &message, &final_sig).unwrap();
    });

    let (simulated_win_ms, win_comm, simulated_lose_ms, lose_comm) = if skip_scenarios {
        (0.0, zero_comm_report(), 0.0, zero_comm_report())
    } else {
        eprintln!("measuring simulated scenarios for ell={ell}");
        let (simulated_win_ms, win_comm) =
            scenario_metrics(profile, ell, lambda_win, ScenarioKind::Winning)?;
        let (simulated_lose_ms, lose_comm) =
            scenario_metrics(profile, ell, lambda_win, ScenarioKind::Losing)?;
        (simulated_win_ms, win_comm, simulated_lose_ms, lose_comm)
    };

    Ok(BenchRow {
        profile: profile.label().to_owned(),
        ell,
        dlog_prove_ms,
        dlog_verify_ms,
        oprf_req_ms,
        oprf_blind_eval_ms,
        oprf_eval_ms,
        oprf_finalize_ms,
        response_wrap_ms,
        response_unwrap_ms,
        renc_prove_ms,
        renc_verify_ms,
        rwin_cold_prove_ms: baseline_rwin_ms,
        rwin_prove_ms,
        rwin_verify_ms,
        presign_ms,
        presig_preverify_ms,
        adapt_ms,
        extract_ms,
        final_signature_verify_ms,
        dlog_proof_bytes: encode_cbor(&dlog)?.len(),
        renc_proof_bytes: encode_cbor(&renc)?.len(),
        rwin_proof_bytes,
        rwin_seal_bytes,
        rwin_multiplier_count,
        rwin_bucket_size,
        presig_bytes: encode_cbor(&presig)?.len(),
        final_signature_bytes: final_sig.len(),
        win_comm_dealer_to_party_bytes: win_comm.dealer_to_party_bytes,
        win_comm_party_to_dealer_bytes: win_comm.party_to_dealer_bytes,
        win_comm_total_bytes: win_comm.total_bytes,
        lose_comm_dealer_to_party_bytes: lose_comm.dealer_to_party_bytes,
        lose_comm_party_to_dealer_bytes: lose_comm.party_to_dealer_bytes,
        lose_comm_total_bytes: lose_comm.total_bytes,
        simulated_win_ms,
        simulated_lose_ms,
    })
}

fn scenario_metrics(
    profile: ArtifactProfile,
    ell: u8,
    lambda_win: u16,
    scenario: ScenarioKind,
) -> Result<(f64, ag_integration::CommunicationReport), BenchError> {
    let tmp = TempDir::new()?;
    let mut config = demo_artifact_config(tmp.path(), scenario);
    configure_artifact_profile(&mut config.params, profile, lambda_win);
    config.params.ell = ell;
    config.params.sid = tagged_hash(
        b"AG/bench/scenario",
        &[scenario.label().as_bytes(), &[ell]].concat(),
    );
    config.target_bits = fixed_width_bits(7, ell);
    config.guess_bits = match scenario {
        ScenarioKind::Winning => config.target_bits.clone(),
        ScenarioKind::Losing => fixed_width_bits(19, ell),
        ScenarioKind::DealerNeverClaims => fixed_width_bits(42, ell),
    };
    config.rng_seed = Some(tagged_hash(
        b"AG/bench/scenario-seed",
        &[scenario.label().as_bytes(), &[ell]].concat(),
    ));
    config.in_memory_store = true;
    let start = Instant::now();
    let artifacts = run_simulated_scenario(config, scenario)?;
    Ok((
        start.elapsed().as_secs_f64() * 1000.0,
        artifacts.communication,
    ))
}

fn rwin_seal_bytes(proof: &RWinProof) -> usize {
    match proof {
        RWinProof::CutAndChoose(_) | RWinProof::CutAndChooseBatched(_) => 0,
        RWinProof::BulletproofGrothDet(inner) => inner.proof.len(),
    }
}

fn setup_seal_bytes(envelope: &ag_proof::SetupProofEnvelope) -> usize {
    rwin_seal_bytes(&envelope.pi_main)
}

fn zero_comm_report() -> ag_integration::CommunicationReport {
    ag_integration::CommunicationReport {
        dealer_to_party_bytes: 0,
        party_to_dealer_bytes: 0,
        total_bytes: 0,
        messages: Vec::new(),
    }
}

fn avg_ms(iterations: usize, mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    start.elapsed().as_secs_f64() * 1000.0 / iterations as f64
}

fn render_markdown(suite: &BenchSuite) -> String {
    let mut out = String::from(
        "| profile | ell | DLog prove (ms) | DLog verify (ms) | OPRF req (ms) | OPRF blind eval (ms) | OPRF setup eval (ms) | OPRF fin (ms) | REnc prove (ms) | REnc verify (ms) | RWin cold prove (ms) | RWin warm prove (ms) | RWin verify (ms) | Presign (ms) | pVrfy (ms) | Adapt (ms) | Extract (ms) | Final sig verify (ms) | DLog bytes | REnc bytes | RWin bytes | RWin seal bytes | RWin multipliers | RWin bucket | Presig bytes | Final sig bytes | Win comm bytes | Lose comm bytes | Sim win (ms) | Sim lose (ms) |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    );
    for row in &suite.rows {
        out.push_str(&format!(
            "| {} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.3} | {:.3} |\n",
            row.profile,
            row.ell,
            row.dlog_prove_ms,
            row.dlog_verify_ms,
            row.oprf_req_ms,
            row.oprf_blind_eval_ms,
            row.oprf_eval_ms,
            row.oprf_finalize_ms,
            row.renc_prove_ms,
            row.renc_verify_ms,
            row.rwin_cold_prove_ms,
            row.rwin_prove_ms,
            row.rwin_verify_ms,
            row.presign_ms,
            row.presig_preverify_ms,
            row.adapt_ms,
            row.extract_ms,
            row.final_signature_verify_ms,
            row.dlog_proof_bytes,
            row.renc_proof_bytes,
            row.rwin_proof_bytes,
            row.rwin_seal_bytes,
            row.rwin_multiplier_count,
            row.rwin_bucket_size,
            row.presig_bytes,
            row.final_signature_bytes,
            row.win_comm_total_bytes,
            row.lose_comm_total_bytes,
            row.simulated_win_ms,
            row.simulated_lose_ms,
        ));
    }
    out
}

fn render_csv(suite: &BenchSuite) -> String {
    let mut out = String::from(
        "profile,ell,dlog_prove_ms,dlog_verify_ms,oprf_req_ms,oprf_blind_eval_ms,oprf_eval_ms,oprf_finalize_ms,response_wrap_ms,response_unwrap_ms,renc_prove_ms,renc_verify_ms,rwin_cold_prove_ms,rwin_prove_ms,rwin_verify_ms,presign_ms,presig_preverify_ms,adapt_ms,extract_ms,final_signature_verify_ms,dlog_proof_bytes,renc_proof_bytes,rwin_proof_bytes,rwin_seal_bytes,rwin_multiplier_count,rwin_bucket_size,presig_bytes,final_signature_bytes,win_comm_dealer_to_party_bytes,win_comm_party_to_dealer_bytes,win_comm_total_bytes,lose_comm_dealer_to_party_bytes,lose_comm_party_to_dealer_bytes,lose_comm_total_bytes,simulated_win_ms,simulated_lose_ms\n",
    );
    for row in &suite.rows {
        out.push_str(&format!(
            "{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{:.6}\n",
            row.profile,
            row.ell,
            row.dlog_prove_ms,
            row.dlog_verify_ms,
            row.oprf_req_ms,
            row.oprf_blind_eval_ms,
            row.oprf_eval_ms,
            row.oprf_finalize_ms,
            row.response_wrap_ms,
            row.response_unwrap_ms,
            row.renc_prove_ms,
            row.renc_verify_ms,
            row.rwin_cold_prove_ms,
            row.rwin_prove_ms,
            row.rwin_verify_ms,
            row.presign_ms,
            row.presig_preverify_ms,
            row.adapt_ms,
            row.extract_ms,
            row.final_signature_verify_ms,
            row.dlog_proof_bytes,
            row.renc_proof_bytes,
            row.rwin_proof_bytes,
            row.rwin_seal_bytes,
            row.rwin_multiplier_count,
            row.rwin_bucket_size,
            row.presig_bytes,
            row.final_signature_bytes,
            row.win_comm_dealer_to_party_bytes,
            row.win_comm_party_to_dealer_bytes,
            row.win_comm_total_bytes,
            row.lose_comm_dealer_to_party_bytes,
            row.lose_comm_party_to_dealer_bytes,
            row.lose_comm_total_bytes,
            row.simulated_win_ms,
            row.simulated_lose_ms,
        ));
    }
    out
}
