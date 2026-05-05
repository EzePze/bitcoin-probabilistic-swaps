mod args;
mod report;

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use ag_chain::{RegtestRpc, RpcAuthConfig};
use ag_crypto::fixed_width_bits;
use ag_integration::{
    ArtifactProfile, FundingOutpointRef, PROTOCOL_KIND_CLAIM_SECRET, PROTOCOL_KIND_DEALER_PRIVATE,
    PROTOCOL_KIND_DEALER_RESPONSE, PROTOCOL_KIND_FINAL_TRANSCRIPT, PROTOCOL_KIND_PARTY_PRIVATE,
    PROTOCOL_KIND_PARTY_REQUEST, PROTOCOL_KIND_PUBLIC_OFFER, PublicFundingPlan,
    PublicNetworkConfig, RegtestConfig, ScenarioArtifacts, ScenarioKind, build_public_funding_plan,
    configure_artifact_profile, demo_artifact_config, protocol_dealer_init,
    protocol_dealer_respond, protocol_party_accept, protocol_party_finalize, run_public_scenario,
    run_regtest_scenario, run_simulated_scenario,
};
use ag_lightning::{LightningDemoArtifacts, LightningDemoConfig, run_local_two_node_demo};
use args::*;
use bitcoin::{Network, Txid};
use clap::Parser;
use rand_core::{OsRng, RngCore};
use report::{ReportError, emit_public_plan, emit_scenario_artifacts, package_paper_artifacts};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tracing_subscriber::{EnvFilter, fmt};

#[derive(Debug, Error)]
enum CliError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("integration error: {0}")]
    Integration(#[from] ag_integration::IntegrationError),
    #[error("lightning error: {0}")]
    Lightning(#[from] ag_lightning::LightningError),
    #[error("chain error: {0}")]
    Chain(#[from] ag_chain::ChainError),
    #[error("bitcoin parse error: {0}")]
    Txid(#[from] bitcoin::hashes::hex::HexToArrayError),
    #[error("report error: {0}")]
    Report(#[from] ReportError),
    #[error("invalid rpc auth configuration: {0}")]
    InvalidRpcAuth(&'static str),
    #[error("invalid plan store path")]
    InvalidPlanStorePath,
    #[error("invalid artifact file")]
    InvalidArtifactFile,
    #[error(
        "invalid integer bit value for ell={ell}; protocol handoff integer inputs support ell=1..32"
    )]
    InvalidBitValue { ell: u8 },
    #[error("tracing initialization failed: {0}")]
    TracingInit(String),
}

fn main() -> Result<(), CliError> {
    init_tracing()?;
    let cli = Cli::parse();
    match cli.command {
        Command::Demo(command) => run_demo(command)?,
        Command::Public(command) => run_public(command)?,
        Command::Artifact(command) => run_artifact(command)?,
        Command::Protocol(command) => run_protocol(command)?,
    }
    Ok(())
}

fn run_demo(command: DemoCommand) -> Result<(), CliError> {
    match command {
        DemoCommand::Simulate(args) => run_simulate(args),
        DemoCommand::Regtest(args) => run_regtest(args),
        DemoCommand::Lightning(args) => run_lightning_demo(args),
    }
}

fn run_public(command: PublicCommand) -> Result<(), CliError> {
    match command {
        PublicCommand::Prepare(args) => run_public_prepare(args),
        PublicCommand::Execute(args) => run_public_execute(args),
    }
}

fn run_artifact(command: ArtifactCommand) -> Result<(), CliError> {
    match command {
        ArtifactCommand::Info(args) => artifact_info(args.file),
        ArtifactCommand::Validate(args) => artifact_validate(args.file),
        ArtifactCommand::Package(args) => run_paper_package(args),
    }
}

fn run_protocol(command: ProtocolCommand) -> Result<(), CliError> {
    match command {
        ProtocolCommand::Dealer(ProtocolDealerCommand::Init(args)) => {
            protocol_dealer_init_cmd(args)
        }
        ProtocolCommand::Dealer(ProtocolDealerCommand::Respond(args)) => {
            protocol_dealer_respond_cmd(args)
        }
        ProtocolCommand::Party(ProtocolPartyCommand::Accept(args)) => {
            protocol_party_accept_cmd(args)
        }
        ProtocolCommand::Party(ProtocolPartyCommand::Finalize(args)) => {
            protocol_party_finalize_cmd(args)
        }
    }
}

fn run_simulate(args: SimulateArgs) -> Result<(), CliError> {
    let scenario = ScenarioKind::from(args.scenario);
    let mut config = demo_artifact_config(&args.out_dir, scenario);
    configure_artifact_profile(
        &mut config.params,
        ArtifactProfile::from(args.profile),
        args.lambda_win,
    );
    config.params.fee_sat = args.fee_sat;
    let artifacts = run_simulated_scenario(config, scenario)?;
    emit_scenario_artifacts(&args.out_dir, scenario, &artifacts)?;
    Ok(())
}

fn run_regtest(args: RegtestArgs) -> Result<(), CliError> {
    let scenario = ScenarioKind::from(args.scenario);
    let rpc_auth = rpc_auth_config(&args.rpc)?;
    let rpc = RegtestRpc::new(&args.rpc.rpc_url, &rpc_auth)?;
    let base_height = rpc.block_height()? as u32;
    let mut config = demo_artifact_config(&args.out_dir, scenario);
    configure_artifact_profile(
        &mut config.params,
        ArtifactProfile::from(args.profile),
        args.lambda_win,
    );
    config.params.fee_sat = args.fee_sat;
    config.params.t_p_height = base_height + args.tp_delta;
    config.params.t_d_height = base_height + args.td_delta;
    let artifacts = run_regtest_scenario(
        config,
        RegtestConfig {
            rpc_url: args.rpc.rpc_url,
            rpc_auth,
            wallet_name: args.wallet_name,
            ..RegtestConfig::default()
        },
        scenario,
    )?;
    emit_scenario_artifacts(&args.out_dir, scenario, &artifacts)?;
    Ok(())
}

fn run_public_prepare(args: PublicPrepareArgs) -> Result<(), CliError> {
    let scenario = ScenarioKind::from(args.scenario);
    let mut config = demo_artifact_config(&args.out_dir, scenario);
    configure_artifact_profile(
        &mut config.params,
        ArtifactProfile::from(args.profile),
        args.lambda_win,
    );
    config.params.ticket_value_sat = args.ticket_value_sat;
    config.params.prize_value_sat = args.prize_value_sat;
    config.params.fee_sat = args.fee_sat;
    let plan = build_public_funding_plan(
        config,
        scenario,
        Network::from(args.network),
        args.tp_delta,
        args.td_delta,
    )?;
    emit_public_plan(&args.out_dir, &plan)?;
    Ok(())
}

fn run_public_execute(args: PublicExecuteArgs) -> Result<(), CliError> {
    let plan: PublicFundingPlan = read_json(&args.plan)?;
    let out_dir = plan
        .config
        .store_path
        .parent()
        .map(PathBuf::from)
        .ok_or(CliError::InvalidPlanStorePath)?;
    let rpc_auth = rpc_auth_config(&RegtestRpcArgs {
        rpc_url: args.rpc_url.clone(),
        rpc_auth: args.rpc_auth,
        rpc_user: args.rpc_user,
        rpc_pass: args.rpc_pass,
        rpc_cookie_file: args.rpc_cookie_file,
    })?;
    let artifacts = run_public_scenario(
        plan.clone(),
        PublicNetworkConfig {
            rpc_url: args.rpc_url,
            rpc_auth,
            network: plan.network,
            tp_delta: plan.tp_delta,
            td_delta: plan.td_delta,
            confirmation_blocks: args.confirmation_blocks,
            poll_interval_secs: args.poll_interval_secs,
        },
        FundingOutpointRef {
            txid: args.dealer_txid.parse::<Txid>()?,
            vout: args.dealer_vout,
        },
        FundingOutpointRef {
            txid: args.party_txid.parse::<Txid>()?,
            vout: args.party_vout,
        },
    )?;
    emit_scenario_artifacts(&out_dir, plan.scenario, &artifacts)?;
    Ok(())
}

fn run_lightning_demo(args: LightningDemoArgs) -> Result<(), CliError> {
    let rpc_auth = rpc_auth_config(&args.rpc)?;
    let result = run_local_two_node_demo(LightningDemoConfig {
        rpc_url: args.rpc.rpc_url,
        rpc_auth,
        wallet_name: args.wallet_name,
        base_dir: args.out_dir.clone(),
        dealer_listen_port: args.dealer_port,
        party_listen_port: args.party_port,
        initial_node_funding_sat: args.initial_node_funding_sat,
        channel_amount_sat: args.channel_amount_sat,
        push_to_party_msat: args.push_to_party_msat,
        funding_confirmation_blocks: args.funding_confirmation_blocks,
        channel_ready_blocks: args.channel_ready_blocks,
        invoice_expiry_secs: args.invoice_expiry_secs,
        precompute_ticket_link_proofs: !args.no_precompute_ticket_link_proofs,
        round_count: args.lightning_rounds,
        winning_round: args.winning_round,
        profile: ArtifactProfile::from(args.profile),
        lambda_win: args.lambda_win,
        fee_sat: args.fee_sat,
        ..LightningDemoConfig::default()
    })?;
    fs::create_dir_all(&args.out_dir)?;
    let summary_path = args.out_dir.join("lightning-demo.json");
    write_json(&summary_path, &result.summary)?;
    for round in &result.rounds {
        let round_dir = args.out_dir.join(format!("round-{}", round.summary.round));
        fs::create_dir_all(&round_dir)?;
        write_json(
            &round_dir.join("lightning-htlc-outcome.json"),
            &round.ag_outcome,
        )?;
    }
    println!(
        "{}",
        serde_json::json!({
            "artifact_path": summary_path,
            "dealer_node_id": result.summary.dealer_node_id,
            "party_node_id": result.summary.party_node_id,
            "rounds": result.summary.rounds.len(),
            "channel_funding_outpoint": result.summary.channel_funding_outpoint,
        })
    );
    Ok(())
}

fn run_paper_package(args: PaperPackageArgs) -> Result<(), CliError> {
    let winning: ScenarioArtifacts = read_json(&args.winning_artifact)?;
    let losing: ScenarioArtifacts = read_json(&args.losing_artifact)?;
    package_paper_artifacts(
        &args.out_dir,
        &winning,
        &losing,
        args.include_full_artifacts,
    )?;
    Ok(())
}

fn protocol_dealer_init_cmd(args: ProtocolDealerInitArgs) -> Result<(), CliError> {
    let target_bits = bits_from_value(args.target_value, args.ell)?;
    let mut config = demo_artifact_config(&args.out_dir, ScenarioKind::Winning);
    OsRng.fill_bytes(&mut config.params.sid);
    config.rng_seed = None;
    configure_artifact_profile(&mut config.params, ArtifactProfile::GrothDetBp, 0);
    config.params.ell = args.ell;
    config.params.ticket_value_sat = args.ticket_value_sat;
    config.params.prize_value_sat = args.prize_value_sat;
    config.params.fee_sat = args.fee_sat;
    config.params.t_p_height = args.tp_height;
    config.params.t_d_height = args.td_height;
    config.target_bits = target_bits.clone();
    config.guess_bits = target_bits;
    let init = protocol_dealer_init(config)?;
    fs::create_dir_all(&args.out_dir)?;
    let offer_path = args.out_dir.join("public-offer.json");
    let private_path = args.out_dir.join("dealer-private.json");
    write_json(&offer_path, &init.public_offer)?;
    write_json(&private_path, &init.dealer_private)?;
    println!(
        "{}",
        serde_json::json!({
            "offer": offer_path,
            "dealer_private": private_path,
            "session_id": hex_bytes(&init.public_offer.params.sid),
        })
    );
    Ok(())
}

fn protocol_party_accept_cmd(args: ProtocolPartyAcceptArgs) -> Result<(), CliError> {
    let offer: ag_integration::ProtocolPublicOffer = read_json(&args.offer)?;
    let guess_bits = bits_from_value(args.guess_value, offer.params.ell)?;
    let accepted = protocol_party_accept(offer, guess_bits)?;
    fs::create_dir_all(&args.out_dir)?;
    let request_path = args.out_dir.join("party-request.json");
    let private_path = args.out_dir.join("party-private.json");
    write_json(&request_path, &accepted.party_request)?;
    write_json(&private_path, &accepted.party_private)?;
    println!(
        "{}",
        serde_json::json!({
            "party_request": request_path,
            "party_private": private_path,
            "session_id": hex_bytes(&accepted.party_request.params.sid),
        })
    );
    Ok(())
}

fn protocol_dealer_respond_cmd(args: ProtocolDealerRespondArgs) -> Result<(), CliError> {
    let private = read_json(&args.dealer_private)?;
    let request = read_json(&args.party_request)?;
    fs::create_dir_all(&args.out_dir)?;
    let responded = protocol_dealer_respond(private, request)?;
    write_json_atomic(&args.dealer_private, &responded.updated_dealer_private)?;
    let response_path = args.out_dir.join("dealer-response.json");
    let claim_secret_path = args.out_dir.join("claim-secret.json");
    write_json(&response_path, &responded.dealer_response)?;
    write_json(&claim_secret_path, &responded.claim_secret)?;
    println!(
        "{}",
        serde_json::json!({
            "dealer_response": response_path,
            "claim_secret": claim_secret_path,
            "session_id": hex_bytes(&responded.dealer_response.params.sid),
        })
    );
    Ok(())
}

fn protocol_party_finalize_cmd(args: ProtocolPartyFinalizeArgs) -> Result<(), CliError> {
    let private = read_json(&args.party_private)?;
    let response = read_json(&args.dealer_response)?;
    let claim_secret = read_json(&args.claim_secret)?;
    let final_transcript = protocol_party_finalize(private, response, claim_secret)?;
    fs::create_dir_all(&args.out_dir)?;
    let final_path = args.out_dir.join("final-transcript.json");
    write_json(&final_path, &final_transcript)?;
    println!(
        "{}",
        serde_json::json!({
            "final_transcript": final_path,
            "session_id": hex_bytes(&final_transcript.params.sid),
            "won": final_transcript.won,
        })
    );
    Ok(())
}

fn artifact_info(path: PathBuf) -> Result<(), CliError> {
    let value: serde_json::Value = read_json(&path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&artifact_summary(&value)?)?
    );
    Ok(())
}

fn artifact_validate(path: PathBuf) -> Result<(), CliError> {
    let value: serde_json::Value = read_json(&path)?;
    let summary = artifact_summary(&value)?;
    validate_artifact_value(&value)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_valid": true,
            "summary": summary,
        }))?
    );
    Ok(())
}

fn validate_artifact_value(value: &serde_json::Value) -> Result<(), CliError> {
    if serde_json::from_value::<ScenarioArtifacts>(value.clone()).is_ok()
        || serde_json::from_value::<PublicFundingPlan>(value.clone()).is_ok()
        || serde_json::from_value::<LightningDemoArtifacts>(value.clone()).is_ok()
    {
        return Ok(());
    }
    let Some(kind) = value.get("kind").and_then(|kind| kind.as_str()) else {
        return Err(CliError::InvalidArtifactFile);
    };
    validate_protocol_artifact(kind, value)
}

fn validate_protocol_artifact(kind: &str, value: &serde_json::Value) -> Result<(), CliError> {
    match kind {
        PROTOCOL_KIND_PUBLIC_OFFER => {
            serde_json::from_value::<ag_integration::ProtocolPublicOffer>(value.clone())?;
        }
        PROTOCOL_KIND_DEALER_PRIVATE => {
            serde_json::from_value::<ag_integration::ProtocolDealerPrivate>(value.clone())?;
        }
        PROTOCOL_KIND_PARTY_REQUEST => {
            serde_json::from_value::<ag_integration::ProtocolPartyRequest>(value.clone())?;
        }
        PROTOCOL_KIND_PARTY_PRIVATE => {
            serde_json::from_value::<ag_integration::ProtocolPartyPrivate>(value.clone())?;
        }
        PROTOCOL_KIND_DEALER_RESPONSE => {
            serde_json::from_value::<ag_integration::ProtocolDealerResponseFile>(value.clone())?;
        }
        PROTOCOL_KIND_CLAIM_SECRET => {
            serde_json::from_value::<ag_integration::ProtocolClaimSecret>(value.clone())?;
        }
        PROTOCOL_KIND_FINAL_TRANSCRIPT => {
            serde_json::from_value::<ag_integration::ProtocolFinalTranscript>(value.clone())?;
        }
        _ => return Err(CliError::InvalidArtifactFile),
    }
    Ok(())
}

fn is_protocol_kind(kind: &str) -> bool {
    matches!(
        kind,
        PROTOCOL_KIND_PUBLIC_OFFER
            | PROTOCOL_KIND_DEALER_PRIVATE
            | PROTOCOL_KIND_PARTY_REQUEST
            | PROTOCOL_KIND_PARTY_PRIVATE
            | PROTOCOL_KIND_DEALER_RESPONSE
            | PROTOCOL_KIND_CLAIM_SECRET
            | PROTOCOL_KIND_FINAL_TRANSCRIPT
    )
}

fn protocol_artifact_contains_secrets(kind: &str) -> bool {
    matches!(
        kind,
        PROTOCOL_KIND_DEALER_PRIVATE
            | PROTOCOL_KIND_PARTY_PRIVATE
            | PROTOCOL_KIND_CLAIM_SECRET
            | PROTOCOL_KIND_FINAL_TRANSCRIPT
    )
}

fn artifact_summary(value: &serde_json::Value) -> Result<serde_json::Value, CliError> {
    if let Ok(artifact) = serde_json::from_value::<ScenarioArtifacts>(value.clone()) {
        return Ok(serde_json::json!({
            "recognized": true,
            "kind": "scenario_artifact",
            "scenario": artifact.offchain.scenario,
            "session_id": hex_bytes(&artifact.offchain.session.params.sid),
            "profile": artifact.offchain.session.params.protocol_variant,
            "dealer_state": artifact.offchain.session.dealer_state,
            "party_state": artifact.offchain.session.party_state,
            "won": artifact.offchain.won,
            "chain": artifact.chain.as_ref().map(|chain| serde_json::json!({
                "network": chain.network,
                "tx_d": chain.tx_d,
                "tx_p": chain.tx_p,
                "tx_pd": chain.tx_pd,
                "tx_dp": chain.tx_dp,
                "tx_refund_p": chain.tx_refund_p,
                "tx_refund_d": chain.tx_refund_d,
            })),
            "contains_secrets": true,
        }));
    }
    if let Ok(plan) = serde_json::from_value::<PublicFundingPlan>(value.clone()) {
        return Ok(serde_json::json!({
            "recognized": true,
            "kind": "public_funding_plan",
            "scenario": plan.scenario,
            "session_id": hex_bytes(&plan.config.params.sid),
            "network": plan.network,
            "dealer_address": plan.dealer_address,
            "party_address": plan.party_address,
            "contains_secrets": false,
        }));
    }
    if let Ok(summary) = serde_json::from_value::<LightningDemoArtifacts>(value.clone()) {
        return Ok(serde_json::json!({
            "recognized": true,
            "kind": "lightning_demo",
            "round_count": summary.round_count,
            "winning_round": summary.winning_round,
            "link_scheme": summary.link_scheme,
            "shared_y_win": summary.shared_y_win,
            "precompute_ms": summary.precompute_ms,
            "channel_setup_ms": summary.channel_setup_ms,
            "online_htlc_ms": summary.online_htlc_ms,
            "total_ms": summary.total_ms,
            "contains_secrets": true,
        }));
    }
    if let Some(kind) = value.get("kind").and_then(|kind| kind.as_str()) {
        return Ok(serde_json::json!({
            "recognized": is_protocol_kind(kind),
            "kind": kind,
            "schema_version": value.get("schema_version"),
            "session_id": value
                .get("params")
                .and_then(|params| params.get("sid"))
                .and_then(json_bytes_hex)
                .map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null),
            "contains_secrets": protocol_artifact_contains_secrets(kind),
        }));
    }
    Ok(serde_json::json!({
        "recognized": false,
        "kind": "unknown",
    }))
}

fn json_bytes_hex(value: &serde_json::Value) -> Option<String> {
    let bytes = value
        .as_array()?
        .iter()
        .map(|entry| entry.as_u64().and_then(|byte| u8::try_from(byte).ok()))
        .collect::<Option<Vec<_>>>()?;
    Some(hex_bytes(&bytes))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, CliError> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp_path, path)?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn bits_from_value(value: u32, ell: u8) -> Result<Vec<u8>, CliError> {
    if ell == 0 || ell > 32 || u64::from(value) >= (1u64 << ell) {
        return Err(CliError::InvalidBitValue { ell });
    }
    Ok(fixed_width_bits(value, ell))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn init_tracing() -> Result<(), CliError> {
    let filter = if env::var_os("RUST_LOG").is_some() {
        EnvFilter::try_from_default_env().map_err(|err| CliError::TracingInit(err.to_string()))?
    } else {
        EnvFilter::new("info")
    };
    fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init()
        .map_err(|err| CliError::TracingInit(err.to_string()))?;
    Ok(())
}

fn rpc_auth_config(args: &RegtestRpcArgs) -> Result<RpcAuthConfig, CliError> {
    let auth = match args.rpc_auth {
        RpcAuthModeArg::None => RpcAuthConfig::none(),
        RpcAuthModeArg::Userpass => RpcAuthConfig::user_pass(
            args.rpc_user.clone().unwrap_or_else(|| "user".into()),
            args.rpc_pass.clone().unwrap_or_else(|| "pass".into()),
        ),
        RpcAuthModeArg::Cookiefile => {
            let path = args
                .rpc_cookie_file
                .clone()
                .ok_or(CliError::InvalidRpcAuth(
                    "--rpc-cookie-file is required when --rpc-auth=cookiefile",
                ))?;
            RpcAuthConfig::cookie_file(path)
        }
    };
    Ok(auth)
}
