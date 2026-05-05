use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use ag_chain::{ChainError, RegtestRpc, RpcAuthConfig, rpc_client};
use ag_crypto::{CryptoError, tagged_hash};
use ag_integration::{
    ArtifactConfig, ArtifactProfile, IntegrationError, LightningHtlcRoundOutcome,
    LightningPrizeLinkPrecomputation, ScenarioKind, configure_artifact_profile,
    demo_artifact_config, precompute_lightning_ticket_link,
    prepare_lightning_htlc_round_with_precomputed_links,
};
use ag_proof::{
    Groth16ArtifactManifest, LIGHTNING_PRIZE_LINK_ROLE, LIGHTNING_TICKET_LINK_ROLE,
    LightningDlogSha256LinkStatement, ProofError, default_groth16_artifacts,
    read_artifact_manifest, verify_lightning_dlog_sha256_link,
};
use bitcoin::{
    Network,
    address::{Address, NetworkChecked, NetworkUnchecked},
};
use bitcoincore_rpc::{Client, RpcApi};
use hex::ToHex;
use ldk_node::{
    BuildError, Builder, Event, Node, NodeError,
    lightning::ln::msgs::SocketAddress,
    lightning_invoice::{Bolt11InvoiceDescription, Description},
    lightning_types::payment::{PaymentHash, PaymentPreimage},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

pub const DEFAULT_LIGHTNING_ROUNDS: usize = 3;
// ldk-node accepts ordinary inbound channels with LDK's default 10% inbound
// HTLC-in-flight cap. With the demo's 1_000_000 sat channel, the party can
// receive roughly one 100_000 sat prize HTLC, so we keep the upper bound below that.
const LOCAL_DEMO_MAX_PRIZE_SAT: u64 = 90_000;

#[derive(Debug, Error)]
pub enum LightningError {
    #[error("ag integration error: {0}")]
    Integration(#[from] IntegrationError),
    #[error("chain error: {0}")]
    Chain(#[from] ChainError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("proof error: {0}")]
    Proof(#[from] ProofError),
    #[error("rpc error: {0}")]
    Rpc(#[from] bitcoincore_rpc::Error),
    #[error("ldk-node build error: {0}")]
    Build(#[from] BuildError),
    #[error("ldk-node error: {0}")]
    Node(#[from] NodeError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("address validation failed")]
    Address,
    #[error("invalid rpc url: {0}")]
    InvalidRpcUrl(String),
    #[error("lightning demo requires bitcoind RPC credentials via userpass or cookiefile auth")]
    UnsupportedRpcAuth,
    #[error("unexpected lightning state: {0}")]
    Scenario(&'static str),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightningDemoConfig {
    pub rpc_url: String,
    pub rpc_auth: RpcAuthConfig,
    pub wallet_name: String,
    pub base_dir: PathBuf,
    pub dealer_listen_port: u16,
    pub party_listen_port: u16,
    pub initial_node_funding_sat: u64,
    pub channel_amount_sat: u64,
    pub push_to_party_msat: u64,
    pub funding_confirmation_blocks: u64,
    pub channel_ready_blocks: u64,
    pub invoice_expiry_secs: u32,
    pub profile: ArtifactProfile,
    pub lambda_win: u16,
    pub fee_sat: u64,
    pub poll_interval_ms: u64,
    pub precompute_ticket_link_proofs: bool,
    pub round_count: usize,
    pub winning_round: usize,
}

impl Default for LightningDemoConfig {
    fn default() -> Self {
        Self {
            rpc_url: "http://127.0.0.1:18443".into(),
            rpc_auth: RpcAuthConfig::default(),
            wallet_name: "ag-faucet".into(),
            base_dir: PathBuf::from("artifacts/lightning"),
            dealer_listen_port: 29735,
            party_listen_port: 29736,
            initial_node_funding_sat: 2_500_000,
            channel_amount_sat: 1_000_000,
            push_to_party_msat: 500_000_000,
            funding_confirmation_blocks: 1,
            channel_ready_blocks: 6,
            invoice_expiry_secs: 3600,
            profile: ArtifactProfile::GrothDetBp,
            lambda_win: 0,
            fee_sat: 500,
            poll_interval_ms: 1_000,
            precompute_ticket_link_proofs: true,
            round_count: DEFAULT_LIGHTNING_ROUNDS,
            winning_round: DEFAULT_LIGHTNING_ROUNDS,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightningRoundSummary {
    pub round: usize,
    pub scenario: ScenarioKind,
    pub won: bool,
    pub ticket_amount_msat: u64,
    pub prize_amount_msat: Option<u64>,
    pub ticket_payment_hash_hex: String,
    pub prize_payment_hash_hex: Option<String>,
    pub z_point_hex: String,
    pub y_win_point_hex: String,
    pub ticket_preimage_hex: String,
    pub prize_preimage_hex: Option<String>,
    pub ticket_invoice: String,
    pub prize_invoice: Option<String>,
    pub ticket_link_precomputed: bool,
    pub prize_link_precomputed: bool,
    pub online_htlc_ms: u128,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightningDemoArtifacts {
    pub dealer_node_id: String,
    pub party_node_id: String,
    pub link_scheme: String,
    pub link_artifact_manifest: Groth16ArtifactManifest,
    pub precompute_ticket_link_proofs: bool,
    pub shared_y_win: bool,
    pub round_count: usize,
    pub winning_round: usize,
    pub dealer_listening_address: String,
    pub party_listening_address: String,
    pub dealer_funding_address: String,
    pub party_funding_address: String,
    pub channel_funding_outpoint: String,
    pub dealer_user_channel_id: u128,
    pub party_user_channel_id: u128,
    pub precompute_ms: u128,
    pub channel_setup_ms: u128,
    pub online_htlc_ms: u128,
    pub total_ms: u128,
    pub rounds: Vec<LightningRoundSummary>,
}

#[derive(Debug)]
pub struct LightningRoundResult {
    pub summary: LightningRoundSummary,
    pub ag_outcome: LightningHtlcRoundOutcome,
}

#[derive(Debug)]
pub struct LightningDemoResult {
    pub summary: LightningDemoArtifacts,
    pub rounds: Vec<LightningRoundResult>,
}

struct ChannelSetup {
    funding_outpoint: bitcoin::OutPoint,
    dealer_user_channel_id: u128,
    party_user_channel_id: u128,
}

pub fn run_local_two_node_demo(
    config: LightningDemoConfig,
) -> Result<LightningDemoResult, LightningError> {
    let total_start = Instant::now();
    let link_artifact_manifest = read_artifact_manifest(default_groth16_artifacts().manifest)
        .map_err(|err| LightningError::Proof(ProofError::LightningLink(err.to_string())))?;
    fs::create_dir_all(&config.base_dir)?;
    let nodes_dir = config.base_dir.join("nodes");
    if nodes_dir.exists() {
        fs::remove_dir_all(&nodes_dir)?;
    }
    fs::create_dir_all(&nodes_dir)?;

    let rpc = RegtestRpc::new(&config.rpc_url, &config.rpc_auth)?;
    let wallet = ensure_wallet_client(&config)?;
    let mine_address = ensure_checked_address(wallet.get_new_address(None, None)?)?;
    bootstrap_chain(&rpc, &mine_address)?;

    let dealer_address = parse_socket_address(config.dealer_listen_port)?;
    let party_address = parse_socket_address(config.party_listen_port)?;

    let dealer_node = build_node(
        "dealer",
        &config,
        &nodes_dir,
        dealer_address.clone(),
        derive_seed("dealer"),
    )?;
    let party_node = build_node(
        "party",
        &config,
        &nodes_dir,
        party_address.clone(),
        derive_seed("party"),
    )?;

    dealer_node.start()?;
    party_node.start()?;

    let result = (|| {
        let precompute_start = Instant::now();
        if config.round_count == 0
            || config.winning_round == 0
            || config.winning_round > config.round_count
        {
            return Err(LightningError::Scenario(
                "winning round must be in 1..=round_count",
            ));
        }
        let round_specs = (1..=config.round_count)
            .map(|round| {
                if round == config.winning_round {
                    ScenarioKind::Winning
                } else {
                    ScenarioKind::Losing
                }
            })
            .collect::<Vec<_>>();
        let mut prepared_rounds = Vec::with_capacity(round_specs.len());
        let mut shared_prize_link = None;
        for (round_index, scenario) in round_specs.into_iter().enumerate() {
            let round_number = round_index + 1;
            let ag_config =
                lightning_round_config(&config.base_dir, scenario, round_number, &config);
            let precomputed_ticket_link = config
                .precompute_ticket_link_proofs
                .then(|| precompute_lightning_ticket_link(&ag_config))
                .transpose()?;
            let round = prepare_lightning_htlc_round_with_precomputed_links(
                ag_config,
                scenario,
                precomputed_ticket_link,
                shared_prize_link.clone(),
            )?;
            if shared_prize_link.is_none() {
                let offer = round.offer();
                shared_prize_link = Some(LightningPrizeLinkPrecomputation {
                    point: offer.y_win_point.decode()?,
                    payment_hash: offer.prize_payment_hash,
                    proof: offer.prize_link_proof.clone(),
                });
            }
            prepared_rounds.push((round_number, scenario, round));
        }
        let precompute_ms = precompute_start.elapsed().as_millis();

        let channel_setup_start = Instant::now();
        dealer_node.connect(party_node.node_id(), party_address.clone(), true)?;
        party_node.connect(dealer_node.node_id(), dealer_address.clone(), true)?;

        let dealer_funding_address = dealer_node.onchain_payment().new_address()?;
        let party_funding_address = party_node.onchain_payment().new_address()?;

        fund_address(
            &wallet,
            &rpc,
            &mine_address,
            &dealer_funding_address,
            config.initial_node_funding_sat,
            config.funding_confirmation_blocks,
            "ldk-dealer-funding",
        )?;
        fund_address(
            &wallet,
            &rpc,
            &mine_address,
            &party_funding_address,
            config.initial_node_funding_sat,
            config.funding_confirmation_blocks,
            "ldk-party-funding",
        )?;

        wait_for_spendable_balance(
            &dealer_node,
            config.initial_node_funding_sat,
            config.poll_interval_ms,
        )?;
        wait_for_spendable_balance(
            &party_node,
            config.initial_node_funding_sat,
            config.poll_interval_ms,
        )?;

        drain_events(&dealer_node)?;
        drain_events(&party_node)?;

        let channel =
            open_balanced_channel(&dealer_node, &party_node, &rpc, &mine_address, &config)?;
        dealer_node.connect(party_node.node_id(), party_address.clone(), true)?;
        party_node.connect(dealer_node.node_id(), dealer_address.clone(), true)?;
        wait_for_channel_usable(
            &dealer_node,
            party_node.node_id(),
            config.poll_interval_ms,
            Some(100_000),
        )?;
        wait_for_channel_usable(
            &party_node,
            dealer_node.node_id(),
            config.poll_interval_ms,
            Some(100_000),
        )?;
        let channel_setup_ms = channel_setup_start.elapsed().as_millis();

        let online_htlc_start = Instant::now();
        let mut round_results = Vec::with_capacity(prepared_rounds.len());
        for (round_number, scenario, round) in prepared_rounds {
            let round_online_start = Instant::now();
            let offer = round.offer();
            let z_point = offer.z_point.decode()?;
            let y_win_point = offer.y_win_point.decode()?;
            let ticket_link_ok = verify_lightning_dlog_sha256_link(
                &LightningDlogSha256LinkStatement {
                    sid: &offer.session.params.sid,
                    role: LIGHTNING_TICKET_LINK_ROLE,
                    point: &z_point,
                    payment_hash: &offer.ticket_payment_hash,
                },
                &offer.ticket_link_proof,
            )?;
            if !ticket_link_ok {
                return Err(LightningError::Scenario("ticket HTLC link proof rejected"));
            }
            let prize_link_ok = verify_lightning_dlog_sha256_link(
                &LightningDlogSha256LinkStatement {
                    sid: &offer.session.params.sid,
                    role: LIGHTNING_PRIZE_LINK_ROLE,
                    point: &y_win_point,
                    payment_hash: &offer.prize_payment_hash,
                },
                &offer.prize_link_proof,
            )?;
            if !prize_link_ok {
                return Err(LightningError::Scenario("prize HTLC link proof rejected"));
            }

            let prize_payment_hash = PaymentHash(offer.prize_payment_hash);
            let prize_payment = create_held_payment(
                &dealer_node,
                &party_node,
                offer.prize_amount_sat.saturating_mul(1000),
                format!("AG prize round {round_number}"),
                prize_payment_hash,
                config.invoice_expiry_secs,
            )?;
            let ticket_payment_hash = PaymentHash(offer.ticket_payment_hash);
            let ticket_payment = create_held_payment(
                &party_node,
                &dealer_node,
                offer.ticket_amount_sat.saturating_mul(1000),
                format!("AG ticket round {round_number}"),
                ticket_payment_hash,
                config.invoice_expiry_secs,
            )?;

            let dealer_ticket_preimage = round.dealer_ticket_preimage_for_demo();
            let ticket_claim = claim_held_payment(
                &party_node,
                &dealer_node,
                &ticket_payment,
                dealer_ticket_preimage,
            )?;
            let ag_outcome = round.complete_with_ticket_preimage(ticket_claim.observed_preimage)?;
            let prize_preimage_hex = if ag_outcome.won {
                let prize_claim = claim_held_payment(
                    &dealer_node,
                    &party_node,
                    &prize_payment,
                    ag_outcome.y_prime_win,
                )?;
                Some(prize_claim.observed_preimage.encode_hex::<String>())
            } else {
                fail_held_payment(&dealer_node, &party_node, &prize_payment)?;
                None
            };
            let round_online_ms = round_online_start.elapsed().as_millis();

            round_results.push(LightningRoundResult {
                summary: LightningRoundSummary {
                    round: round_number,
                    scenario,
                    won: ag_outcome.won,
                    ticket_amount_msat: ticket_payment.amount_msat,
                    prize_amount_msat: Some(prize_payment.amount_msat),
                    ticket_payment_hash_hex: ticket_payment.payment_hash_hex.clone(),
                    prize_payment_hash_hex: Some(prize_payment.payment_hash_hex.clone()),
                    z_point_hex: offer.z_point.0.encode_hex::<String>(),
                    y_win_point_hex: offer.y_win_point.0.encode_hex::<String>(),
                    ticket_preimage_hex: ticket_claim.observed_preimage.encode_hex::<String>(),
                    prize_preimage_hex,
                    ticket_invoice: ticket_payment.invoice.clone(),
                    prize_invoice: Some(prize_payment.invoice.clone()),
                    ticket_link_precomputed: offer.ticket_link_precomputed,
                    prize_link_precomputed: offer.prize_link_precomputed,
                    online_htlc_ms: round_online_ms,
                },
                ag_outcome,
            });
        }
        let online_htlc_ms = online_htlc_start.elapsed().as_millis();
        let total_ms = total_start.elapsed().as_millis();

        Ok(LightningDemoResult {
            summary: LightningDemoArtifacts {
                dealer_node_id: dealer_node.node_id().to_string(),
                party_node_id: party_node.node_id().to_string(),
                link_scheme: "groth16".to_owned(),
                link_artifact_manifest,
                precompute_ticket_link_proofs: config.precompute_ticket_link_proofs,
                shared_y_win: true,
                round_count: config.round_count,
                winning_round: config.winning_round,
                dealer_listening_address: dealer_address.to_string(),
                party_listening_address: party_address.to_string(),
                dealer_funding_address: dealer_funding_address.to_string(),
                party_funding_address: party_funding_address.to_string(),
                channel_funding_outpoint: channel.funding_outpoint.to_string(),
                dealer_user_channel_id: channel.dealer_user_channel_id,
                party_user_channel_id: channel.party_user_channel_id,
                precompute_ms,
                channel_setup_ms,
                online_htlc_ms,
                total_ms,
                rounds: round_results
                    .iter()
                    .map(|round| round.summary.clone())
                    .collect(),
            },
            rounds: round_results,
        })
    })();

    let dealer_stop = dealer_node.stop();
    let party_stop = party_node.stop();
    match result {
        Ok(result) => {
            dealer_stop?;
            party_stop?;
            Ok(result)
        }
        Err(err) => {
            let _ = dealer_stop;
            let _ = party_stop;
            Err(err)
        }
    }
}

fn lightning_round_config(
    base_dir: &Path,
    scenario: ScenarioKind,
    round: usize,
    lightning: &LightningDemoConfig,
) -> ArtifactConfig {
    let round_dir = base_dir.join(format!("round-{round}"));
    let mut config = demo_artifact_config(&round_dir, ScenarioKind::Winning);
    if !matches!(scenario, ScenarioKind::Winning) {
        config.guess_bits = demo_artifact_config(&round_dir, scenario).guess_bits;
    }
    configure_artifact_profile(&mut config.params, lightning.profile, lightning.lambda_win);
    config.params.fee_sat = lightning.fee_sat;
    config.params.prize_value_sat = config.params.prize_value_sat.min(LOCAL_DEMO_MAX_PRIZE_SAT);
    config
}

fn build_node(
    label: &str,
    config: &LightningDemoConfig,
    nodes_dir: &Path,
    listening_address: SocketAddress,
    seed: [u8; 64],
) -> Result<Node, LightningError> {
    let (rpc_host, rpc_port) = parse_rpc_host_port(&config.rpc_url)?;
    let Some((rpc_user, rpc_pass)) = config.rpc_auth.basic_auth_pair()? else {
        return Err(LightningError::UnsupportedRpcAuth);
    };
    let mut builder = Builder::new();
    builder.set_network(ldk_node::bitcoin::Network::Regtest);
    builder.set_chain_source_bitcoind_rpc(rpc_host, rpc_port, rpc_user, rpc_pass);
    builder.set_storage_dir_path(nodes_dir.join(label).display().to_string());
    builder.set_entropy_seed_bytes(seed);
    builder.set_log_facade_logger();
    builder.set_node_alias(format!("ag-{label}"))?;
    builder.set_listening_addresses(vec![listening_address])?;
    Ok(builder.build()?)
}

fn ensure_wallet_client(config: &LightningDemoConfig) -> Result<Client, LightningError> {
    let auth = config.rpc_auth.to_auth();
    let base = rpc_client(&config.rpc_url, &config.rpc_auth)?;
    let loaded = base.list_wallets()?;
    if !loaded.iter().any(|wallet| wallet == &config.wallet_name) {
        let wallet_dir = base.list_wallet_dir()?;
        if wallet_dir
            .iter()
            .any(|wallet| wallet == &config.wallet_name)
        {
            base.load_wallet(&config.wallet_name)?;
        } else {
            base.create_wallet(&config.wallet_name, None, None, None, None)?;
        }
    }
    let wallet_url = format!(
        "{}/wallet/{}",
        config.rpc_url.trim_end_matches('/'),
        config.wallet_name
    );
    Ok(Client::new(&wallet_url, auth)?)
}

fn ensure_checked_address(
    address: Address<NetworkUnchecked>,
) -> Result<Address<NetworkChecked>, LightningError> {
    address
        .require_network(Network::Regtest)
        .map_err(|_| LightningError::Address)
}

fn bootstrap_chain(
    rpc: &RegtestRpc,
    mine_address: &Address<NetworkChecked>,
) -> Result<(), LightningError> {
    let height = rpc.block_height()?;
    if height < 101 {
        rpc.mine_blocks(101 - height, mine_address)?;
    }
    Ok(())
}

fn fund_address(
    wallet: &Client,
    rpc: &RegtestRpc,
    mine_address: &Address<NetworkChecked>,
    destination: &Address<NetworkChecked>,
    value_sat: u64,
    confirmation_blocks: u64,
    label: &'static str,
) -> Result<(), LightningError> {
    let txid = wallet.send_to_address(
        destination,
        bitcoin::Amount::from_sat(value_sat),
        Some(label),
        None,
        Some(false),
        Some(true),
        None,
        None,
    )?;
    info!(%txid, label, "funded LDK node address");
    if confirmation_blocks > 0 {
        rpc.mine_blocks(confirmation_blocks, mine_address)?;
    }
    Ok(())
}

fn wait_for_spendable_balance(
    node: &Node,
    minimum_sat: u64,
    poll_interval_ms: u64,
) -> Result<(), LightningError> {
    for _ in 0..120 {
        node.sync_wallets()?;
        if node.list_balances().spendable_onchain_balance_sats >= minimum_sat {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(poll_interval_ms.max(100)));
    }
    Err(LightningError::Scenario(
        "timed out waiting for on-chain balance",
    ))
}

fn drain_events(node: &Node) -> Result<(), LightningError> {
    while node.next_event().is_some() {
        node.event_handled()?;
    }
    Ok(())
}

fn open_balanced_channel(
    dealer_node: &Node,
    party_node: &Node,
    rpc: &RegtestRpc,
    mine_address: &Address<NetworkChecked>,
    config: &LightningDemoConfig,
) -> Result<ChannelSetup, LightningError> {
    dealer_node.open_channel(
        party_node.node_id(),
        parse_socket_address(config.party_listen_port)?,
        config.channel_amount_sat,
        Some(config.push_to_party_msat),
        None,
    )?;

    let dealer_pending = wait_for_channel_pending(dealer_node, party_node.node_id())?;
    let party_pending = wait_for_channel_pending(party_node, dealer_node.node_id())?;
    if dealer_pending != party_pending {
        return Err(LightningError::Scenario(
            "channel funding outpoints diverged",
        ));
    }

    rpc.mine_blocks(config.channel_ready_blocks, mine_address)?;
    dealer_node.sync_wallets()?;
    party_node.sync_wallets()?;
    let dealer_user_channel_id = wait_for_channel_ready(dealer_node, party_node.node_id())?;
    let party_user_channel_id = wait_for_channel_ready(party_node, dealer_node.node_id())?;

    Ok(ChannelSetup {
        funding_outpoint: dealer_pending,
        dealer_user_channel_id,
        party_user_channel_id,
    })
}

fn wait_for_channel_pending(
    node: &Node,
    counterparty: ldk_node::bitcoin::secp256k1::PublicKey,
) -> Result<bitcoin::OutPoint, LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::ChannelPending {
                funding_txo,
                counterparty_node_id,
                ..
            }) if counterparty_node_id == counterparty => {
                node.event_handled()?;
                return Ok(funding_txo);
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for pending lightning channel",
    ))
}

fn wait_for_channel_ready(
    node: &Node,
    counterparty: ldk_node::bitcoin::secp256k1::PublicKey,
) -> Result<u128, LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::ChannelReady {
                user_channel_id,
                counterparty_node_id,
                ..
            }) if counterparty_node_id == Some(counterparty) => {
                node.event_handled()?;
                return Ok(user_channel_id.0);
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for ready lightning channel",
    ))
}

fn wait_for_channel_usable(
    node: &Node,
    counterparty: ldk_node::bitcoin::secp256k1::PublicKey,
    poll_interval_ms: u64,
    minimum_outbound_msat: Option<u64>,
) -> Result<(), LightningError> {
    for _ in 0..120 {
        let peer_connected = node
            .list_peers()
            .iter()
            .any(|peer| peer.node_id == counterparty && peer.is_connected);
        let channel_ready = node.list_channels().into_iter().any(|channel| {
            channel.counterparty_node_id == counterparty
                && channel.is_channel_ready
                && channel.is_usable
                && minimum_outbound_msat
                    .map(|minimum| channel.outbound_capacity_msat >= minimum)
                    .unwrap_or(true)
        });
        if peer_connected && channel_ready {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(poll_interval_ms.max(100)));
    }
    Err(LightningError::Scenario(
        "timed out waiting for usable lightning channel",
    ))
}

struct HeldInvoice {
    invoice: String,
    amount_msat: u64,
    payment_hash: PaymentHash,
    payment_hash_hex: String,
}

struct ClaimedInvoice {
    observed_preimage: [u8; 32],
}

fn create_held_payment(
    payer: &Node,
    payee: &Node,
    amount_msat: u64,
    description_text: String,
    payment_hash: PaymentHash,
    invoice_expiry_secs: u32,
) -> Result<HeldInvoice, LightningError> {
    let invoice_description =
        Bolt11InvoiceDescription::Direct(Description::new(description_text.clone()).unwrap());
    info!(description = %description_text, amount_msat, "creating lightning invoice");
    let invoice = payee.bolt11_payment().receive_for_hash(
        amount_msat,
        &invoice_description.clone(),
        invoice_expiry_secs,
        payment_hash,
    )?;
    info!(description = %description_text, payment_hash = %payment_hash.0.encode_hex::<String>(), "sending lightning payment");
    let _payment_id = payer.bolt11_payment().send(&invoice, None)?;
    info!(description = %description_text, "waiting for claimable lightning payment");
    let claimable_amount_msat = wait_for_payment_claimable(payee, payment_hash, amount_msat)?;
    Ok(HeldInvoice {
        invoice: invoice.to_string(),
        amount_msat: claimable_amount_msat,
        payment_hash,
        payment_hash_hex: payment_hash.0.encode_hex::<String>(),
    })
}

fn claim_held_payment(
    payer: &Node,
    payee: &Node,
    held: &HeldInvoice,
    preimage_bytes: [u8; 32],
) -> Result<ClaimedInvoice, LightningError> {
    let preimage = PaymentPreimage(preimage_bytes);
    info!(payment_hash = %held.payment_hash_hex, claimable_amount_msat = held.amount_msat, "claiming lightning payment");
    payee
        .bolt11_payment()
        .claim_for_hash(held.payment_hash, held.amount_msat, preimage)?;
    info!(payment_hash = %held.payment_hash_hex, "waiting for payment received event");
    wait_for_payment_received(payee, held.payment_hash, held.amount_msat)?;
    info!(payment_hash = %held.payment_hash_hex, "waiting for payment successful event");
    let observed_preimage = wait_for_payment_successful(payer, held.payment_hash)?;
    Ok(ClaimedInvoice { observed_preimage })
}

fn fail_held_payment(payer: &Node, payee: &Node, held: &HeldInvoice) -> Result<(), LightningError> {
    info!(payment_hash = %held.payment_hash_hex, "failing unclaimable lightning payment");
    payee.bolt11_payment().fail_for_hash(held.payment_hash)?;
    wait_for_payment_failed(payer, held.payment_hash)
}

fn wait_for_payment_claimable(
    node: &Node,
    payment_hash: PaymentHash,
    amount_msat: u64,
) -> Result<u64, LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::PaymentClaimable {
                payment_hash: hash,
                claimable_amount_msat,
                ..
            }) if hash == payment_hash && claimable_amount_msat == amount_msat => {
                node.event_handled()?;
                return Ok(claimable_amount_msat);
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for claimable lightning payment",
    ))
}

fn wait_for_payment_received(
    node: &Node,
    payment_hash: PaymentHash,
    amount_msat: u64,
) -> Result<(), LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::PaymentClaimable {
                payment_hash: hash, ..
            }) if hash == payment_hash => {
                node.event_handled()?;
            }
            Some(Event::PaymentReceived {
                payment_hash: hash,
                amount_msat: received_msat,
                ..
            }) if hash == payment_hash && received_msat == amount_msat => {
                node.event_handled()?;
                return Ok(());
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for received lightning payment",
    ))
}

fn wait_for_payment_successful(
    node: &Node,
    payment_hash: PaymentHash,
) -> Result<[u8; 32], LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::PaymentSuccessful {
                payment_hash: hash,
                payment_preimage: Some(preimage),
                ..
            }) if hash == payment_hash => {
                node.event_handled()?;
                return Ok(preimage.0);
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for successful lightning payment",
    ))
}

fn wait_for_payment_failed(node: &Node, payment_hash: PaymentHash) -> Result<(), LightningError> {
    for _ in 0..120 {
        match node.next_event() {
            Some(Event::PaymentFailed {
                payment_hash: Some(hash),
                ..
            }) if hash == payment_hash => {
                node.event_handled()?;
                return Ok(());
            }
            Some(_) => node.event_handled()?,
            None => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(LightningError::Scenario(
        "timed out waiting for failed lightning payment",
    ))
}

fn parse_socket_address(port: u16) -> Result<SocketAddress, LightningError> {
    format!("127.0.0.1:{port}")
        .parse()
        .map_err(|_| LightningError::Scenario("invalid listening address"))
}

fn parse_rpc_host_port(url: &str) -> Result<(String, u16), LightningError> {
    let trimmed = url.trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme
        .split('/')
        .next()
        .ok_or_else(|| LightningError::InvalidRpcUrl(url.to_owned()))?;
    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| LightningError::InvalidRpcUrl(url.to_owned()))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| LightningError::InvalidRpcUrl(url.to_owned()))?;
    Ok((host.to_owned(), port))
}

fn derive_seed(label: &str) -> [u8; 64] {
    let left = tagged_hash(b"AG/lightning/seed/left", label.as_bytes());
    let right = tagged_hash(b"AG/lightning/seed/right", label.as_bytes());
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&left);
    seed[32..].copy_from_slice(&right);
    seed
}
