use std::{
    fs,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use ag_chain::{
    ChainError, RegtestRpc, RpcAuthConfig, SpendContext, attach_cooperative_script_witness,
    attach_key_spend_witness, attach_refund_script_witness, build_claim_transaction,
    build_funding_transaction, build_protocol_output, build_refund_transaction, p2tr_address,
    rpc_client, sign_key_path_taproot, sign_script_path_schnorr, spend_context,
    taproot_key_spend_message, taproot_script_spend_message,
};
use ag_crypto::{
    CryptoError, ElGamalCiphertext, OprfClientState, PointBytes, PreSignature, ScalarBytes,
    SessionId, adapt_signature, elgamal_decrypt, extract_adaptor_secret_checked, fixed_width_bits,
    point_from_scalar, point_to_compressed, point_to_xonly, sample_scalar, scalar_from_bytes,
    scalar_to_bytes, tagged_hash,
};
use ag_proof::{
    LIGHTNING_PRIZE_LINK_ROLE, LIGHTNING_TICKET_LINK_ROLE, LightningDlogSha256LinkProof,
    LightningDlogSha256LinkStatement, LightningDlogSha256LinkWitness, ProofError, ProtocolVariant,
    payment_hash_for_scalar, prove_lightning_dlog_sha256_link, verify_dlog,
};
use ag_protocol::{
    DealerEngine, DealerHello, DealerResp, DealerState, GuessReq, PROTOCOL_VERSION, PartyEngine,
    PartyHello, PartyState, PersistedSession, ProtocolError, SessionParameters, SessionStore,
    SetupMsg, TranscriptFlow, TranscriptLabel, VerifiedDealerResponse, aggregate_tmp_key,
    append_protocol_message, append_transcript, create_dkg_commit, create_dkg_share,
    finalize_rwin_witness, log_state, new_persisted_session, presign_for_transaction,
    verify_dkg_share,
};
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
    address::{Address, NetworkChecked, NetworkUnchecked},
    consensus::encode::serialize_hex,
    hashes::Hash,
};
use bitcoincore_rpc::{Client, RpcApi, json};
use k256::{ProjectivePoint, Scalar};
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, SeedableRng};
use rayon::join;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

pub const ARTIFACT_ELL_MAX: u8 = 128;
pub const DEFAULT_BOOTSTRAP_BLOCKS: u64 = 101;
pub const DEFAULT_CONFIRMATION_BLOCKS: u64 = 1;
pub const PROTOCOL_FILE_SCHEMA_VERSION: u16 = 1;
pub const PROTOCOL_KIND_PUBLIC_OFFER: &str = "protocol_public_offer";
pub const PROTOCOL_KIND_DEALER_PRIVATE: &str = "protocol_dealer_private";
pub const PROTOCOL_KIND_PARTY_REQUEST: &str = "protocol_party_request";
pub const PROTOCOL_KIND_PARTY_PRIVATE: &str = "protocol_party_private";
pub const PROTOCOL_KIND_DEALER_RESPONSE: &str = "protocol_dealer_response";
pub const PROTOCOL_KIND_CLAIM_SECRET: &str = "protocol_claim_secret";
pub const PROTOCOL_KIND_FINAL_TRANSCRIPT: &str = "protocol_final_transcript";

#[derive(Debug, Error)]
pub enum IntegrationError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("proof error: {0}")]
    Proof(#[from] ProofError),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("chain error: {0}")]
    Chain(#[from] ChainError),
    #[error("rpc error: {0}")]
    Rpc(#[from] bitcoincore_rpc::Error),
    #[error("address validation failed")]
    Address,
    #[error("invalid bitstring for {label}")]
    InvalidBits { label: &'static str },
    #[error("GrothDet Bulletproof runtime rejects ell={ell}; maximum supported ell is 128")]
    EllTooLarge { ell: u8 },
    #[error("missing transaction output for {label}")]
    MissingOutput { label: &'static str },
    #[error("failed to decode transaction output script for {label}")]
    InvalidOutputScript { label: &'static str },
    #[error("scenario invariant failed: {0}")]
    Scenario(&'static str),
    #[error("protocol file handoff currently supports only groth-det-bp")]
    UnsupportedProtocolProfile,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ScenarioKind {
    Winning,
    Losing,
    DealerNeverClaims,
}

impl ScenarioKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Winning => "winning",
            Self::Losing => "losing",
            Self::DealerNeverClaims => "dealer-never-claims",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ArtifactProfile {
    GrothDetBp,
    CutAndChoose,
    CutAndChooseBatched,
}

impl ArtifactProfile {
    pub fn label(self) -> &'static str {
        match self {
            Self::GrothDetBp => "groth_det_bp",
            Self::CutAndChoose => "cut_and_choose",
            Self::CutAndChooseBatched => "cut_and_choose_batched",
        }
    }

    pub fn effective_lambda_win(self, lambda_win: u16) -> u16 {
        match self {
            Self::GrothDetBp => 0,
            Self::CutAndChoose | Self::CutAndChooseBatched => lambda_win,
        }
    }
}

pub fn configure_artifact_profile(
    params: &mut SessionParameters,
    profile: ArtifactProfile,
    lambda_win: u16,
) {
    params.protocol_variant = match profile {
        ArtifactProfile::GrothDetBp => ProtocolVariant::GrothDetBpV1,
        ArtifactProfile::CutAndChoose => ProtocolVariant::CutAndChoose,
        ArtifactProfile::CutAndChooseBatched => ProtocolVariant::CutAndChooseBatched,
    };
    params.lambda_win = profile.effective_lambda_win(lambda_win);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactConfig {
    pub params: SessionParameters,
    pub target_bits: Vec<u8>,
    pub guess_bits: Vec<u8>,
    pub store_path: PathBuf,
    pub rng_seed: Option<[u8; 32]>,
    #[serde(default)]
    pub in_memory_store: bool,
}

impl ArtifactConfig {
    pub fn validate(&self) -> Result<(), IntegrationError> {
        self.params.validate()?;
        validate_bits(self.params.ell, &self.target_bits, "target_bits")?;
        validate_bits(self.params.ell, &self.guess_bits, "guess_bits")?;
        if self.params.ell > ARTIFACT_ELL_MAX {
            return Err(IntegrationError::EllTooLarge {
                ell: self.params.ell,
            });
        }
        Ok(())
    }

    pub fn rng_seed(&self) -> [u8; 32] {
        self.rng_seed
            .unwrap_or_else(|| tagged_hash(b"AG/artifact/seed", &self.params.sid))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegtestConfig {
    pub rpc_url: String,
    pub rpc_auth: RpcAuthConfig,
    pub wallet_name: String,
    pub bootstrap_blocks: u64,
    pub confirmation_blocks: u64,
}

impl Default for RegtestConfig {
    fn default() -> Self {
        Self {
            rpc_url: "http://127.0.0.1:18443".into(),
            rpc_auth: RpcAuthConfig::default(),
            wallet_name: "ag-faucet".into(),
            bootstrap_blocks: DEFAULT_BOOTSTRAP_BLOCKS,
            confirmation_blocks: DEFAULT_CONFIRMATION_BLOCKS,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicNetworkConfig {
    pub rpc_url: String,
    pub rpc_auth: RpcAuthConfig,
    pub network: Network,
    pub tp_delta: u32,
    pub td_delta: u32,
    pub confirmation_blocks: u32,
    pub poll_interval_secs: u64,
}

impl Default for PublicNetworkConfig {
    fn default() -> Self {
        Self {
            rpc_url: "http://127.0.0.1:48332".into(),
            rpc_auth: RpcAuthConfig::default(),
            network: Network::Testnet4,
            tp_delta: 1,
            td_delta: 2,
            confirmation_blocks: 1,
            poll_interval_secs: 15,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FundingOutpointRef {
    pub txid: Txid,
    pub vout: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicFundingPlan {
    pub scenario: ScenarioKind,
    pub config: ArtifactConfig,
    pub network: Network,
    pub tp_delta: u32,
    pub td_delta: u32,
    pub dealer_address: String,
    pub party_address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolFileHeader {
    pub schema_version: u16,
    pub kind: String,
    pub params: SessionParameters,
}

impl ProtocolFileHeader {
    fn new(kind: &'static str, params: SessionParameters) -> Self {
        Self {
            schema_version: PROTOCOL_FILE_SCHEMA_VERSION,
            kind: kind.to_owned(),
            params,
        }
    }
}

macro_rules! impl_protocol_header_deref {
    ($type:ty) => {
        impl std::ops::Deref for $type {
            type Target = ProtocolFileHeader;

            fn deref(&self) -> &Self::Target {
                &self.header
            }
        }
    };
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolPublicOffer {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub dealer_hello: DealerHello,
    pub setup: SetupMsg,
}
impl_protocol_header_deref!(ProtocolPublicOffer);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolDealerPrivate {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub target_bits: Vec<u8>,
    pub sk_d_pay: ScalarBytes,
    pub master_sk_d_oprf: ScalarBytes,
    pub response_served: bool,
}
impl_protocol_header_deref!(ProtocolDealerPrivate);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolDealerInit {
    pub public_offer: ProtocolPublicOffer,
    pub dealer_private: ProtocolDealerPrivate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolPartyRequest {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub party_hello: PartyHello,
    pub guess_request: GuessReq,
}
impl_protocol_header_deref!(ProtocolPartyRequest);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolPartyPrivate {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub sk_p: ScalarBytes,
    pub dealer_oprf_pk: PointBytes,
    pub y_win_point: PointBytes,
    pub guess_bits: Vec<u8>,
    pub guess_request: GuessReq,
    pub oprf_state: OprfClientState,
}
impl_protocol_header_deref!(ProtocolPartyPrivate);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolPartyAccept {
    pub party_request: ProtocolPartyRequest,
    pub party_private: ProtocolPartyPrivate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolDealerResponseFile {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub dealer_response: DealerResp,
}
impl_protocol_header_deref!(ProtocolDealerResponseFile);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolClaimSecret {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub z_scalar: ScalarBytes,
}
impl_protocol_header_deref!(ProtocolClaimSecret);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolDealerRespond {
    pub updated_dealer_private: ProtocolDealerPrivate,
    pub dealer_response: ProtocolDealerResponseFile,
    pub claim_secret: ProtocolClaimSecret,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolFinalTranscript {
    #[serde(flatten)]
    pub header: ProtocolFileHeader,
    pub won: bool,
    pub response_verified: bool,
    pub z_scalar: ScalarBytes,
    pub y_win_point: PointBytes,
    pub y_prime_win: ScalarBytes,
}
impl_protocol_header_deref!(ProtocolFinalTranscript);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OffchainArtifacts {
    pub scenario: ScenarioKind,
    pub session: PersistedSession,
    pub pktmp_compressed: PointBytes,
    pub y_win_scalar: [u8; 32],
    pub y_prime_win: Option<[u8; 32]>,
    pub z_scalar: Option<[u8; 32]>,
    pub dealer_tmp_pubkey: PointBytes,
    pub party_tmp_pubkey: PointBytes,
    pub ticket_claim_presig: PreSignature,
    pub prize_claim_presig: PreSignature,
    pub ticket_claim_signature: Option<Vec<u8>>,
    pub prize_claim_signature: Option<Vec<u8>>,
    pub ticket_refund_signature: Option<Vec<u8>>,
    pub prize_refund_signature: Option<Vec<u8>>,
    pub won: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainArtifacts {
    pub network: Network,
    pub faucet_address: Option<String>,
    pub dealer_source_txid: Txid,
    pub party_source_txid: Txid,
    pub tx_d: Txid,
    pub tx_p: Txid,
    pub tx_pd: Option<Txid>,
    pub tx_dp: Option<Txid>,
    pub tx_refund_p: Option<Txid>,
    pub tx_refund_d: Option<Txid>,
    pub raw_tx_d: String,
    pub raw_tx_p: String,
    pub raw_tx_pd: Option<String>,
    pub raw_tx_dp: Option<String>,
    pub raw_tx_refund_p: Option<String>,
    pub raw_tx_refund_d: Option<String>,
    pub start_height: u64,
    pub end_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioArtifacts {
    pub offchain: OffchainArtifacts,
    pub chain: Option<ChainArtifacts>,
    pub communication: CommunicationReport,
    pub onchain: OnchainCostReport,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightningHtlcRoundOffer {
    pub scenario: ScenarioKind,
    pub session: PersistedSession,
    pub ticket_amount_sat: u64,
    pub prize_amount_sat: u64,
    pub z_point: PointBytes,
    pub y_win_point: PointBytes,
    pub ticket_payment_hash: [u8; 32],
    pub prize_payment_hash: [u8; 32],
    pub ticket_link_proof: LightningDlogSha256LinkProof,
    pub prize_link_proof: LightningDlogSha256LinkProof,
    pub ticket_link_precomputed: bool,
    pub prize_link_precomputed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LightningHtlcRoundOutcome {
    pub scenario: ScenarioKind,
    pub session: PersistedSession,
    pub y_win_scalar: [u8; 32],
    pub y_prime_win: [u8; 32],
    pub z_scalar: [u8; 32],
    pub won: bool,
    pub communication: CommunicationReport,
}

#[derive(Debug)]
pub struct LightningHtlcRound {
    scenario: ScenarioKind,
    prepared: PreparedSession,
    offer: LightningHtlcRoundOffer,
}

#[derive(Clone, Debug)]
pub struct LightningTicketLinkPrecomputation {
    pub scalar: Scalar,
    pub point: ProjectivePoint,
    pub payment_hash: [u8; 32],
    pub proof: LightningDlogSha256LinkProof,
}

#[derive(Clone, Debug)]
pub struct LightningPrizeLinkPrecomputation {
    pub point: ProjectivePoint,
    pub payment_hash: [u8; 32],
    pub proof: LightningDlogSha256LinkProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommunicationMessageReport {
    pub step: TranscriptLabel,
    pub message_type: TranscriptLabel,
    pub flow: TranscriptFlow,
    pub payload_bytes: usize,
    pub wire_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommunicationReport {
    pub dealer_to_party_bytes: u64,
    pub party_to_dealer_bytes: u64,
    pub total_bytes: u64,
    pub messages: Vec<CommunicationMessageReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransactionCostReport {
    pub label: String,
    pub txid: Txid,
    pub input_value_sat: u64,
    pub output_value_sat: u64,
    pub fee_sat: u64,
    pub total_size_bytes: usize,
    pub witness_size_bytes: usize,
    pub weight_wu: u64,
    pub vsize_vb: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OnchainCostReport {
    pub transaction_count: usize,
    pub total_fee_sat: u64,
    pub total_weight_wu: u64,
    pub total_vsize_vb: u64,
    pub transactions: Vec<TransactionCostReport>,
}

#[derive(Debug)]
struct PreparedSession {
    session: PersistedSession,
    store: SessionStore,
    dealer: DealerEngine,
    party: PartyEngine,
    sk_d_pay: Scalar,
    sk_p: Scalar,
    oprf_state: OprfClientState,
    dealer_response: PreparedDealerResponse,
    z_point: ProjectivePoint,
    z_scalar: Scalar,
    y_win_scalar: Scalar,
    y_win_point: ProjectivePoint,
    dealer_tmp_share: Scalar,
    party_tmp_share: Scalar,
    dealer_tmp_public: ProjectivePoint,
    party_tmp_public: ProjectivePoint,
    pktmp: ProjectivePoint,
}

#[derive(Debug)]
enum PreparedDealerResponse {
    PointElGamal(ElGamalCiphertext),
}

#[derive(Clone, Debug)]
struct FundingSource {
    outpoint: OutPoint,
    prevout: TxOut,
    funding_txid: Txid,
}

#[derive(Clone, Debug)]
struct PreparedTransactions {
    tx_d: Transaction,
    tx_p: Transaction,
    tx_pd: Transaction,
    tx_dp: Transaction,
    tx_refund_p: Transaction,
    tx_refund_d: Transaction,
    ctx_d: SpendContext,
    ctx_p: SpendContext,
    presig_pd: PreSignature,
    presig_dp: PreSignature,
    funding_input_d_sat: u64,
    funding_input_p_sat: u64,
}

#[derive(Clone, Debug)]
struct CompletedScenario {
    offchain: OffchainArtifacts,
    txs: PreparedTransactions,
}

#[derive(Clone, Debug, Serialize)]
struct TransactionRecord {
    label: &'static str,
    txid: Txid,
    hex: String,
}

#[derive(Clone, Debug, Serialize)]
struct PresignPartialRecord {
    version: u16,
    sid: SessionId,
    tx_label: &'static str,
    partial_s: [u8; 32],
}

fn communication_report(session: &PersistedSession) -> CommunicationReport {
    let messages = session
        .transcript
        .iter()
        .filter_map(|entry| match entry.flow {
            TranscriptFlow::DealerToParty | TranscriptFlow::PartyToDealer => {
                Some(CommunicationMessageReport {
                    step: entry.step,
                    message_type: entry.message_type,
                    flow: entry.flow.clone(),
                    payload_bytes: entry.payload.len(),
                    wire_bytes: entry.wire_bytes,
                })
            }
            TranscriptFlow::Local => None,
        })
        .collect::<Vec<_>>();
    let dealer_to_party_bytes = messages
        .iter()
        .filter(|entry| matches!(entry.flow, TranscriptFlow::DealerToParty))
        .map(|entry| entry.wire_bytes)
        .sum();
    let party_to_dealer_bytes = messages
        .iter()
        .filter(|entry| matches!(entry.flow, TranscriptFlow::PartyToDealer))
        .map(|entry| entry.wire_bytes)
        .sum();
    CommunicationReport {
        dealer_to_party_bytes,
        party_to_dealer_bytes,
        total_bytes: dealer_to_party_bytes + party_to_dealer_bytes,
        messages,
    }
}

fn tx_cost_report(label: &str, tx: &Transaction, input_value_sat: u64) -> TransactionCostReport {
    let output_value_sat = tx
        .output
        .iter()
        .map(|output| output.value.to_sat())
        .sum::<u64>();
    let fee_sat = input_value_sat.saturating_sub(output_value_sat);
    let witness_size_bytes = tx.input.iter().map(|input| input.witness.size()).sum();
    TransactionCostReport {
        label: label.to_owned(),
        txid: tx.compute_txid(),
        input_value_sat,
        output_value_sat,
        fee_sat,
        total_size_bytes: tx.total_size(),
        witness_size_bytes,
        weight_wu: tx.weight().to_wu(),
        vsize_vb: tx.vsize() as u64,
    }
}

fn onchain_report(scenario: ScenarioKind, txs: &PreparedTransactions) -> OnchainCostReport {
    let mut transactions = vec![
        tx_cost_report("txD", &txs.tx_d, txs.funding_input_d_sat),
        tx_cost_report("txP", &txs.tx_p, txs.funding_input_p_sat),
    ];
    match scenario {
        ScenarioKind::Winning => {
            transactions.push(tx_cost_report(
                "txPD",
                &txs.tx_pd,
                txs.ctx_p.prevout.value.to_sat(),
            ));
            transactions.push(tx_cost_report(
                "txDP",
                &txs.tx_dp,
                txs.ctx_d.prevout.value.to_sat(),
            ));
        }
        ScenarioKind::Losing => {
            transactions.push(tx_cost_report(
                "txPD",
                &txs.tx_pd,
                txs.ctx_p.prevout.value.to_sat(),
            ));
            transactions.push(tx_cost_report(
                "txrfndD",
                &txs.tx_refund_d,
                txs.ctx_d.prevout.value.to_sat(),
            ));
        }
        ScenarioKind::DealerNeverClaims => {
            transactions.push(tx_cost_report(
                "txrfndP",
                &txs.tx_refund_p,
                txs.ctx_p.prevout.value.to_sat(),
            ));
            transactions.push(tx_cost_report(
                "txrfndD",
                &txs.tx_refund_d,
                txs.ctx_d.prevout.value.to_sat(),
            ));
        }
    }
    OnchainCostReport {
        transaction_count: transactions.len(),
        total_fee_sat: transactions.iter().map(|tx| tx.fee_sat).sum(),
        total_weight_wu: transactions.iter().map(|tx| tx.weight_wu).sum(),
        total_vsize_vb: transactions.iter().map(|tx| tx.vsize_vb).sum(),
        transactions,
    }
}

pub fn run_simulated_scenario(
    config: ArtifactConfig,
    scenario: ScenarioKind,
) -> Result<ScenarioArtifacts, IntegrationError> {
    let mut rng = build_rng(&config);
    let mut prepared = prepare_session(&config, &mut rng)?;
    let source_d = synthetic_funding_source(
        &prepared.session.params.sid,
        b"dealer-source",
        prepared.session.params.prize_value_sat,
    );
    let source_p = synthetic_funding_source(
        &prepared.session.params.sid,
        b"party-source",
        prepared.session.params.ticket_value_sat,
    );
    let txs = prepare_transactions(&mut prepared, source_d, source_p, &mut rng)?;
    let completed = complete_scenario(prepared, txs, scenario, None)?;
    let onchain = onchain_report(scenario, &completed.txs);
    let offchain = completed.offchain;
    let communication = communication_report(&offchain.session);
    Ok(ScenarioArtifacts {
        offchain,
        chain: None,
        communication,
        onchain,
    })
}

pub fn prepare_lightning_htlc_round(
    config: ArtifactConfig,
    scenario: ScenarioKind,
) -> Result<LightningHtlcRound, IntegrationError> {
    prepare_lightning_htlc_round_with_precomputed_ticket_link(config, scenario, None)
}

pub fn precompute_lightning_ticket_link(
    config: &ArtifactConfig,
) -> Result<LightningTicketLinkPrecomputation, IntegrationError> {
    config.validate()?;
    let mut seed_material = Vec::with_capacity(128);
    seed_material.extend_from_slice(&config.rng_seed());
    seed_material.extend_from_slice(b"lightning-ticket-link");
    seed_material.extend_from_slice(config.store_path.to_string_lossy().as_bytes());
    let mut rng =
        ChaCha20Rng::from_seed(tagged_hash(b"AG/lightning/link/precompute", &seed_material));
    let scalar = sample_scalar(&mut rng);
    let point = point_from_scalar(&scalar);
    let payment_hash = payment_hash_for_scalar(&scalar);
    let proof = prove_lightning_dlog_sha256_link(
        &LightningDlogSha256LinkStatement {
            sid: &config.params.sid,
            role: LIGHTNING_TICKET_LINK_ROLE,
            point: &point,
            payment_hash: &payment_hash,
        },
        &LightningDlogSha256LinkWitness { scalar: &scalar },
    )?;
    Ok(LightningTicketLinkPrecomputation {
        scalar,
        point,
        payment_hash,
        proof,
    })
}

pub fn prepare_lightning_htlc_round_with_precomputed_ticket_link(
    config: ArtifactConfig,
    scenario: ScenarioKind,
    precomputed_ticket_link: Option<LightningTicketLinkPrecomputation>,
) -> Result<LightningHtlcRound, IntegrationError> {
    prepare_lightning_htlc_round_with_precomputed_links(
        config,
        scenario,
        precomputed_ticket_link,
        None,
    )
}

pub fn prepare_lightning_htlc_round_with_precomputed_links(
    config: ArtifactConfig,
    scenario: ScenarioKind,
    precomputed_ticket_link: Option<LightningTicketLinkPrecomputation>,
    precomputed_prize_link: Option<LightningPrizeLinkPrecomputation>,
) -> Result<LightningHtlcRound, IntegrationError> {
    if matches!(scenario, ScenarioKind::DealerNeverClaims) {
        return Err(IntegrationError::Scenario(
            "Lightning HTLC round requires a ticket-claim scenario",
        ));
    }
    let mut rng = build_rng(&config);
    let prepared = prepare_session_with_ticket_z(
        &config,
        &mut rng,
        precomputed_ticket_link
            .as_ref()
            .map(|link| (link.point, link.scalar)),
    )?;
    let ticket_payment_hash = payment_hash_for_scalar(&prepared.z_scalar);
    let prize_payment_hash = payment_hash_for_scalar(&prepared.y_win_scalar);
    let ticket_link_precomputed = precomputed_ticket_link.is_some();
    let prize_link_precomputed = precomputed_prize_link.is_some();
    let ticket_link_proof = if let Some(precomputed) = precomputed_ticket_link {
        if precomputed.point != prepared.z_point || precomputed.payment_hash != ticket_payment_hash
        {
            return Err(IntegrationError::Scenario(
                "precomputed ticket link does not match prepared response",
            ));
        }
        precomputed.proof
    } else {
        prove_lightning_dlog_sha256_link(
            &LightningDlogSha256LinkStatement {
                sid: &prepared.session.params.sid,
                role: LIGHTNING_TICKET_LINK_ROLE,
                point: &prepared.z_point,
                payment_hash: &ticket_payment_hash,
            },
            &LightningDlogSha256LinkWitness {
                scalar: &prepared.z_scalar,
            },
        )?
    };
    let prize_link_proof = if let Some(precomputed) = precomputed_prize_link {
        if precomputed.point != prepared.y_win_point
            || precomputed.payment_hash != prize_payment_hash
        {
            return Err(IntegrationError::Scenario(
                "precomputed prize link does not match prepared setup",
            ));
        }
        precomputed.proof
    } else {
        prove_lightning_dlog_sha256_link(
            &LightningDlogSha256LinkStatement {
                sid: &prepared.session.params.sid,
                role: LIGHTNING_PRIZE_LINK_ROLE,
                point: &prepared.y_win_point,
                payment_hash: &prize_payment_hash,
            },
            &LightningDlogSha256LinkWitness {
                scalar: &prepared.y_win_scalar,
            },
        )?
    };
    let offer = LightningHtlcRoundOffer {
        scenario,
        session: prepared.session.clone(),
        ticket_amount_sat: prepared.session.params.ticket_value_sat,
        prize_amount_sat: prepared.session.params.prize_value_sat,
        z_point: PointBytes::compressed(&prepared.z_point),
        y_win_point: PointBytes::compressed(&prepared.y_win_point),
        ticket_payment_hash,
        prize_payment_hash,
        ticket_link_proof,
        prize_link_proof,
        ticket_link_precomputed,
        prize_link_precomputed,
    };
    Ok(LightningHtlcRound {
        scenario,
        prepared,
        offer,
    })
}

impl LightningHtlcRound {
    pub fn offer(&self) -> LightningHtlcRoundOffer {
        self.offer.clone()
    }

    pub fn dealer_ticket_preimage_for_demo(&self) -> [u8; 32] {
        scalar_to_bytes(&self.prepared.z_scalar)
    }

    pub fn complete_with_ticket_preimage(
        mut self,
        ticket_preimage: [u8; 32],
    ) -> Result<LightningHtlcRoundOutcome, IntegrationError> {
        let extracted_z = scalar_from_bytes(ticket_preimage)?;
        if point_from_scalar(&extracted_z) != self.prepared.z_point {
            return Err(IntegrationError::Scenario(
                "Lightning ticket preimage does not match dealer response statement",
            ));
        }

        let y_prime = match &self.prepared.dealer_response {
            PreparedDealerResponse::PointElGamal(ciphertext) => {
                let blinded_response = elgamal_decrypt(&extracted_z, ciphertext)?;
                finalize_rwin_witness(
                    &self.prepared.session.params.sid,
                    &self.prepared.oprf_state,
                    &blinded_response,
                    self.prepared.session.params.ell,
                )?
            }
        };
        let did_win = point_from_scalar(&y_prime) == self.prepared.y_win_point;
        match self.scenario {
            ScenarioKind::Winning if !did_win => {
                return Err(IntegrationError::Scenario(
                    "winning scenario did not produce the winning witness",
                ));
            }
            ScenarioKind::Losing if did_win => {
                return Err(IntegrationError::Scenario(
                    "losing scenario unexpectedly hit the winning witness",
                ));
            }
            ScenarioKind::DealerNeverClaims => {
                return Err(IntegrationError::Scenario(
                    "Lightning HTLC round cannot complete a dealer-never-claims scenario",
                ));
            }
            _ => {}
        }

        self.prepared.session.dealer_state = DealerState::TicketClaimBroadcast;
        self.prepared.session.party_state = if did_win {
            PartyState::Won
        } else {
            PartyState::Lost
        };
        append_record_and_persist(
            &self.prepared.store,
            &mut self.prepared.session,
            TranscriptLabel::OprfResult,
            &OutcomeRecord {
                won: did_win,
                y_prime: scalar_to_bytes(&y_prime),
                z_scalar: ticket_preimage,
            },
        )?;

        let communication = communication_report(&self.prepared.session);
        Ok(LightningHtlcRoundOutcome {
            scenario: self.scenario,
            session: self.prepared.session,
            y_win_scalar: scalar_to_bytes(&self.prepared.y_win_scalar),
            y_prime_win: scalar_to_bytes(&y_prime),
            z_scalar: ticket_preimage,
            won: did_win,
            communication,
        })
    }
}

pub fn run_regtest_scenario(
    config: ArtifactConfig,
    regtest: RegtestConfig,
    scenario: ScenarioKind,
) -> Result<ScenarioArtifacts, IntegrationError> {
    let mut rng = build_rng(&config);
    let mut prepared = prepare_session(&config, &mut rng)?;
    let rpc = RegtestRpc::new(&regtest.rpc_url, &regtest.rpc_auth)?;
    let wallet = ensure_wallet_client(&regtest)?;
    let faucet_address = ensure_checked_address(wallet.get_new_address(None, None)?)?;
    let start_height = rpc.block_height()?;
    if regtest.bootstrap_blocks > 0 {
        rpc.mine_blocks(regtest.bootstrap_blocks, &faucet_address)?;
    }
    let dealer_source = fund_source(
        &wallet,
        &rpc,
        &faucet_address,
        &p2tr_address(&prepared.dealer.pk_d_pay)?,
        prepared.session.params.prize_value_sat,
        regtest.confirmation_blocks,
        "dealer_source",
    )?;
    let party_source = fund_source(
        &wallet,
        &rpc,
        &faucet_address,
        &p2tr_address(&prepared.party.pk_p)?,
        prepared.session.params.ticket_value_sat,
        regtest.confirmation_blocks,
        "party_source",
    )?;
    let txs = prepare_transactions(
        &mut prepared,
        dealer_source.clone(),
        party_source.clone(),
        &mut rng,
    )?;
    let completed = complete_scenario(
        prepared,
        txs.clone(),
        scenario,
        Some(RegtestRuntime {
            rpc,
            mine_address: faucet_address.clone(),
            confirmation_blocks: regtest.confirmation_blocks,
        }),
    )?;
    let onchain = onchain_report(scenario, &completed.txs);
    let mut offchain = completed.offchain;
    let regtest = offchain
        .session
        .transcript
        .iter()
        .find_map(|entry| {
            (entry.step == TranscriptLabel::RegtestSummary)
                .then(|| decode_regtest_summary(&entry.payload))
        })
        .transpose()?;
    offchain.session = SessionStore::open(&config.store_path)?
        .load(&config.params.sid)?
        .ok_or(IntegrationError::Scenario("persisted session disappeared"))?;
    let communication = communication_report(&offchain.session);
    Ok(ScenarioArtifacts {
        offchain,
        chain: Some(ChainArtifacts {
            network: Network::Regtest,
            faucet_address: Some(faucet_address.to_string()),
            dealer_source_txid: dealer_source.funding_txid,
            party_source_txid: party_source.funding_txid,
            tx_d: regtest
                .as_ref()
                .map(|summary| summary.tx_d)
                .ok_or(IntegrationError::Scenario("missing regtest tx_d"))?,
            tx_p: regtest
                .as_ref()
                .map(|summary| summary.tx_p)
                .ok_or(IntegrationError::Scenario("missing regtest tx_p"))?,
            tx_pd: regtest.as_ref().and_then(|summary| summary.tx_pd),
            tx_dp: regtest.as_ref().and_then(|summary| summary.tx_dp),
            tx_refund_p: regtest.as_ref().and_then(|summary| summary.tx_refund_p),
            tx_refund_d: regtest.as_ref().and_then(|summary| summary.tx_refund_d),
            raw_tx_d: regtest
                .as_ref()
                .map(|summary| summary.raw_tx_d.clone())
                .ok_or(IntegrationError::Scenario("missing regtest raw tx_d"))?,
            raw_tx_p: regtest
                .as_ref()
                .map(|summary| summary.raw_tx_p.clone())
                .ok_or(IntegrationError::Scenario("missing regtest raw tx_p"))?,
            raw_tx_pd: regtest
                .as_ref()
                .and_then(|summary| summary.raw_tx_pd.clone()),
            raw_tx_dp: regtest
                .as_ref()
                .and_then(|summary| summary.raw_tx_dp.clone()),
            raw_tx_refund_p: regtest
                .as_ref()
                .and_then(|summary| summary.raw_tx_refund_p.clone()),
            raw_tx_refund_d: regtest
                .as_ref()
                .and_then(|summary| summary.raw_tx_refund_d.clone()),
            start_height,
            end_height: regtest
                .as_ref()
                .map(|summary| summary.end_height)
                .ok_or(IntegrationError::Scenario("missing regtest end height"))?,
        }),
        communication,
        onchain,
    })
}

fn build_rng(config: &ArtifactConfig) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(config.rng_seed())
}

fn validate_protocol_file(
    actual_kind: &str,
    schema_version: u16,
    expected_kind: &'static str,
) -> Result<(), IntegrationError> {
    if schema_version != PROTOCOL_FILE_SCHEMA_VERSION || actual_kind != expected_kind {
        return Err(IntegrationError::Scenario("unexpected protocol file kind"));
    }
    Ok(())
}

fn require_protocol_handoff_profile(params: &SessionParameters) -> Result<(), IntegrationError> {
    if params.protocol_variant != ProtocolVariant::GrothDetBpV1 {
        return Err(IntegrationError::UnsupportedProtocolProfile);
    }
    Ok(())
}

fn participant_addresses(
    config: &ArtifactConfig,
    network: Network,
) -> Result<(String, String), IntegrationError> {
    let mut rng = build_rng(config);
    let sk_d_pay = sample_scalar(&mut rng);
    let sk_d_oprf = sample_scalar(&mut rng);
    let sk_p = sample_scalar(&mut rng);
    let dealer = DealerEngine::new(
        config.params.clone(),
        sk_d_pay,
        sk_d_oprf,
        config.target_bits.clone(),
    )?;
    let party = PartyEngine::new(config.params.clone(), sk_p)?;
    Ok((
        ag_chain::p2tr_address_for_network(&dealer.pk_d_pay, network)?.to_string(),
        ag_chain::p2tr_address_for_network(&party.pk_p, network)?.to_string(),
    ))
}

pub fn build_public_funding_plan(
    config: ArtifactConfig,
    scenario: ScenarioKind,
    network: Network,
    tp_delta: u32,
    td_delta: u32,
) -> Result<PublicFundingPlan, IntegrationError> {
    let (dealer_address, party_address) = participant_addresses(&config, network)?;
    Ok(PublicFundingPlan {
        scenario,
        config,
        network,
        tp_delta,
        td_delta,
        dealer_address,
        party_address,
    })
}

pub fn protocol_dealer_init(
    config: ArtifactConfig,
) -> Result<ProtocolDealerInit, IntegrationError> {
    config.validate()?;
    require_protocol_handoff_profile(&config.params)?;
    let mut rng = OsRng;
    let sk_d_pay = sample_scalar(&mut rng);
    let master_sk_d_oprf = sample_scalar(&mut rng);
    let dealer = DealerEngine::new(
        config.params.clone(),
        sk_d_pay,
        master_sk_d_oprf,
        config.target_bits.clone(),
    )?;
    let dealer_hello = dealer.hello(&mut rng);
    let (setup, _) = dealer.setup(&mut rng)?;
    Ok(ProtocolDealerInit {
        public_offer: ProtocolPublicOffer {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_PUBLIC_OFFER, config.params.clone()),
            dealer_hello,
            setup,
        },
        dealer_private: ProtocolDealerPrivate {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_DEALER_PRIVATE, config.params),
            target_bits: config.target_bits,
            sk_d_pay: ScalarBytes::encode(&sk_d_pay),
            master_sk_d_oprf: ScalarBytes::encode(&master_sk_d_oprf),
            response_served: false,
        },
    })
}

pub fn protocol_party_accept(
    offer: ProtocolPublicOffer,
    guess_bits: Vec<u8>,
) -> Result<ProtocolPartyAccept, IntegrationError> {
    validate_protocol_file(
        &offer.kind,
        offer.schema_version,
        PROTOCOL_KIND_PUBLIC_OFFER,
    )?;
    offer.params.validate()?;
    require_protocol_handoff_profile(&offer.params)?;
    validate_bits(offer.params.ell, &guess_bits, "guess_bits")?;
    let mut rng = OsRng;
    let sk_p = sample_scalar(&mut rng);
    let party = PartyEngine::new(offer.params.clone(), sk_p)?;
    let party_hello = party.accept(&offer.dealer_hello, &mut rng)?;
    let dealer_oprf_pk = offer.dealer_hello.pk_d_oprf_compressed.decode()?;
    let y_win_point = party.verify_setup(&dealer_oprf_pk, &offer.setup)?;
    let (guess_request, oprf_state) = party.make_guess_request(guess_bits.clone(), &mut rng)?;
    Ok(ProtocolPartyAccept {
        party_request: ProtocolPartyRequest {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_PARTY_REQUEST, offer.params.clone()),
            party_hello,
            guess_request: guess_request.clone(),
        },
        party_private: ProtocolPartyPrivate {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_PARTY_PRIVATE, offer.header.params),
            sk_p: ScalarBytes::encode(&sk_p),
            dealer_oprf_pk: PointBytes::compressed(&dealer_oprf_pk),
            y_win_point: PointBytes::compressed(&y_win_point),
            guess_bits,
            guess_request,
            oprf_state,
        },
    })
}

pub fn protocol_dealer_respond(
    mut private: ProtocolDealerPrivate,
    request: ProtocolPartyRequest,
) -> Result<ProtocolDealerRespond, IntegrationError> {
    validate_protocol_file(
        &private.kind,
        private.schema_version,
        PROTOCOL_KIND_DEALER_PRIVATE,
    )?;
    validate_protocol_file(
        &request.kind,
        request.schema_version,
        PROTOCOL_KIND_PARTY_REQUEST,
    )?;
    if private.params != request.params {
        return Err(IntegrationError::Scenario(
            "dealer private state and party request do not match",
        ));
    }
    private.params.validate()?;
    require_protocol_handoff_profile(&private.params)?;
    if private.response_served {
        return Err(IntegrationError::Scenario(
            "dealer private state has already served a response",
        ));
    }
    if !request.party_hello.accept
        || request.party_hello.version != PROTOCOL_VERSION
        || request.party_hello.sid != private.params.sid
        || request.guess_request.version != PROTOCOL_VERSION
        || request.guess_request.sid != private.params.sid
    {
        return Err(IntegrationError::Scenario("invalid party request"));
    }
    let party_pk = request.party_hello.pk_p_compressed.decode()?;
    if !verify_dlog(
        &private.params.sid,
        b"AG/session/dlog/party",
        &party_pk,
        &request.party_hello.pi_pk_p,
    )? {
        return Err(IntegrationError::Scenario(
            "party dlog proof verification failed",
        ));
    }

    let dealer = DealerEngine::new(
        private.params.clone(),
        private.sk_d_pay.decode()?,
        private.master_sk_d_oprf.decode()?,
        private.target_bits.clone(),
    )?;
    let mut rng = OsRng;
    let (dealer_response, z_scalar) = dealer.blinded_response(&request.guess_request, &mut rng)?;
    private.response_served = true;
    Ok(ProtocolDealerRespond {
        updated_dealer_private: private.clone(),
        dealer_response: ProtocolDealerResponseFile {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_DEALER_RESPONSE, private.params.clone()),
            dealer_response,
        },
        claim_secret: ProtocolClaimSecret {
            header: ProtocolFileHeader::new(PROTOCOL_KIND_CLAIM_SECRET, private.header.params),
            z_scalar: ScalarBytes::encode(&z_scalar),
        },
    })
}

pub fn protocol_party_finalize(
    private: ProtocolPartyPrivate,
    response: ProtocolDealerResponseFile,
    claim_secret: ProtocolClaimSecret,
) -> Result<ProtocolFinalTranscript, IntegrationError> {
    validate_protocol_file(
        &private.kind,
        private.schema_version,
        PROTOCOL_KIND_PARTY_PRIVATE,
    )?;
    validate_protocol_file(
        &response.kind,
        response.schema_version,
        PROTOCOL_KIND_DEALER_RESPONSE,
    )?;
    validate_protocol_file(
        &claim_secret.kind,
        claim_secret.schema_version,
        PROTOCOL_KIND_CLAIM_SECRET,
    )?;
    if private.params != response.params || private.params != claim_secret.params {
        return Err(IntegrationError::Scenario(
            "party private state, dealer response, and claim secret do not match",
        ));
    }
    private.params.validate()?;
    require_protocol_handoff_profile(&private.params)?;
    let party = PartyEngine::new(private.params.clone(), private.sk_p.decode()?)?;
    let dealer_oprf_pk = private.dealer_oprf_pk.decode()?;
    let verified = party.verify_response(
        &dealer_oprf_pk,
        &private.guess_request,
        &response.dealer_response,
    )?;
    let z_scalar = claim_secret.z_scalar.decode()?;
    let y_prime = match verified {
        VerifiedDealerResponse::PointElGamal {
            z_point,
            ciphertext,
        } => {
            // The response proof binds the ciphertext to z_point; settlement must
            // reveal the matching scalar before the party decrypts the OPRF reply.
            if point_from_scalar(&z_scalar) != z_point {
                return Err(IntegrationError::Scenario(
                    "claim secret does not match dealer response statement",
                ));
            }
            let blinded_response = elgamal_decrypt(&z_scalar, &ciphertext)?;
            finalize_rwin_witness(
                &private.params.sid,
                &private.oprf_state,
                &blinded_response,
                private.params.ell,
            )?
        }
    };
    let y_win_point = private.y_win_point.decode()?;
    let won = point_from_scalar(&y_prime) == y_win_point;
    Ok(ProtocolFinalTranscript {
        header: ProtocolFileHeader::new(PROTOCOL_KIND_FINAL_TRANSCRIPT, private.header.params),
        won,
        response_verified: true,
        z_scalar: claim_secret.z_scalar,
        y_win_point: private.y_win_point,
        y_prime_win: ScalarBytes::encode(&y_prime),
    })
}

pub fn run_public_scenario(
    mut plan: PublicFundingPlan,
    public: PublicNetworkConfig,
    dealer_funding: FundingOutpointRef,
    party_funding: FundingOutpointRef,
) -> Result<ScenarioArtifacts, IntegrationError> {
    let rpc = RegtestRpc::new(&public.rpc_url, &public.rpc_auth)?;
    let base_height = rpc.block_height()? as u32;
    plan.config.params.t_p_height = base_height + public.tp_delta;
    plan.config.params.t_d_height = base_height + public.td_delta;

    let mut rng = build_rng(&plan.config);
    let mut prepared = prepare_session(&plan.config, &mut rng)?;
    let dealer_source = resolve_public_funding_source(
        &rpc.client,
        &prepared.dealer.pk_d_pay,
        public.network,
        &dealer_funding,
    )?;
    let party_source = resolve_public_funding_source(
        &rpc.client,
        &prepared.party.pk_p,
        public.network,
        &party_funding,
    )?;
    let txs = prepare_transactions(
        &mut prepared,
        dealer_source.clone(),
        party_source.clone(),
        &mut rng,
    )?;
    let completed = complete_scenario(prepared, txs, plan.scenario, None)?;
    broadcast_public_scenario(
        &rpc,
        &completed.txs,
        &plan.config.params,
        plan.scenario,
        public.confirmation_blocks,
        public.poll_interval_secs,
    )?;
    let onchain = onchain_report(plan.scenario, &completed.txs);
    let communication = communication_report(&completed.offchain.session);
    Ok(ScenarioArtifacts {
        offchain: completed.offchain,
        chain: Some(ChainArtifacts {
            network: public.network,
            faucet_address: None,
            dealer_source_txid: dealer_source.funding_txid,
            party_source_txid: party_source.funding_txid,
            tx_d: completed.txs.tx_d.compute_txid(),
            tx_p: completed.txs.tx_p.compute_txid(),
            tx_pd: matches!(plan.scenario, ScenarioKind::Winning | ScenarioKind::Losing)
                .then_some(completed.txs.tx_pd.compute_txid()),
            tx_dp: matches!(plan.scenario, ScenarioKind::Winning)
                .then_some(completed.txs.tx_dp.compute_txid()),
            tx_refund_p: matches!(plan.scenario, ScenarioKind::DealerNeverClaims)
                .then_some(completed.txs.tx_refund_p.compute_txid()),
            tx_refund_d: matches!(
                plan.scenario,
                ScenarioKind::Losing | ScenarioKind::DealerNeverClaims
            )
            .then_some(completed.txs.tx_refund_d.compute_txid()),
            raw_tx_d: serialize_hex(&completed.txs.tx_d),
            raw_tx_p: serialize_hex(&completed.txs.tx_p),
            raw_tx_pd: matches!(plan.scenario, ScenarioKind::Winning | ScenarioKind::Losing)
                .then_some(serialize_hex(&completed.txs.tx_pd)),
            raw_tx_dp: matches!(plan.scenario, ScenarioKind::Winning)
                .then_some(serialize_hex(&completed.txs.tx_dp)),
            raw_tx_refund_p: matches!(plan.scenario, ScenarioKind::DealerNeverClaims)
                .then_some(serialize_hex(&completed.txs.tx_refund_p)),
            raw_tx_refund_d: matches!(
                plan.scenario,
                ScenarioKind::Losing | ScenarioKind::DealerNeverClaims
            )
            .then_some(serialize_hex(&completed.txs.tx_refund_d)),
            start_height: base_height as u64,
            end_height: rpc.block_height()?,
        }),
        communication,
        onchain,
    })
}

fn validate_bits(ell: u8, bits: &[u8], label: &'static str) -> Result<(), IntegrationError> {
    let width = (ell as usize).div_ceil(8);
    if bits.len() != width {
        return Err(IntegrationError::InvalidBits { label });
    }
    if !ell.is_multiple_of(8) {
        let used = ell % 8;
        let mask = (1u8 << used) - 1;
        if bits[0] & !mask != 0 {
            return Err(IntegrationError::InvalidBits { label });
        }
    }
    Ok(())
}

fn prepare_session(
    config: &ArtifactConfig,
    rng: &mut ChaCha20Rng,
) -> Result<PreparedSession, IntegrationError> {
    prepare_session_with_ticket_z(config, rng, None)
}

fn prepare_session_with_ticket_z(
    config: &ArtifactConfig,
    rng: &mut ChaCha20Rng,
    ticket_z: Option<(ProjectivePoint, Scalar)>,
) -> Result<PreparedSession, IntegrationError> {
    config.validate()?;
    if !config.in_memory_store {
        ensure_parent(&config.store_path)?;
    }

    let store = if config.in_memory_store {
        SessionStore::open(":memory:")?
    } else {
        SessionStore::open(&config.store_path)?
    };
    let sk_d_pay = sample_scalar(rng);
    let sk_d_oprf = sample_scalar(rng);
    let sk_p = sample_scalar(rng);
    let dealer = DealerEngine::new(
        config.params.clone(),
        sk_d_pay,
        sk_d_oprf,
        config.target_bits.clone(),
    )?;
    let party = PartyEngine::new(config.params.clone(), sk_p)?;
    let mut session = new_persisted_session(
        config.params.clone(),
        &dealer.pk_d_pay,
        &dealer.pk_d_oprf,
        &party.pk_p,
    );
    persist_session(&store, &mut session)?;

    let dealer_hello = dealer.hello(rng);
    session.dealer_state = DealerState::Negotiated;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::DealerHello,
        TranscriptFlow::DealerToParty,
        &dealer_hello,
    )?;

    let party_hello = party.accept(&dealer_hello, rng)?;
    let party_pk = party_hello.pk_p_compressed.decode()?;
    if !verify_dlog(
        &config.params.sid,
        b"AG/session/dlog/party",
        &party_pk,
        &party_hello.pi_pk_p,
    )? {
        return Err(IntegrationError::Scenario(
            "party dlog proof verification failed",
        ));
    }
    session.party_state = PartyState::Negotiated;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::PartyHello,
        TranscriptFlow::PartyToDealer,
        &party_hello,
    )?;

    let (setup, y_win_scalar, y_win_point) = match config.params.protocol_variant {
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            let (setup_commit, state, y_win_scalar) = dealer.setup_commit(rng)?;
            append_message_and_persist(
                &store,
                &mut session,
                TranscriptLabel::SetupCommit,
                TranscriptFlow::DealerToParty,
                &setup_commit,
            )?;
            let setup_challenge = party.challenge_setup(&dealer.pk_d_oprf, &setup_commit, rng)?;
            append_message_and_persist(
                &store,
                &mut session,
                TranscriptLabel::SetupChallenge,
                TranscriptFlow::PartyToDealer,
                &setup_challenge,
            )?;
            let setup = dealer.finish_setup(&setup_commit, state, &setup_challenge, rng)?;
            let y_win_point =
                party.verify_setup_with_challenge(&dealer.pk_d_oprf, &setup, &setup_challenge)?;
            (setup, y_win_scalar, y_win_point)
        }
        ProtocolVariant::GrothDetBpV1 => {
            let (setup, y_win_scalar) = dealer.setup(rng)?;
            let y_win_point = party.verify_setup(&dealer.pk_d_oprf, &setup)?;
            (setup, y_win_scalar, y_win_point)
        }
    };
    session.artifacts.y_win_point = Some(setup.y_win_point.clone());
    session.artifacts.pi_win = Some(setup.pi_win.clone());
    session.dealer_state = DealerState::SetupSent;
    session.party_state = PartyState::SetupVerified;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::Setup,
        TranscriptFlow::DealerToParty,
        &setup,
    )?;

    let (guess_req, oprf_state) = party.make_guess_request(config.guess_bits.clone(), rng)?;
    session.artifacts.guess_bits = Some(config.guess_bits.clone());
    session.artifacts.req_point = Some(guess_req.req_point.clone());
    session.artifacts.oprf_state = Some(oprf_state.clone());
    session.party_state = PartyState::RequestSent;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::GuessRequest,
        TranscriptFlow::PartyToDealer,
        &guess_req,
    )?;

    let (dealer_resp, z_scalar) = match ticket_z {
        Some((z_point, z_scalar)) => {
            dealer.blinded_response_with_z(&guess_req, z_point, z_scalar, rng)?
        }
        None => dealer.blinded_response(&guess_req, rng)?,
    };
    let verified_response = party.verify_response(&dealer.pk_d_oprf, &guess_req, &dealer_resp)?;
    session.artifacts.z_point = Some(dealer_resp.z_point.clone());
    session.artifacts.ciphertext = match &verified_response {
        VerifiedDealerResponse::PointElGamal { ciphertext, .. } => Some(ciphertext.clone()),
    };
    session.artifacts.pi_enc = Some(dealer_resp.pi_enc.clone());
    store.append_dealer_response_once(&mut session, &dealer_resp)?;
    log_state(&session);
    let (dealer_response, z_point) = match verified_response {
        VerifiedDealerResponse::PointElGamal {
            z_point,
            ciphertext,
        } => (PreparedDealerResponse::PointElGamal(ciphertext), z_point),
    };

    let dealer_tmp_share = sample_scalar(rng);
    let party_tmp_share = sample_scalar(rng);
    let dealer_tmp_public = point_from_scalar(&dealer_tmp_share);
    let party_tmp_public = point_from_scalar(&party_tmp_share);
    let dealer_commit = create_dkg_commit(&config.params.sid, &dealer_tmp_public);
    let party_commit = create_dkg_commit(&config.params.sid, &party_tmp_public);
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::DealerDkgCommit,
        TranscriptFlow::DealerToParty,
        &dealer_commit,
    )?;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::PartyDkgCommit,
        TranscriptFlow::PartyToDealer,
        &party_commit,
    )?;

    let dealer_share = create_dkg_share(
        &config.params.sid,
        &dealer_tmp_public,
        &dealer_tmp_share,
        b"AG/session/dlog/tmp/dealer",
        rng,
    );
    let party_share = create_dkg_share(
        &config.params.sid,
        &party_tmp_public,
        &party_tmp_share,
        b"AG/session/dlog/tmp/party",
        rng,
    );
    verify_dkg_share(
        &config.params.sid,
        &dealer_commit,
        &dealer_share,
        b"AG/session/dlog/tmp/dealer",
    )?;
    verify_dkg_share(
        &config.params.sid,
        &party_commit,
        &party_share,
        b"AG/session/dlog/tmp/party",
    )?;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::DealerDkgShare,
        TranscriptFlow::DealerToParty,
        &dealer_share,
    )?;
    append_message_and_persist(
        &store,
        &mut session,
        TranscriptLabel::PartyDkgShare,
        TranscriptFlow::PartyToDealer,
        &party_share,
    )?;

    let pktmp = aggregate_tmp_key(&dealer_tmp_share, &party_tmp_share)?;
    session.dealer_state = DealerState::FundingReady;
    append_record_and_persist(
        &store,
        &mut session,
        TranscriptLabel::Pktmp,
        &TransactionRecord {
            label: "pktmp",
            txid: Txid::from_byte_array(tagged_hash(b"AG/fake-txid", &point_to_compressed(&pktmp))),
            hex: hex_bytes(&point_to_compressed(&pktmp)),
        },
    )?;

    Ok(PreparedSession {
        session,
        store,
        dealer,
        party,
        sk_d_pay,
        sk_p,
        oprf_state,
        dealer_response,
        z_point,
        z_scalar,
        y_win_scalar,
        y_win_point,
        dealer_tmp_share,
        party_tmp_share,
        dealer_tmp_public,
        party_tmp_public,
        pktmp,
    })
}

fn prepare_transactions(
    prepared: &mut PreparedSession,
    dealer_source: FundingSource,
    party_source: FundingSource,
    rng: &mut ChaCha20Rng,
) -> Result<PreparedTransactions, IntegrationError> {
    let params = prepared.session.params.clone();
    let lock_d = build_protocol_output(
        &params.sid,
        &prepared.pktmp,
        &prepared.dealer.pk_d_pay,
        params.t_d_height,
        params.prize_value_sat,
    )?;
    let lock_p = build_protocol_output(
        &params.sid,
        &prepared.pktmp,
        &prepared.party.pk_p,
        params.t_p_height,
        params.ticket_value_sat,
    )?;
    prepared.session.artifacts.lock_d = Some(lock_d.lock.clone());
    prepared.session.artifacts.lock_p = Some(lock_p.lock.clone());
    prepared.session.dealer_state = DealerState::Frozen;
    prepared.session.party_state = PartyState::Frozen;
    append_record_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::LockOutputD,
        &lock_d.lock,
    )?;
    append_record_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::LockOutputP,
        &lock_p.lock,
    )?;

    let mut tx_d = build_funding_transaction(dealer_source.outpoint, lock_d.txout.clone());
    let tx_d_message = taproot_key_spend_message(&tx_d, 0, &dealer_source.prevout)?;
    let sig_d = sign_key_path_taproot(&tx_d_message, &prepared.sk_d_pay)?;
    attach_key_spend_witness(&mut tx_d, 0, &sig_d);

    let mut tx_p = build_funding_transaction(party_source.outpoint, lock_p.txout.clone());
    let tx_p_message = taproot_key_spend_message(&tx_p, 0, &party_source.prevout)?;
    let sig_p = sign_key_path_taproot(&tx_p_message, &prepared.sk_p)?;
    attach_key_spend_witness(&mut tx_p, 0, &sig_p);

    let ctx_d = spend_context(
        OutPoint::new(tx_d.compute_txid(), 0),
        lock_d.txout.clone(),
        &lock_d.lock,
    )?;
    let ctx_p = spend_context(
        OutPoint::new(tx_p.compute_txid(), 0),
        lock_p.txout.clone(),
        &lock_p.lock,
    )?;

    let tx_pd = build_claim_transaction(&ctx_p, &prepared.dealer.pk_d_pay, params.fee_sat)?;
    let tx_dp = build_claim_transaction(&ctx_d, &prepared.party.pk_p, params.fee_sat)?;
    let tx_refund_p = build_refund_transaction(
        &ctx_p,
        &prepared.party.pk_p,
        params.fee_sat,
        params.t_p_height,
    )?;
    let tx_refund_d = build_refund_transaction(
        &ctx_d,
        &prepared.dealer.pk_d_pay,
        params.fee_sat,
        params.t_d_height,
    )?;

    let tx_pd_message = taproot_script_spend_message(&tx_pd, 0, &ctx_p)?;
    let tx_dp_message = taproot_script_spend_message(&tx_dp, 0, &ctx_d)?;
    let dealer_nonce_pd = sample_scalar(rng);
    let party_nonce_pd = sample_scalar(rng);
    let dealer_nonce_dp = sample_scalar(rng);
    let party_nonce_dp = sample_scalar(rng);

    let (presign_pd, presign_dp) = join(
        || {
            presign_for_transaction(
                &prepared.pktmp,
                &prepared.dealer_tmp_share,
                &prepared.party_tmp_share,
                &dealer_nonce_pd,
                &party_nonce_pd,
                &prepared.z_point,
                &tx_pd_message,
            )
        },
        || {
            presign_for_transaction(
                &prepared.pktmp,
                &prepared.dealer_tmp_share,
                &prepared.party_tmp_share,
                &dealer_nonce_dp,
                &party_nonce_dp,
                &prepared.y_win_point,
                &tx_dp_message,
            )
        },
    );
    let presign_pd = presign_pd?;
    let presign_dp = presign_dp?;
    let presig_pd = presign_pd.presig.clone();
    let presig_dp = presign_dp.presig.clone();
    let sid = prepared.session.params.sid;
    prepared.session.artifacts.presig_pd = Some(presig_pd.clone());
    prepared.session.artifacts.presig_dp = Some(presig_dp.clone());
    prepared.session.dealer_state = DealerState::Presigned;
    prepared.session.party_state = PartyState::Presigned;
    append_record_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::TxDPrepared,
        &TransactionRecord {
            label: "txD",
            txid: tx_d.compute_txid(),
            hex: serialize_hex(&tx_d),
        },
    )?;
    append_record_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::TxPPrepared,
        &TransactionRecord {
            label: "txP",
            txid: tx_p.compute_txid(),
            hex: serialize_hex(&tx_p),
        },
    )?;
    append_message_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::PresignPartialPd,
        TranscriptFlow::DealerToParty,
        &PresignPartialRecord {
            version: PROTOCOL_VERSION,
            sid,
            tx_label: "txPD",
            partial_s: scalar_to_bytes(&presign_pd.dealer_partial),
        },
    )?;
    append_message_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::PresigPd,
        TranscriptFlow::PartyToDealer,
        &presig_pd,
    )?;
    append_message_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::PresignPartialDp,
        TranscriptFlow::PartyToDealer,
        &PresignPartialRecord {
            version: PROTOCOL_VERSION,
            sid,
            tx_label: "txDP",
            partial_s: scalar_to_bytes(&presign_dp.party_partial),
        },
    )?;
    append_message_and_persist(
        &prepared.store,
        &mut prepared.session,
        TranscriptLabel::PresigDp,
        TranscriptFlow::DealerToParty,
        &presig_dp,
    )?;

    Ok(PreparedTransactions {
        tx_d,
        tx_p,
        tx_pd,
        tx_dp,
        tx_refund_p,
        tx_refund_d,
        ctx_d,
        ctx_p,
        presig_pd,
        presig_dp,
        funding_input_d_sat: dealer_source.prevout.value.to_sat(),
        funding_input_p_sat: party_source.prevout.value.to_sat(),
    })
}

fn complete_scenario(
    mut prepared: PreparedSession,
    mut txs: PreparedTransactions,
    scenario: ScenarioKind,
    regtest: Option<RegtestRuntime>,
) -> Result<CompletedScenario, IntegrationError> {
    let pktmp_xonly = point_to_xonly(&prepared.pktmp);
    let mut runtime = regtest;
    let mut ticket_claim_signature = None;
    let mut prize_claim_signature = None;
    let mut ticket_refund_signature = None;
    let mut prize_refund_signature = None;
    let mut y_prime_win = None;
    let mut won = None;
    let mut regtest_summary = match runtime.as_ref() {
        Some(rt) => Some(RegtestSummary {
            tx_d: txs.tx_d.compute_txid(),
            tx_p: txs.tx_p.compute_txid(),
            tx_pd: None,
            tx_dp: None,
            tx_refund_p: None,
            tx_refund_d: None,
            raw_tx_d: serialize_hex(&txs.tx_d),
            raw_tx_p: serialize_hex(&txs.tx_p),
            raw_tx_pd: None,
            raw_tx_dp: None,
            raw_tx_refund_p: None,
            raw_tx_refund_d: None,
            end_height: current_regtest_height(rt)?,
        }),
        None => None,
    };

    if let Some(runtime) = runtime.as_mut() {
        broadcast_many_and_mine(runtime, &[&txs.tx_d, &txs.tx_p])?;
    }

    match scenario {
        ScenarioKind::Winning | ScenarioKind::Losing => {
            let tx_pd_message = taproot_script_spend_message(&txs.tx_pd, 0, &txs.ctx_p)?;
            let sig_pd = adapt_signature(
                &prepared.z_point,
                &prepared.z_scalar,
                &txs.presig_pd,
                &pktmp_xonly,
                &tx_pd_message,
            )?;
            attach_cooperative_script_witness(&mut txs.tx_pd, 0, &sig_pd, &txs.ctx_p);
            ticket_claim_signature = Some(sig_pd.to_vec());
            prepared.session.dealer_state = DealerState::TicketClaimBroadcast;
            prepared.session.party_state = PartyState::TicketObserved;
            append_record_and_persist(
                &prepared.store,
                &mut prepared.session,
                TranscriptLabel::TxPdFinal,
                &TransactionRecord {
                    label: "txPD",
                    txid: txs.tx_pd.compute_txid(),
                    hex: serialize_hex(&txs.tx_pd),
                },
            )?;
            if let Some(summary) = regtest_summary.as_mut() {
                summary.tx_pd = Some(txs.tx_pd.compute_txid());
                summary.raw_tx_pd = Some(serialize_hex(&txs.tx_pd));
                update_regtest_summary_height(summary, runtime.as_ref())?;
            }

            let extracted_z = extract_adaptor_secret_checked(
                &prepared.z_point,
                &txs.presig_pd,
                &sig_pd,
                &pktmp_xonly,
                &tx_pd_message,
            )?;
            let y_prime = match &prepared.dealer_response {
                PreparedDealerResponse::PointElGamal(ciphertext) => {
                    let blinded_response = elgamal_decrypt(&extracted_z, ciphertext)?;
                    finalize_rwin_witness(
                        &prepared.session.params.sid,
                        &prepared.oprf_state,
                        &blinded_response,
                        prepared.session.params.ell,
                    )?
                }
            };
            let did_win = point_from_scalar(&y_prime) == prepared.y_win_point;
            y_prime_win = Some(scalar_to_bytes(&y_prime));
            won = Some(did_win);
            prepared.session.party_state = if did_win {
                PartyState::Won
            } else {
                PartyState::Lost
            };
            append_record_and_persist(
                &prepared.store,
                &mut prepared.session,
                TranscriptLabel::OprfResult,
                &OutcomeRecord {
                    won: did_win,
                    y_prime: scalar_to_bytes(&y_prime),
                    z_scalar: scalar_to_bytes(&extracted_z),
                },
            )?;

            match scenario {
                ScenarioKind::Winning => {
                    if !did_win {
                        return Err(IntegrationError::Scenario(
                            "winning scenario did not produce the winning witness",
                        ));
                    }
                    let tx_dp_message = taproot_script_spend_message(&txs.tx_dp, 0, &txs.ctx_d)?;
                    let sig_dp = adapt_signature(
                        &prepared.y_win_point,
                        &y_prime,
                        &txs.presig_dp,
                        &pktmp_xonly,
                        &tx_dp_message,
                    )?;
                    attach_cooperative_script_witness(&mut txs.tx_dp, 0, &sig_dp, &txs.ctx_d);
                    prize_claim_signature = Some(sig_dp.to_vec());
                    prepared.session.party_state = PartyState::PrizeClaimBroadcast;
                    prepared.session.dealer_state = DealerState::Completed;
                    append_record_and_persist(
                        &prepared.store,
                        &mut prepared.session,
                        TranscriptLabel::TxDpFinal,
                        &TransactionRecord {
                            label: "txDP",
                            txid: txs.tx_dp.compute_txid(),
                            hex: serialize_hex(&txs.tx_dp),
                        },
                    )?;
                    if let Some(runtime) = runtime.as_mut() {
                        broadcast_many_and_mine(runtime, &[&txs.tx_pd, &txs.tx_dp])?;
                    }
                    if let Some(summary) = regtest_summary.as_mut() {
                        summary.tx_dp = Some(txs.tx_dp.compute_txid());
                        summary.raw_tx_dp = Some(serialize_hex(&txs.tx_dp));
                        update_regtest_summary_height(summary, runtime.as_ref())?;
                    }
                }
                ScenarioKind::Losing => {
                    if did_win {
                        return Err(IntegrationError::Scenario(
                            "losing scenario unexpectedly hit the winning witness",
                        ));
                    }
                    let tx_refund_d_message =
                        taproot_script_spend_message(&txs.tx_refund_d, 0, &txs.ctx_d)?;
                    let sig_refund_d =
                        sign_script_path_schnorr(&tx_refund_d_message, &prepared.sk_d_pay)?;
                    attach_refund_script_witness(
                        &mut txs.tx_refund_d,
                        0,
                        &sig_refund_d,
                        &txs.ctx_d,
                    );
                    prize_refund_signature = Some(sig_refund_d.to_vec());
                    prepared.session.dealer_state = DealerState::PrizeRefunded;
                    append_record_and_persist(
                        &prepared.store,
                        &mut prepared.session,
                        TranscriptLabel::TxRefundDFinal,
                        &TransactionRecord {
                            label: "txrfndD",
                            txid: txs.tx_refund_d.compute_txid(),
                            hex: serialize_hex(&txs.tx_refund_d),
                        },
                    )?;
                    if let Some(runtime) = runtime.as_mut() {
                        broadcast_and_mine(runtime, &txs.tx_pd)?;
                        if let Some(summary) = regtest_summary.as_mut() {
                            update_regtest_summary_height(summary, Some(&*runtime))?;
                        }
                        mine_to_height(runtime, prepared.session.params.t_d_height as u64)?;
                        broadcast_and_mine(runtime, &txs.tx_refund_d)?;
                    }
                    if let Some(summary) = regtest_summary.as_mut() {
                        summary.tx_refund_d = Some(txs.tx_refund_d.compute_txid());
                        summary.raw_tx_refund_d = Some(serialize_hex(&txs.tx_refund_d));
                        update_regtest_summary_height(summary, runtime.as_ref())?;
                    }
                }
                ScenarioKind::DealerNeverClaims => unreachable!(),
            }
        }
        ScenarioKind::DealerNeverClaims => {
            let tx_refund_p_message =
                taproot_script_spend_message(&txs.tx_refund_p, 0, &txs.ctx_p)?;
            let sig_refund_p = sign_script_path_schnorr(&tx_refund_p_message, &prepared.sk_p)?;
            attach_refund_script_witness(&mut txs.tx_refund_p, 0, &sig_refund_p, &txs.ctx_p);
            ticket_refund_signature = Some(sig_refund_p.to_vec());
            prepared.session.party_state = PartyState::TicketRefunded;
            append_record_and_persist(
                &prepared.store,
                &mut prepared.session,
                TranscriptLabel::TxRefundPFinal,
                &TransactionRecord {
                    label: "txrfndP",
                    txid: txs.tx_refund_p.compute_txid(),
                    hex: serialize_hex(&txs.tx_refund_p),
                },
            )?;
            if let Some(runtime) = runtime.as_mut() {
                mine_to_height(runtime, prepared.session.params.t_p_height as u64)?;
                broadcast_and_mine(runtime, &txs.tx_refund_p)?;
            }
            if let Some(summary) = regtest_summary.as_mut() {
                summary.tx_refund_p = Some(txs.tx_refund_p.compute_txid());
                summary.raw_tx_refund_p = Some(serialize_hex(&txs.tx_refund_p));
                update_regtest_summary_height(summary, runtime.as_ref())?;
            }

            let tx_refund_d_message =
                taproot_script_spend_message(&txs.tx_refund_d, 0, &txs.ctx_d)?;
            let sig_refund_d = sign_script_path_schnorr(&tx_refund_d_message, &prepared.sk_d_pay)?;
            attach_refund_script_witness(&mut txs.tx_refund_d, 0, &sig_refund_d, &txs.ctx_d);
            prize_refund_signature = Some(sig_refund_d.to_vec());
            prepared.session.dealer_state = DealerState::PrizeRefunded;
            append_record_and_persist(
                &prepared.store,
                &mut prepared.session,
                TranscriptLabel::TxRefundDFinal,
                &TransactionRecord {
                    label: "txrfndD",
                    txid: txs.tx_refund_d.compute_txid(),
                    hex: serialize_hex(&txs.tx_refund_d),
                },
            )?;
            if let Some(runtime) = runtime.as_mut() {
                mine_to_height(runtime, prepared.session.params.t_d_height as u64)?;
                broadcast_and_mine(runtime, &txs.tx_refund_d)?;
            }
            if let Some(summary) = regtest_summary.as_mut() {
                summary.tx_refund_d = Some(txs.tx_refund_d.compute_txid());
                summary.raw_tx_refund_d = Some(serialize_hex(&txs.tx_refund_d));
                update_regtest_summary_height(summary, runtime.as_ref())?;
            }
        }
    }

    if let Some(summary) = regtest_summary {
        append_record_and_persist(
            &prepared.store,
            &mut prepared.session,
            TranscriptLabel::RegtestSummary,
            &summary,
        )?;
    }

    Ok(CompletedScenario {
        offchain: OffchainArtifacts {
            scenario,
            session: prepared.session,
            pktmp_compressed: PointBytes::compressed(&prepared.pktmp),
            y_win_scalar: scalar_to_bytes(&prepared.y_win_scalar),
            y_prime_win,
            z_scalar: match scenario {
                ScenarioKind::DealerNeverClaims => None,
                _ => Some(scalar_to_bytes(&prepared.z_scalar)),
            },
            dealer_tmp_pubkey: PointBytes::compressed(&prepared.dealer_tmp_public),
            party_tmp_pubkey: PointBytes::compressed(&prepared.party_tmp_public),
            ticket_claim_presig: txs.presig_pd.clone(),
            prize_claim_presig: txs.presig_dp.clone(),
            ticket_claim_signature,
            prize_claim_signature,
            ticket_refund_signature,
            prize_refund_signature,
            won,
        },
        txs,
    })
}

fn ensure_wallet_client(config: &RegtestConfig) -> Result<Client, IntegrationError> {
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
) -> Result<Address<NetworkChecked>, IntegrationError> {
    address
        .require_network(Network::Regtest)
        .map_err(|_| IntegrationError::Address)
}

fn fund_source(
    wallet: &Client,
    rpc: &RegtestRpc,
    mine_address: &Address<NetworkChecked>,
    destination: &Address<NetworkChecked>,
    value_sat: u64,
    confirmation_blocks: u64,
    label: &'static str,
) -> Result<FundingSource, IntegrationError> {
    let funding_txid = wallet.send_to_address(
        destination,
        Amount::from_sat(value_sat),
        Some(label),
        None,
        Some(false),
        Some(true),
        None,
        None,
    )?;
    if confirmation_blocks > 0 {
        rpc.mine_blocks(confirmation_blocks, mine_address)?;
    }
    let tx = wallet.get_raw_transaction_info(&funding_txid, None)?;
    let (outpoint, prevout) = locate_output(&tx, &destination.script_pubkey(), label)?;
    Ok(FundingSource {
        outpoint,
        prevout,
        funding_txid,
    })
}

fn resolve_public_funding_source(
    rpc: &Client,
    recipient: &ProjectivePoint,
    network: Network,
    funding: &FundingOutpointRef,
) -> Result<FundingSource, IntegrationError> {
    let txout = rpc
        .get_tx_out(&funding.txid, funding.vout, Some(true))?
        .ok_or(IntegrationError::MissingOutput {
            label: "public_funding",
        })?;
    let expected_script = ag_chain::p2tr_address_for_network(recipient, network)?.script_pubkey();
    let script_pubkey =
        txout
            .script_pub_key
            .script()
            .map_err(|_| IntegrationError::InvalidOutputScript {
                label: "public_funding_script",
            })?;
    if script_pubkey != expected_script {
        return Err(IntegrationError::Scenario(
            "funding outpoint does not match the expected participant address",
        ));
    }
    Ok(FundingSource {
        outpoint: OutPoint::new(funding.txid, funding.vout),
        prevout: TxOut {
            value: txout.value,
            script_pubkey,
        },
        funding_txid: funding.txid,
    })
}

fn locate_output(
    tx: &json::GetRawTransactionResult,
    script_pubkey: &ScriptBuf,
    label: &'static str,
) -> Result<(OutPoint, TxOut), IntegrationError> {
    for output in &tx.vout {
        let output_script = output
            .script_pub_key
            .script()
            .map_err(|_| IntegrationError::InvalidOutputScript { label })?;
        if output_script == *script_pubkey {
            return Ok((
                OutPoint::new(tx.txid, output.n),
                TxOut {
                    value: output.value,
                    script_pubkey: output_script,
                },
            ));
        }
    }
    Err(IntegrationError::MissingOutput { label })
}

fn synthetic_funding_source(sid: &SessionId, label: &[u8], value_sat: u64) -> FundingSource {
    let txid = Txid::from_byte_array(tagged_hash(
        b"AG/synthetic-source",
        &[sid.as_slice(), label].concat(),
    ));
    FundingSource {
        outpoint: OutPoint::new(txid, 0),
        prevout: TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey: ScriptBuf::new(),
        },
        funding_txid: txid,
    }
}

fn ensure_parent(path: &Path) -> Result<(), IntegrationError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn current_regtest_height(runtime: &RegtestRuntime) -> Result<u64, IntegrationError> {
    Ok(runtime.rpc.block_height()?)
}

fn update_regtest_summary_height(
    summary: &mut RegtestSummary,
    runtime: Option<&RegtestRuntime>,
) -> Result<(), IntegrationError> {
    if let Some(runtime) = runtime {
        summary.end_height = current_regtest_height(runtime)?;
    }
    Ok(())
}

fn append_message_and_persist<T: Serialize>(
    store: &SessionStore,
    session: &mut PersistedSession,
    step: TranscriptLabel,
    flow: TranscriptFlow,
    payload: &T,
) -> Result<(), IntegrationError> {
    append_protocol_message(session, step, flow, step, payload)?;
    persist_session(store, session)
}

fn append_record_and_persist<T: Serialize>(
    store: &SessionStore,
    session: &mut PersistedSession,
    step: TranscriptLabel,
    payload: &T,
) -> Result<(), IntegrationError> {
    append_transcript(session, step, payload)?;
    persist_session(store, session)
}

fn persist_session(
    store: &SessionStore,
    session: &mut PersistedSession,
) -> Result<(), IntegrationError> {
    log_state(session);
    store.persist(session)?;
    Ok(())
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OutcomeRecord {
    won: bool,
    y_prime: [u8; 32],
    z_scalar: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RegtestSummary {
    tx_d: Txid,
    tx_p: Txid,
    tx_pd: Option<Txid>,
    tx_dp: Option<Txid>,
    tx_refund_p: Option<Txid>,
    tx_refund_d: Option<Txid>,
    raw_tx_d: String,
    raw_tx_p: String,
    raw_tx_pd: Option<String>,
    raw_tx_dp: Option<String>,
    raw_tx_refund_p: Option<String>,
    raw_tx_refund_d: Option<String>,
    end_height: u64,
}

fn decode_regtest_summary(bytes: &[u8]) -> Result<RegtestSummary, IntegrationError> {
    ag_protocol::decode_cbor(bytes).map_err(IntegrationError::from)
}

struct RegtestRuntime {
    rpc: RegtestRpc,
    mine_address: Address<NetworkChecked>,
    confirmation_blocks: u64,
}

fn broadcast_and_mine(
    runtime: &mut RegtestRuntime,
    tx: &Transaction,
) -> Result<(), IntegrationError> {
    let txid = runtime.rpc.send_raw_transaction(tx)?;
    info!(%txid, "broadcast transaction");
    if runtime.confirmation_blocks > 0 {
        runtime
            .rpc
            .mine_blocks(runtime.confirmation_blocks, &runtime.mine_address)?;
    }
    Ok(())
}

fn broadcast_many_and_mine(
    runtime: &mut RegtestRuntime,
    txs: &[&Transaction],
) -> Result<(), IntegrationError> {
    for tx in txs {
        let txid = runtime.rpc.send_raw_transaction(tx)?;
        info!(%txid, "broadcast transaction");
    }
    if runtime.confirmation_blocks > 0 && !txs.is_empty() {
        runtime
            .rpc
            .mine_blocks(runtime.confirmation_blocks, &runtime.mine_address)?;
    }
    Ok(())
}

fn broadcast_public_scenario(
    rpc: &RegtestRpc,
    txs: &PreparedTransactions,
    params: &SessionParameters,
    scenario: ScenarioKind,
    confirmation_blocks: u32,
    poll_interval_secs: u64,
) -> Result<(), IntegrationError> {
    broadcast_many_and_wait_for_utxos(
        rpc,
        &[(&txs.tx_d, 0), (&txs.tx_p, 0)],
        confirmation_blocks,
        poll_interval_secs,
    )?;
    match scenario {
        ScenarioKind::Winning => {
            broadcast_many_and_wait_for_utxos(
                rpc,
                &[(&txs.tx_pd, 0), (&txs.tx_dp, 0)],
                confirmation_blocks,
                poll_interval_secs,
            )?;
        }
        ScenarioKind::Losing => {
            broadcast_and_wait_for_utxo(
                rpc,
                &txs.tx_pd,
                0,
                confirmation_blocks,
                poll_interval_secs,
            )?;
            wait_for_block_height(&rpc.client, params.t_d_height as u64, poll_interval_secs)?;
            broadcast_and_wait_for_utxo(
                rpc,
                &txs.tx_refund_d,
                0,
                confirmation_blocks,
                poll_interval_secs,
            )?;
        }
        ScenarioKind::DealerNeverClaims => {
            wait_for_block_height(&rpc.client, params.t_p_height as u64, poll_interval_secs)?;
            broadcast_and_wait_for_utxo(
                rpc,
                &txs.tx_refund_p,
                0,
                confirmation_blocks,
                poll_interval_secs,
            )?;
            wait_for_block_height(&rpc.client, params.t_d_height as u64, poll_interval_secs)?;
            broadcast_and_wait_for_utxo(
                rpc,
                &txs.tx_refund_d,
                0,
                confirmation_blocks,
                poll_interval_secs,
            )?;
        }
    }
    Ok(())
}

fn broadcast_and_wait_for_utxo(
    rpc: &RegtestRpc,
    tx: &Transaction,
    vout: u32,
    confirmation_blocks: u32,
    poll_interval_secs: u64,
) -> Result<(), IntegrationError> {
    let txid = rpc.send_raw_transaction(tx)?;
    info!(%txid, "broadcast transaction");
    if confirmation_blocks == 0 {
        return Ok(());
    }
    wait_for_output_confirmations(
        &rpc.client,
        &txid,
        vout,
        confirmation_blocks,
        poll_interval_secs,
    )
}

fn broadcast_many_and_wait_for_utxos(
    rpc: &RegtestRpc,
    txs: &[(&Transaction, u32)],
    confirmation_blocks: u32,
    poll_interval_secs: u64,
) -> Result<(), IntegrationError> {
    let mut outputs = Vec::with_capacity(txs.len());
    for (tx, vout) in txs {
        let txid = rpc.send_raw_transaction(tx)?;
        info!(%txid, "broadcast transaction");
        outputs.push((txid, *vout));
    }
    if confirmation_blocks == 0 {
        return Ok(());
    }
    for (txid, vout) in outputs {
        wait_for_output_confirmations(
            &rpc.client,
            &txid,
            vout,
            confirmation_blocks,
            poll_interval_secs,
        )?;
    }
    Ok(())
}

fn wait_for_output_confirmations(
    rpc: &Client,
    txid: &Txid,
    vout: u32,
    confirmation_blocks: u32,
    poll_interval_secs: u64,
) -> Result<(), IntegrationError> {
    loop {
        if let Some(txout) = rpc.get_tx_out(txid, vout, Some(true))?
            && txout.confirmations >= confirmation_blocks
        {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(poll_interval_secs.max(1)));
    }
}

fn wait_for_block_height(
    rpc: &Client,
    height: u64,
    poll_interval_secs: u64,
) -> Result<(), IntegrationError> {
    loop {
        if rpc.get_block_count()? >= height {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(poll_interval_secs.max(1)));
    }
}

fn mine_to_height(
    runtime: &mut RegtestRuntime,
    target_height: u64,
) -> Result<(), IntegrationError> {
    let height = runtime.rpc.block_height()?;
    if height < target_height {
        runtime
            .rpc
            .mine_blocks(target_height - height, &runtime.mine_address)?;
    }
    Ok(())
}

pub fn demo_artifact_config(base_dir: impl AsRef<Path>, scenario: ScenarioKind) -> ArtifactConfig {
    let sid = tagged_hash(b"AG/demo/sid", scenario.label().as_bytes());
    let ell = 8;
    let target = fixed_width_bits(7, ell);
    let guess = match scenario {
        ScenarioKind::Winning => target.clone(),
        ScenarioKind::Losing => fixed_width_bits(19, ell),
        ScenarioKind::DealerNeverClaims => fixed_width_bits(42, ell),
    };
    let params = SessionParameters {
        sid,
        prize_value_sat: 150_000,
        ticket_value_sat: 25_000,
        ell,
        lambda_win: 0,
        protocol_variant: ProtocolVariant::GrothDetBpV1,
        t_p_height: 110,
        t_d_height: 120,
        fee_sat: 500,
    };
    ArtifactConfig {
        params,
        target_bits: target,
        guess_bits: guess,
        store_path: base_dir
            .as_ref()
            .join(format!("{}.sqlite", scenario.label())),
        rng_seed: Some(tagged_hash(b"AG/demo/seed", scenario.label().as_bytes())),
        in_memory_store: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    #[ignore = "expensive GrothDet Bulletproof proof generation"]
    fn simulated_winning_path_claims_prize() {
        let tmp = TempDir::new().unwrap();
        let config = demo_artifact_config(tmp.path(), ScenarioKind::Winning);
        let artifacts = run_simulated_scenario(config, ScenarioKind::Winning).unwrap();
        assert_eq!(artifacts.offchain.won, Some(true));
        assert!(artifacts.offchain.prize_claim_signature.is_some());
        assert_eq!(
            artifacts.offchain.session.party_state,
            PartyState::PrizeClaimBroadcast
        );
    }

    #[test]
    #[ignore = "expensive GrothDet Bulletproof proof generation"]
    fn simulated_timeout_refunds_both_outputs() {
        let tmp = TempDir::new().unwrap();
        let config = demo_artifact_config(tmp.path(), ScenarioKind::DealerNeverClaims);
        let artifacts = run_simulated_scenario(config, ScenarioKind::DealerNeverClaims).unwrap();
        assert!(artifacts.offchain.ticket_refund_signature.is_some());
        assert!(artifacts.offchain.prize_refund_signature.is_some());
        assert_eq!(
            artifacts.offchain.session.party_state,
            PartyState::TicketRefunded
        );
        assert_eq!(
            artifacts.offchain.session.dealer_state,
            DealerState::PrizeRefunded
        );
    }
}
