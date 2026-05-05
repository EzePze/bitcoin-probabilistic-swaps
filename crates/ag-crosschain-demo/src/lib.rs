use std::{
    fs,
    path::Path,
    process::Command,
    str::FromStr,
    thread,
    time::{Duration, Instant},
};

use ag_chain::{
    ChainError, RpcAuthConfig, attach_claim_script_witness, build_claim_transaction,
    build_p2wpkh_funding_transaction, build_refund_transaction, build_split_protocol_output,
    sign_p2wpkh_input, sign_script_path_schnorr, split_claim_spend_context,
    split_refund_spend_context, taproot_script_spend_message,
};
use ag_crypto::{
    CryptoError, ElGamalCiphertext, adapt_signature, elgamal_decrypt,
    extract_adaptor_secret_checked, fixed_width_bits, point_from_scalar, point_to_compressed,
    point_to_xonly, sample_scalar, scalar_to_bytes, tagged_hash,
};
use ag_proof::{DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN, ProofError, ProtocolVariant, verify_dlog};
use ag_protocol::{
    DealerEngine, PartyEngine, ProtocolError, SessionParameters, VerifiedDealerResponse,
    aggregate_tmp_key, finalize_rwin_witness, presign_for_transaction,
};
use bitcoin::{
    OutPoint, PrivateKey, Transaction, TxOut, Txid,
    consensus::encode::{deserialize, serialize_hex},
};
use bitcoincore_rpc::{Client, RpcApi};
use k256::{ProjectivePoint, Scalar};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum CrossChainError {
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
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("bitcoin consensus encode error: {0}")]
    Consensus(#[from] bitcoin::consensus::encode::Error),
    #[error("{chain} Taproot is not active according to getblockchaininfo")]
    TaprootInactive { chain: String },
    #[error("funded transaction did not contain expected protocol output for {chain}")]
    MissingProtocolOutput { chain: String },
    #[error("node could not derive an address for the protocol scriptPubKey on {chain}")]
    ScriptAddressUnavailable { chain: String },
    #[error("invalid final witness signature shape")]
    InvalidWitnessSignature,
    #[error("scenario invariant failed: {0}")]
    Scenario(&'static str),
    #[error("timeout ordering is unsafe or inconsistent")]
    UnsafeTimeouts,
    #[error("{chain} is still in initial block download")]
    NodeStillSyncing { chain: String },
    #[error("{chain} is configured as a public network and cannot mine blocks")]
    CannotMinePublicChain { chain: String },
    #[error("this public-testnet path supports winning and losing flows only")]
    PublicRefundModeUnsupported,
    #[error("{chain} did not reach height {target} before timeout; last height was {current}")]
    HeightTimeout {
        chain: String,
        target: u64,
        current: u64,
    },
    #[error(
        "{chain} transaction {txid} did not reach {confirmations} confirmations before timeout"
    )]
    ConfirmationTimeout {
        chain: String,
        txid: String,
        confirmations: u64,
    },
    #[error("external Litecoin RPC failed: {message}")]
    ExternalLitecoinRpc { message: String },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DemoMode {
    Winning,
    Losing,
    DealerAbort,
}

impl DemoMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Winning => "winning",
            Self::Losing => "losing",
            Self::DealerAbort => "dealer_abort",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RWinDemoProfile {
    GrothDetBp,
    CutAndChoose,
    CutAndChooseBatched,
}

impl RWinDemoProfile {
    pub const fn protocol_variant(self) -> ProtocolVariant {
        match self {
            Self::GrothDetBp => ProtocolVariant::GrothDetBpV1,
            Self::CutAndChoose => ProtocolVariant::CutAndChoose,
            Self::CutAndChooseBatched => ProtocolVariant::CutAndChooseBatched,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::GrothDetBp => "groth_det_bp",
            Self::CutAndChoose => "cut_and_choose",
            Self::CutAndChooseBatched => "cut_and_choose_batched",
        }
    }

    pub const fn lambda_win(self, requested: u16) -> u16 {
        match self {
            Self::GrothDetBp => 0,
            Self::CutAndChoose | Self::CutAndChooseBatched => requested,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChainNetwork {
    BitcoinRegtest,
    BitcoinTestnet4,
    LitecoinRegtest,
    LitecoinTestnet,
}

impl ChainNetwork {
    pub const fn chain_name(self) -> &'static str {
        match self {
            Self::BitcoinRegtest | Self::BitcoinTestnet4 => "bitcoin",
            Self::LitecoinRegtest | Self::LitecoinTestnet => "litecoin",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::BitcoinRegtest => "bitcoin_regtest",
            Self::BitcoinTestnet4 => "bitcoin_testnet4",
            Self::LitecoinRegtest => "litecoin_regtest",
            Self::LitecoinTestnet => "litecoin_testnet",
        }
    }

    pub const fn witness_v1_hrp(self) -> &'static str {
        match self {
            Self::BitcoinRegtest => "bcrt",
            Self::BitcoinTestnet4 => "tb",
            Self::LitecoinRegtest => "rltc",
            Self::LitecoinTestnet => "tltc",
        }
    }

    pub const fn can_mine(self) -> bool {
        matches!(self, Self::BitcoinRegtest | Self::LitecoinRegtest)
    }

    pub const fn default_rpc_url(self) -> &'static str {
        match self {
            Self::BitcoinRegtest => "http://127.0.0.1:18443",
            Self::BitcoinTestnet4 => "http://127.0.0.1:48332",
            Self::LitecoinRegtest => "http://127.0.0.1:19444",
            Self::LitecoinTestnet => "http://127.0.0.1:19332",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainRpcConfig {
    pub name: String,
    pub network: ChainNetwork,
    pub rpc_url: String,
    pub rpc_auth: RpcAuthConfig,
    pub wallet_name: String,
    pub bootstrap_blocks: u64,
    pub confirmation_blocks: u64,
    pub confirmation_timeout_secs: u64,
}

impl ChainRpcConfig {
    pub fn bitcoin_regtest() -> Self {
        Self::for_network(ChainNetwork::BitcoinRegtest, "ag-crosschain-btc")
    }

    pub fn bitcoin_testnet4() -> Self {
        Self::for_network(ChainNetwork::BitcoinTestnet4, "ag-crosschain-btc-testnet4")
    }

    pub fn litecoin_regtest() -> Self {
        Self::for_network(ChainNetwork::LitecoinRegtest, "ag-crosschain-ltc")
    }

    pub fn litecoin_testnet() -> Self {
        Self::for_network(ChainNetwork::LitecoinTestnet, "ag-crosschain-ltc-testnet")
    }

    fn for_network(network: ChainNetwork, wallet_name: &str) -> Self {
        Self {
            name: network.chain_name().into(),
            network,
            rpc_url: network.default_rpc_url().into(),
            rpc_auth: RpcAuthConfig::default(),
            wallet_name: wallet_name.into(),
            bootstrap_blocks: if network.can_mine() { 101 } else { 0 },
            confirmation_blocks: if network.can_mine() { 1 } else { 0 },
            confirmation_timeout_secs: 30 * 60,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossChainDemoConfig {
    pub mode: DemoMode,
    pub profile: RWinDemoProfile,
    pub ell: u8,
    pub lambda_win: u16,
    pub reward_value_sat: u64,
    pub payment_value_litoshi: u64,
    pub fee_sat: u64,
    pub ltc_refund_delta: u32,
    pub btc_refund_delta: u32,
    pub rng_seed: Option<[u8; 32]>,
    pub bitcoin: ChainRpcConfig,
    pub litecoin: ChainRpcConfig,
}

impl CrossChainDemoConfig {
    pub fn default_for_mode(mode: DemoMode) -> Self {
        Self {
            mode,
            profile: RWinDemoProfile::CutAndChooseBatched,
            ell: 8,
            lambda_win: DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN,
            reward_value_sat: 150_000,
            payment_value_litoshi: 25_000,
            fee_sat: 500,
            ltc_refund_delta: 20,
            btc_refund_delta: 50,
            rng_seed: None,
            bitcoin: ChainRpcConfig::bitcoin_regtest(),
            litecoin: ChainRpcConfig::litecoin_regtest(),
        }
    }

    fn seed(&self) -> [u8; 32] {
        self.rng_seed.unwrap_or_else(|| {
            tagged_hash(
                b"AG/crosschain-demo/seed",
                &[
                    self.mode.label().as_bytes(),
                    self.profile.label().as_bytes(),
                    &[self.ell],
                ]
                .concat(),
            )
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CrossChainSummary {
    pub mode: DemoMode,
    pub profile: RWinDemoProfile,
    pub btc_network: ChainNetwork,
    pub ltc_network: ChainNetwork,
    pub sid: String,
    pub ell: u8,
    pub lambda_win: u16,
    pub btc_start_height: u64,
    pub ltc_start_height: u64,
    pub btc_refund_height: u32,
    pub ltc_refund_height: u32,
    pub y_win_point: String,
    pub z_point: String,
    pub pi_win_verified: bool,
    pub pi_enc_verified: bool,
    pub btc_reward_funding_txid: String,
    pub ltc_payment_funding_txid: String,
    pub ltc_claim_txid: Option<String>,
    pub ltc_refund_txid: Option<String>,
    pub btc_claim_txid: Option<String>,
    pub btc_refund_txid: Option<String>,
    pub extracted_z: Option<String>,
    pub extracted_z_matches: Option<bool>,
    pub oprf_finalization_won: Option<bool>,
    pub wrong_btc_adaptation_rejected: Option<bool>,
    pub btc_end_height: u64,
    pub ltc_end_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FundingAddresses {
    pub btc_network: ChainNetwork,
    pub btc_wallet: String,
    pub btc_address: String,
    pub btc_balance_sat: u64,
    pub ltc_network: ChainNetwork,
    pub ltc_wallet: String,
    pub ltc_address: String,
    pub ltc_balance_litoshi: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LitecoinExternalFunding {
    pub rpc_url: String,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub funding_wif: String,
    pub funding_fee_litoshi: u64,
}

#[derive(Debug)]
struct ChainRuntime {
    config: ChainRpcConfig,
    node: Client,
    wallet: Client,
    mine_address: String,
}

#[derive(Debug)]
struct ExternalLitecoinRuntime {
    rpc_url: String,
}

#[derive(Clone, Debug)]
struct FundedOutput {
    txid: Txid,
    vout: u32,
    txout: TxOut,
}

#[derive(Debug)]
struct ProtocolState {
    params: SessionParameters,
    dealer: DealerEngine,
    party: PartyEngine,
    oprf_state: ag_crypto::OprfClientState,
    ciphertext: ElGamalCiphertext,
    z_point: ProjectivePoint,
    z_scalar: Scalar,
    y_win_point: ProjectivePoint,
    pi_win_verified: bool,
    pi_enc_verified: bool,
}

#[derive(Clone, Debug)]
struct TmpKey {
    dealer_share: Scalar,
    party_share: Scalar,
    aggregate: ProjectivePoint,
}

pub fn run_crosschain_demo(
    mut config: CrossChainDemoConfig,
) -> Result<CrossChainSummary, CrossChainError> {
    let mut btc = ChainRuntime::connect(config.bitcoin.clone())?;
    let mut ltc = ChainRuntime::connect(config.litecoin.clone())?;
    btc.ensure_ready()?;
    ltc.ensure_ready()?;
    btc.assert_taproot_active()?;
    ltc.assert_taproot_active()?;
    if (!btc.config.network.can_mine() || !ltc.config.network.can_mine())
        && config.mode != DemoMode::Winning
    {
        return Err(CrossChainError::PublicRefundModeUnsupported);
    }

    let btc_start_height = btc.block_height()?;
    let ltc_start_height = ltc.block_height()?;
    config.ltc_refund_delta = config.ltc_refund_delta.max(2);
    config.btc_refund_delta = config
        .btc_refund_delta
        .max(config.ltc_refund_delta.saturating_add(10));
    let ltc_refund_height = checked_height(ltc_start_height, config.ltc_refund_delta)?;
    let btc_refund_height = checked_height(btc_start_height, config.btc_refund_delta)?;
    if !timeout_plan_is_safe(&config) {
        return Err(CrossChainError::UnsafeTimeouts);
    }

    let mut rng = ChaCha20Rng::from_seed(config.seed());
    let protocol = prepare_protocol(&config, ltc_refund_height, btc_refund_height, &mut rng)?;
    let btc_tmp = sample_tmp_key(&mut rng)?;
    let ltc_tmp = sample_tmp_key(&mut rng)?;

    let btc_lock = build_split_protocol_output(
        &protocol.params.sid,
        &btc_tmp.aggregate,
        &protocol.dealer.pk_d_pay,
        btc_refund_height,
        config.reward_value_sat,
    )?;
    let ltc_lock = build_split_protocol_output(
        &protocol.params.sid,
        &ltc_tmp.aggregate,
        &protocol.party.pk_p,
        ltc_refund_height,
        config.payment_value_litoshi,
    )?;

    let btc_funding = btc.fund_output(&btc_lock.txout)?;
    let ltc_funding = ltc.fund_output(&ltc_lock.txout)?;

    let btc_claim_ctx = split_claim_spend_context(
        OutPoint::new(btc_funding.txid, btc_funding.vout),
        btc_funding.txout.clone(),
        &btc_lock.lock,
    )?;
    let btc_refund_ctx = split_refund_spend_context(
        OutPoint::new(btc_funding.txid, btc_funding.vout),
        btc_funding.txout.clone(),
        &btc_lock.lock,
    )?;
    let ltc_claim_ctx = split_claim_spend_context(
        OutPoint::new(ltc_funding.txid, ltc_funding.vout),
        ltc_funding.txout.clone(),
        &ltc_lock.lock,
    )?;
    let ltc_refund_ctx = split_refund_spend_context(
        OutPoint::new(ltc_funding.txid, ltc_funding.vout),
        ltc_funding.txout.clone(),
        &ltc_lock.lock,
    )?;

    let mut tx_btc_claim =
        build_claim_transaction(&btc_claim_ctx, &protocol.party.pk_p, config.fee_sat)?;
    let mut tx_btc_refund = build_refund_transaction(
        &btc_refund_ctx,
        &protocol.dealer.pk_d_pay,
        config.fee_sat,
        btc_refund_height,
    )?;
    let mut tx_ltc_claim =
        build_claim_transaction(&ltc_claim_ctx, &protocol.dealer.pk_d_pay, config.fee_sat)?;
    let mut tx_ltc_refund = build_refund_transaction(
        &ltc_refund_ctx,
        &protocol.party.pk_p,
        config.fee_sat,
        ltc_refund_height,
    )?;

    let btc_claim_message = taproot_script_spend_message(&tx_btc_claim, 0, &btc_claim_ctx)?;
    let ltc_claim_message = taproot_script_spend_message(&tx_ltc_claim, 0, &ltc_claim_ctx)?;
    let btc_presign = presign_for_transaction(
        &btc_tmp.aggregate,
        &btc_tmp.dealer_share,
        &btc_tmp.party_share,
        &sample_scalar(&mut rng),
        &sample_scalar(&mut rng),
        &protocol.y_win_point,
        &btc_claim_message,
    )?;
    let ltc_presign = presign_for_transaction(
        &ltc_tmp.aggregate,
        &ltc_tmp.dealer_share,
        &ltc_tmp.party_share,
        &sample_scalar(&mut rng),
        &sample_scalar(&mut rng),
        &protocol.z_point,
        &ltc_claim_message,
    )?;

    let mut ltc_claim_txid = None;
    let mut ltc_refund_txid = None;
    let mut btc_claim_txid = None;
    let mut btc_refund_txid = None;
    let mut extracted_z = None;
    let mut extracted_z_matches = None;
    let mut oprf_finalization_won = None;
    let mut wrong_btc_adaptation_rejected = None;

    match config.mode {
        DemoMode::Winning | DemoMode::Losing => {
            let sig_ltc = adapt_signature(
                &protocol.z_point,
                &protocol.z_scalar,
                &ltc_presign.presig,
                &point_to_xonly(&ltc_tmp.aggregate),
                &ltc_claim_message,
            )?;
            attach_claim_script_witness(&mut tx_ltc_claim, 0, &sig_ltc, &ltc_claim_ctx);
            let sent_ltc_claim = ltc.broadcast_and_confirm(&tx_ltc_claim)?;
            ltc_claim_txid = Some(sent_ltc_claim.to_string());

            let signature_from_witness = witness_signature(&tx_ltc_claim)?;
            let z_from_witness = extract_adaptor_secret_checked(
                &protocol.z_point,
                &ltc_presign.presig,
                &signature_from_witness,
                &point_to_xonly(&ltc_tmp.aggregate),
                &ltc_claim_message,
            )?;
            let z_matches = point_from_scalar(&z_from_witness) == protocol.z_point;
            extracted_z = Some(hex::encode(scalar_to_bytes(&z_from_witness)));
            extracted_z_matches = Some(z_matches);
            if !z_matches {
                return Err(CrossChainError::Scenario("extracted z does not match Z"));
            }

            let blinded_response = elgamal_decrypt(&z_from_witness, &protocol.ciphertext)?;
            let y_prime = finalize_rwin_witness(
                &protocol.params.sid,
                &protocol.oprf_state,
                &blinded_response,
                protocol.params.ell,
            )?;
            let did_win = point_from_scalar(&y_prime) == protocol.y_win_point;
            oprf_finalization_won = Some(did_win);

            match config.mode {
                DemoMode::Winning => {
                    if !did_win {
                        return Err(CrossChainError::Scenario(
                            "winning mode did not derive y_win",
                        ));
                    }
                    let sig_btc = adapt_signature(
                        &protocol.y_win_point,
                        &y_prime,
                        &btc_presign.presig,
                        &point_to_xonly(&btc_tmp.aggregate),
                        &btc_claim_message,
                    )?;
                    attach_claim_script_witness(&mut tx_btc_claim, 0, &sig_btc, &btc_claim_ctx);
                    btc_claim_txid = Some(btc.broadcast_and_confirm(&tx_btc_claim)?.to_string());
                }
                DemoMode::Losing => {
                    if did_win {
                        return Err(CrossChainError::Scenario(
                            "losing mode unexpectedly derived y_win",
                        ));
                    }
                    wrong_btc_adaptation_rejected = Some(
                        adapt_signature(
                            &protocol.y_win_point,
                            &y_prime,
                            &btc_presign.presig,
                            &point_to_xonly(&btc_tmp.aggregate),
                            &btc_claim_message,
                        )
                        .is_err(),
                    );
                    btc.mine_to_height(btc_refund_height as u64)?;
                    let refund_message =
                        taproot_script_spend_message(&tx_btc_refund, 0, &btc_refund_ctx)?;
                    let refund_sig =
                        sign_script_path_schnorr(&refund_message, &protocol.dealer.sk_d_pay)?;
                    attach_claim_script_witness(
                        &mut tx_btc_refund,
                        0,
                        &refund_sig,
                        &btc_refund_ctx,
                    );
                    btc_refund_txid = Some(btc.broadcast_and_confirm(&tx_btc_refund)?.to_string());
                }
                DemoMode::DealerAbort => unreachable!(),
            }
        }
        DemoMode::DealerAbort => {
            ltc.mine_to_height(ltc_refund_height as u64)?;
            let ltc_refund_message =
                taproot_script_spend_message(&tx_ltc_refund, 0, &ltc_refund_ctx)?;
            let ltc_refund_sig =
                sign_script_path_schnorr(&ltc_refund_message, &protocol.party.sk_p)?;
            attach_claim_script_witness(&mut tx_ltc_refund, 0, &ltc_refund_sig, &ltc_refund_ctx);
            ltc_refund_txid = Some(ltc.broadcast_and_confirm(&tx_ltc_refund)?.to_string());

            btc.mine_to_height(btc_refund_height as u64)?;
            let btc_refund_message =
                taproot_script_spend_message(&tx_btc_refund, 0, &btc_refund_ctx)?;
            let btc_refund_sig =
                sign_script_path_schnorr(&btc_refund_message, &protocol.dealer.sk_d_pay)?;
            attach_claim_script_witness(&mut tx_btc_refund, 0, &btc_refund_sig, &btc_refund_ctx);
            btc_refund_txid = Some(btc.broadcast_and_confirm(&tx_btc_refund)?.to_string());
        }
    }

    Ok(CrossChainSummary {
        mode: config.mode,
        profile: config.profile,
        btc_network: config.bitcoin.network,
        ltc_network: config.litecoin.network,
        sid: hex::encode(protocol.params.sid),
        ell: protocol.params.ell,
        lambda_win: protocol.params.lambda_win,
        btc_start_height,
        ltc_start_height,
        btc_refund_height,
        ltc_refund_height,
        y_win_point: hex::encode(point_to_compressed(&protocol.y_win_point)),
        z_point: hex::encode(point_to_compressed(&protocol.z_point)),
        pi_win_verified: protocol.pi_win_verified,
        pi_enc_verified: protocol.pi_enc_verified,
        btc_reward_funding_txid: btc_funding.txid.to_string(),
        ltc_payment_funding_txid: ltc_funding.txid.to_string(),
        ltc_claim_txid,
        ltc_refund_txid,
        btc_claim_txid,
        btc_refund_txid,
        extracted_z,
        extracted_z_matches,
        oprf_finalization_won,
        wrong_btc_adaptation_rejected,
        btc_end_height: btc.block_height()?,
        ltc_end_height: ltc.block_height()?,
    })
}

pub fn run_litecoin_taproot_adaptor_smoke(
    mut config: ChainRpcConfig,
) -> Result<CrossChainSummary, CrossChainError> {
    config.name = "litecoin".into();
    let mut demo = CrossChainDemoConfig::default_for_mode(DemoMode::Winning);
    demo.litecoin = config.clone();
    demo.bitcoin = config;
    demo.bitcoin.name = "litecoin".into();
    demo.reward_value_sat = demo.payment_value_litoshi;
    run_single_chain_adaptor_smoke(demo)
}

pub fn funding_addresses(
    bitcoin: ChainRpcConfig,
    litecoin: ChainRpcConfig,
) -> Result<FundingAddresses, CrossChainError> {
    let btc = ChainRuntime::connect(bitcoin)?;
    let ltc = ChainRuntime::connect(litecoin)?;
    Ok(FundingAddresses {
        btc_network: btc.config.network,
        btc_wallet: btc.config.wallet_name.clone(),
        btc_address: get_new_address(&btc.wallet)?,
        btc_balance_sat: wallet_balance_sat(&btc.wallet)?,
        ltc_network: ltc.config.network,
        ltc_wallet: ltc.config.wallet_name.clone(),
        ltc_address: get_new_address(&ltc.wallet)?,
        ltc_balance_litoshi: wallet_balance_sat(&ltc.wallet)?,
    })
}

pub fn run_crosschain_public_testnet_with_litecoin_funding(
    mut config: CrossChainDemoConfig,
    litecoin_funding: LitecoinExternalFunding,
) -> Result<CrossChainSummary, CrossChainError> {
    if config.mode == DemoMode::DealerAbort {
        return Err(CrossChainError::PublicRefundModeUnsupported);
    }
    config.bitcoin.network = ChainNetwork::BitcoinTestnet4;
    config.litecoin.network = ChainNetwork::LitecoinTestnet;
    config.bitcoin.confirmation_blocks = 0;
    config.litecoin.confirmation_blocks = 0;

    let mut btc = ChainRuntime::connect(config.bitcoin.clone())?;
    btc.ensure_ready()?;
    btc.assert_taproot_active()?;

    let ltc = ExternalLitecoinRuntime::connect(litecoin_funding.rpc_url.clone())?;
    ltc.assert_taproot_active()?;

    let btc_start_height = btc.block_height()?;
    let ltc_start_height = ltc.block_height()?;
    let ltc_refund_height = checked_height(ltc_start_height, config.ltc_refund_delta)?;
    let btc_refund_height = checked_height(btc_start_height, config.btc_refund_delta)?;
    if !timeout_plan_is_safe(&config) {
        return Err(CrossChainError::UnsafeTimeouts);
    }

    let mut rng = ChaCha20Rng::from_seed(config.seed());
    let protocol = prepare_protocol(&config, ltc_refund_height, btc_refund_height, &mut rng)?;
    let btc_tmp = sample_tmp_key(&mut rng)?;
    let ltc_tmp = sample_tmp_key(&mut rng)?;

    let btc_lock = build_split_protocol_output(
        &protocol.params.sid,
        &btc_tmp.aggregate,
        &protocol.dealer.pk_d_pay,
        btc_refund_height,
        config.reward_value_sat,
    )?;
    let ltc_lock = build_split_protocol_output(
        &protocol.params.sid,
        &ltc_tmp.aggregate,
        &protocol.party.pk_p,
        ltc_refund_height,
        config.payment_value_litoshi,
    )?;

    let btc_funding = btc.fund_output(&btc_lock.txout)?;
    let ltc_funding = ltc.fund_output(&ltc_lock.txout, &litecoin_funding)?;

    let btc_claim_ctx = split_claim_spend_context(
        OutPoint::new(btc_funding.txid, btc_funding.vout),
        btc_funding.txout.clone(),
        &btc_lock.lock,
    )?;
    let btc_refund_ctx = split_refund_spend_context(
        OutPoint::new(btc_funding.txid, btc_funding.vout),
        btc_funding.txout.clone(),
        &btc_lock.lock,
    )?;
    let ltc_claim_ctx = split_claim_spend_context(
        OutPoint::new(ltc_funding.txid, ltc_funding.vout),
        ltc_funding.txout.clone(),
        &ltc_lock.lock,
    )?;

    let mut tx_btc_claim =
        build_claim_transaction(&btc_claim_ctx, &protocol.party.pk_p, config.fee_sat)?;
    let mut tx_btc_refund = build_refund_transaction(
        &btc_refund_ctx,
        &protocol.dealer.pk_d_pay,
        config.fee_sat,
        btc_refund_height,
    )?;
    let mut tx_ltc_claim =
        build_claim_transaction(&ltc_claim_ctx, &protocol.dealer.pk_d_pay, config.fee_sat)?;

    let btc_claim_message = taproot_script_spend_message(&tx_btc_claim, 0, &btc_claim_ctx)?;
    let ltc_claim_message = taproot_script_spend_message(&tx_ltc_claim, 0, &ltc_claim_ctx)?;
    let btc_presign = presign_for_transaction(
        &btc_tmp.aggregate,
        &btc_tmp.dealer_share,
        &btc_tmp.party_share,
        &sample_scalar(&mut rng),
        &sample_scalar(&mut rng),
        &protocol.y_win_point,
        &btc_claim_message,
    )?;
    let ltc_presign = presign_for_transaction(
        &ltc_tmp.aggregate,
        &ltc_tmp.dealer_share,
        &ltc_tmp.party_share,
        &sample_scalar(&mut rng),
        &sample_scalar(&mut rng),
        &protocol.z_point,
        &ltc_claim_message,
    )?;

    let sig_ltc = adapt_signature(
        &protocol.z_point,
        &protocol.z_scalar,
        &ltc_presign.presig,
        &point_to_xonly(&ltc_tmp.aggregate),
        &ltc_claim_message,
    )?;
    attach_claim_script_witness(&mut tx_ltc_claim, 0, &sig_ltc, &ltc_claim_ctx);
    let ltc_claim_txid = ltc.broadcast(&tx_ltc_claim)?;

    let z_from_witness = extract_adaptor_secret_checked(
        &protocol.z_point,
        &ltc_presign.presig,
        &witness_signature(&tx_ltc_claim)?,
        &point_to_xonly(&ltc_tmp.aggregate),
        &ltc_claim_message,
    )?;
    let z_matches = point_from_scalar(&z_from_witness) == protocol.z_point;
    if !z_matches {
        return Err(CrossChainError::Scenario("extracted z does not match Z"));
    }

    let blinded_response = elgamal_decrypt(&z_from_witness, &protocol.ciphertext)?;
    let y_prime = finalize_rwin_witness(
        &protocol.params.sid,
        &protocol.oprf_state,
        &blinded_response,
        protocol.params.ell,
    )?;
    let did_win = point_from_scalar(&y_prime) == protocol.y_win_point;
    let mut btc_claim_txid = None;
    let mut btc_refund_txid = None;
    let mut wrong_btc_adaptation_rejected = None;
    match config.mode {
        DemoMode::Winning => {
            if !did_win {
                return Err(CrossChainError::Scenario(
                    "winning mode did not derive y_win",
                ));
            }
            let sig_btc = adapt_signature(
                &protocol.y_win_point,
                &y_prime,
                &btc_presign.presig,
                &point_to_xonly(&btc_tmp.aggregate),
                &btc_claim_message,
            )?;
            attach_claim_script_witness(&mut tx_btc_claim, 0, &sig_btc, &btc_claim_ctx);
            btc_claim_txid = Some(btc.broadcast_and_confirm(&tx_btc_claim)?.to_string());
        }
        DemoMode::Losing => {
            if did_win {
                return Err(CrossChainError::Scenario(
                    "losing mode unexpectedly derived y_win",
                ));
            }
            wrong_btc_adaptation_rejected = Some(
                adapt_signature(
                    &protocol.y_win_point,
                    &y_prime,
                    &btc_presign.presig,
                    &point_to_xonly(&btc_tmp.aggregate),
                    &btc_claim_message,
                )
                .is_err(),
            );
            btc.wait_until_height(btc_refund_height as u64)?;
            let refund_message = taproot_script_spend_message(&tx_btc_refund, 0, &btc_refund_ctx)?;
            let refund_sig = sign_script_path_schnorr(&refund_message, &protocol.dealer.sk_d_pay)?;
            attach_claim_script_witness(&mut tx_btc_refund, 0, &refund_sig, &btc_refund_ctx);
            btc_refund_txid = Some(btc.broadcast_and_confirm(&tx_btc_refund)?.to_string());
        }
        DemoMode::DealerAbort => unreachable!(),
    }

    Ok(CrossChainSummary {
        mode: config.mode,
        profile: config.profile,
        btc_network: config.bitcoin.network,
        ltc_network: config.litecoin.network,
        sid: hex::encode(protocol.params.sid),
        ell: protocol.params.ell,
        lambda_win: protocol.params.lambda_win,
        btc_start_height,
        ltc_start_height,
        btc_refund_height,
        ltc_refund_height,
        y_win_point: hex::encode(point_to_compressed(&protocol.y_win_point)),
        z_point: hex::encode(point_to_compressed(&protocol.z_point)),
        pi_win_verified: protocol.pi_win_verified,
        pi_enc_verified: protocol.pi_enc_verified,
        btc_reward_funding_txid: btc_funding.txid.to_string(),
        ltc_payment_funding_txid: ltc_funding.txid.to_string(),
        ltc_claim_txid: Some(ltc_claim_txid.to_string()),
        ltc_refund_txid: None,
        btc_claim_txid,
        btc_refund_txid,
        extracted_z: Some(hex::encode(scalar_to_bytes(&z_from_witness))),
        extracted_z_matches: Some(z_matches),
        oprf_finalization_won: Some(did_win),
        wrong_btc_adaptation_rejected,
        btc_end_height: btc.block_height()?,
        ltc_end_height: ltc.block_height()?,
    })
}

fn run_single_chain_adaptor_smoke(
    config: CrossChainDemoConfig,
) -> Result<CrossChainSummary, CrossChainError> {
    let mut chain = ChainRuntime::connect(config.litecoin.clone())?;
    chain.ensure_ready()?;
    chain.assert_taproot_active()?;
    let start_height = chain.block_height()?;
    let refund_height = checked_height(start_height, 20)?;
    let mut rng = ChaCha20Rng::from_seed(config.seed());
    let secret = sample_scalar(&mut rng);
    let refund_secret = sample_scalar(&mut rng);
    let statement_secret = sample_scalar(&mut rng);
    let tmp = sample_tmp_key(&mut rng)?;
    let statement = point_from_scalar(&statement_secret);
    let lock = build_split_protocol_output(
        &tagged_hash(b"AG/crosschain-smoke/sid", b"litecoin"),
        &tmp.aggregate,
        &point_from_scalar(&refund_secret),
        refund_height,
        config.payment_value_litoshi,
    )?;
    let funding = chain.fund_output(&lock.txout)?;
    let claim_ctx = split_claim_spend_context(
        OutPoint::new(funding.txid, funding.vout),
        funding.txout,
        &lock.lock,
    )?;
    let mut claim_tx =
        build_claim_transaction(&claim_ctx, &point_from_scalar(&secret), config.fee_sat)?;
    let msg = taproot_script_spend_message(&claim_tx, 0, &claim_ctx)?;
    let presign = presign_for_transaction(
        &tmp.aggregate,
        &tmp.dealer_share,
        &tmp.party_share,
        &sample_scalar(&mut rng),
        &sample_scalar(&mut rng),
        &statement,
        &msg,
    )?;
    let sig = adapt_signature(
        &statement,
        &statement_secret,
        &presign.presig,
        &point_to_xonly(&tmp.aggregate),
        &msg,
    )?;
    attach_claim_script_witness(&mut claim_tx, 0, &sig, &claim_ctx);
    let claim_txid = chain.broadcast_and_confirm(&claim_tx)?;
    let extracted = extract_adaptor_secret_checked(
        &statement,
        &presign.presig,
        &witness_signature(&claim_tx)?,
        &point_to_xonly(&tmp.aggregate),
        &msg,
    )?;
    Ok(CrossChainSummary {
        mode: DemoMode::Winning,
        profile: config.profile,
        btc_network: config.bitcoin.network,
        ltc_network: config.litecoin.network,
        sid: hex::encode(tagged_hash(b"AG/crosschain-smoke/sid", b"litecoin")),
        ell: config.ell,
        lambda_win: config.lambda_win,
        btc_start_height: start_height,
        ltc_start_height: start_height,
        btc_refund_height: refund_height,
        ltc_refund_height: refund_height,
        y_win_point: String::new(),
        z_point: hex::encode(point_to_compressed(&statement)),
        pi_win_verified: true,
        pi_enc_verified: true,
        btc_reward_funding_txid: funding.txid.to_string(),
        ltc_payment_funding_txid: funding.txid.to_string(),
        ltc_claim_txid: Some(claim_txid.to_string()),
        ltc_refund_txid: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        extracted_z: Some(hex::encode(scalar_to_bytes(&extracted))),
        extracted_z_matches: Some(point_from_scalar(&extracted) == statement),
        oprf_finalization_won: None,
        wrong_btc_adaptation_rejected: None,
        btc_end_height: chain.block_height()?,
        ltc_end_height: chain.block_height()?,
    })
}

fn prepare_protocol(
    config: &CrossChainDemoConfig,
    ltc_refund_height: u32,
    btc_refund_height: u32,
    rng: &mut ChaCha20Rng,
) -> Result<ProtocolState, CrossChainError> {
    let target_bits = fixed_width_bits(7, config.ell);
    let guess_bits = match config.mode {
        DemoMode::Winning => target_bits.clone(),
        DemoMode::Losing | DemoMode::DealerAbort => fixed_width_bits(19, config.ell),
    };
    let params = SessionParameters {
        sid: tagged_hash(
            b"AG/crosschain-demo/sid",
            &[config.mode.label().as_bytes(), &[config.ell]].concat(),
        ),
        prize_value_sat: config.reward_value_sat,
        ticket_value_sat: config.payment_value_litoshi,
        ell: config.ell,
        lambda_win: config.profile.lambda_win(config.lambda_win),
        protocol_variant: config.profile.protocol_variant(),
        t_p_height: ltc_refund_height,
        t_d_height: btc_refund_height,
        fee_sat: config.fee_sat,
    };
    params.validate()?;

    let sk_d_pay = sample_scalar(rng);
    let sk_d_oprf_master = sample_scalar(rng);
    let sk_p = sample_scalar(rng);
    let dealer = DealerEngine::new(params.clone(), sk_d_pay, sk_d_oprf_master, target_bits)?;
    let party = PartyEngine::new(params.clone(), sk_p)?;
    let dealer_hello = dealer.hello(rng);
    let party_hello = party.accept(&dealer_hello, rng)?;
    let party_pk = party_hello.pk_p_compressed.decode()?;
    if !verify_dlog(
        &params.sid,
        b"AG/session/dlog/party",
        &party_pk,
        &party_hello.pi_pk_p,
    )? {
        return Err(CrossChainError::Scenario("party dlog proof failed"));
    }

    let (_y_win_scalar, y_win_point) = match params.protocol_variant {
        ProtocolVariant::GrothDetBpV1 => {
            let (setup, y_win_scalar) = dealer.setup(rng)?;
            let y_win_point = party.verify_setup(&dealer.pk_d_oprf, &setup)?;
            (y_win_scalar, y_win_point)
        }
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            let (setup_commit, state, y_win_scalar) = dealer.setup_commit(rng)?;
            let challenge = party.challenge_setup(&dealer.pk_d_oprf, &setup_commit, rng)?;
            let setup = dealer.finish_setup(&setup_commit, state, &challenge, rng)?;
            let y_win_point =
                party.verify_setup_with_challenge(&dealer.pk_d_oprf, &setup, &challenge)?;
            (y_win_scalar, y_win_point)
        }
    };

    let (guess_req, oprf_state) = party.make_guess_request(guess_bits, rng)?;
    let (dealer_resp, z_scalar) = dealer.blinded_response(&guess_req, rng)?;
    let verified = party.verify_response(&dealer.pk_d_oprf, &guess_req, &dealer_resp)?;
    let (z_point, ciphertext) = match verified {
        VerifiedDealerResponse::PointElGamal {
            z_point,
            ciphertext,
        } => (z_point, ciphertext),
    };
    Ok(ProtocolState {
        params,
        dealer,
        party,
        oprf_state,
        ciphertext,
        z_point,
        z_scalar,
        y_win_point,
        pi_win_verified: true,
        pi_enc_verified: true,
    })
}

fn sample_tmp_key(rng: &mut ChaCha20Rng) -> Result<TmpKey, CrossChainError> {
    let dealer_share = sample_scalar(rng);
    let party_share = sample_scalar(rng);
    let aggregate = aggregate_tmp_key(&dealer_share, &party_share)?;
    Ok(TmpKey {
        dealer_share,
        party_share,
        aggregate,
    })
}

fn checked_height(base: u64, delta: u32) -> Result<u32, CrossChainError> {
    let height = base
        .checked_add(delta as u64)
        .filter(|height| *height <= u32::MAX as u64)
        .ok_or(CrossChainError::UnsafeTimeouts)?;
    Ok(height as u32)
}

fn timeout_plan_is_safe(config: &CrossChainDemoConfig) -> bool {
    if config.bitcoin.network.can_mine() && config.litecoin.network.can_mine() {
        return config.ltc_refund_delta < config.btc_refund_delta;
    }
    let ltc_seconds = u64::from(config.ltc_refund_delta) * 150;
    let btc_seconds = u64::from(config.btc_refund_delta) * 600;
    btc_seconds > ltc_seconds + 3_600
}

fn witness_signature(tx: &Transaction) -> Result<[u8; 64], CrossChainError> {
    let sig = tx
        .input
        .first()
        .and_then(|input| input.witness.iter().next())
        .ok_or(CrossChainError::InvalidWitnessSignature)?;
    let sig = match sig.len() {
        64 => sig,
        65 if sig[64] != 0 => &sig[..64],
        _ => return Err(CrossChainError::InvalidWitnessSignature),
    };
    let mut out = [0u8; 64];
    out.copy_from_slice(sig);
    Ok(out)
}

impl ChainRuntime {
    fn connect(config: ChainRpcConfig) -> Result<Self, CrossChainError> {
        let node = Client::new(&config.rpc_url, config.rpc_auth.to_auth())?;
        let wallet = ensure_wallet_client(&config)?;
        let mine_address = get_new_address(&wallet)?;
        Ok(Self {
            config,
            node,
            wallet,
            mine_address,
        })
    }

    fn ensure_ready(&mut self) -> Result<(), CrossChainError> {
        let height = self.block_height()?;
        if self.config.network.can_mine() && height < self.config.bootstrap_blocks {
            self.mine_blocks(self.config.bootstrap_blocks - height)?;
        }
        if !self.config.network.can_mine() && self.initial_block_download()? {
            return Err(CrossChainError::NodeStillSyncing {
                chain: self.config.name.clone(),
            });
        }
        Ok(())
    }

    fn block_height(&self) -> Result<u64, CrossChainError> {
        Ok(self.node.call::<u64>("getblockcount", &[])?)
    }

    fn initial_block_download(&self) -> Result<bool, CrossChainError> {
        Ok(self
            .node
            .call::<Value>("getblockchaininfo", &[])?
            .get("initialblockdownload")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn assert_taproot_active(&self) -> Result<(), CrossChainError> {
        let info = self.node.call::<Value>("getblockchaininfo", &[])?;
        let deployment_info = self.node.call::<Value>("getdeploymentinfo", &[]).ok();
        if taproot_active(&info) || deployment_info.as_ref().is_some_and(taproot_active) {
            Ok(())
        } else {
            Err(CrossChainError::TaprootInactive {
                chain: self.config.name.clone(),
            })
        }
    }

    fn mine_blocks(&self, blocks: u64) -> Result<(), CrossChainError> {
        if blocks == 0 {
            return Ok(());
        }
        if !self.config.network.can_mine() {
            return Err(CrossChainError::CannotMinePublicChain {
                chain: self.config.name.clone(),
            });
        }
        let _: Value = self.node.call(
            "generatetoaddress",
            &[json!(blocks), json!(self.mine_address)],
        )?;
        Ok(())
    }

    fn mine_to_height(&self, target: u64) -> Result<(), CrossChainError> {
        let current = self.block_height()?;
        if current < target {
            self.mine_blocks(target - current)?;
        }
        Ok(())
    }

    fn wait_until_height(&self, target: u64) -> Result<(), CrossChainError> {
        if self.config.network.can_mine() {
            return self.mine_to_height(target);
        }

        let deadline = Instant::now() + Duration::from_secs(self.config.confirmation_timeout_secs);
        let mut current = self.block_height()?;
        while current < target {
            if Instant::now() >= deadline {
                return Err(CrossChainError::HeightTimeout {
                    chain: self.config.name.clone(),
                    target,
                    current,
                });
            }
            info!(
                chain = %self.config.name,
                current,
                target,
                "waiting for public chain locktime height"
            );
            thread::sleep(Duration::from_secs(30));
            current = self.block_height()?;
        }
        Ok(())
    }

    fn fund_output(&mut self, output: &TxOut) -> Result<FundedOutput, CrossChainError> {
        let address = address_for_script_pubkey(&self.node, &self.config, output)?;
        let txid = send_to_address(&self.wallet, &address, output.value.to_sat())?;
        self.confirm_transaction_if_requested(&txid)?;
        let raw_hex = self.transaction_hex(&txid)?;
        let signed_tx = decode_tx_hex(&raw_hex)?;
        let vout = signed_tx
            .output
            .iter()
            .position(|txout| {
                txout.script_pubkey == output.script_pubkey && txout.value == output.value
            })
            .ok_or(CrossChainError::MissingProtocolOutput {
                chain: self.config.name.clone(),
            })? as u32;
        Ok(FundedOutput {
            txid,
            vout,
            txout: signed_tx.output[vout as usize].clone(),
        })
    }

    fn send_raw_transaction_hex(&self, hex: &str) -> Result<Txid, CrossChainError> {
        let txid = self
            .node
            .call::<String>("sendrawtransaction", &[json!(hex)])?;
        Txid::from_str(&txid).map_err(|_| CrossChainError::Scenario("invalid txid from RPC"))
    }

    fn broadcast_and_confirm(&self, tx: &Transaction) -> Result<Txid, CrossChainError> {
        let txid = self.send_raw_transaction_hex(&serialize_hex(tx))?;
        info!(chain = %self.config.name, %txid, "broadcast transaction");
        self.confirm_transaction_if_requested(&txid)?;
        Ok(txid)
    }

    fn confirm_transaction_if_requested(&self, txid: &Txid) -> Result<(), CrossChainError> {
        let target = self.config.confirmation_blocks;
        if target == 0 {
            return Ok(());
        }
        if self.config.network.can_mine() {
            self.mine_blocks(target)?;
            return Ok(());
        }
        self.wait_for_confirmations(txid, target)
    }

    fn wait_for_confirmations(&self, txid: &Txid, target: u64) -> Result<(), CrossChainError> {
        let deadline = Instant::now() + Duration::from_secs(self.config.confirmation_timeout_secs);
        loop {
            if self.transaction_confirmations(txid)? >= target {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(CrossChainError::ConfirmationTimeout {
                    chain: self.config.name.clone(),
                    txid: txid.to_string(),
                    confirmations: target,
                });
            }
            thread::sleep(Duration::from_secs(10));
        }
    }

    fn transaction_confirmations(&self, txid: &Txid) -> Result<u64, CrossChainError> {
        if let Ok(tx) = self
            .wallet
            .call::<Value>("gettransaction", &[json!(txid.to_string())])
            && let Some(confirmations) = tx.get("confirmations").and_then(Value::as_i64)
        {
            return Ok(confirmations.max(0) as u64);
        }
        let tx = self
            .node
            .call::<Value>("getrawtransaction", &[json!(txid.to_string()), json!(true)])?;
        Ok(tx.get("confirmations").and_then(Value::as_u64).unwrap_or(0))
    }

    fn transaction_hex(&self, txid: &Txid) -> Result<String, CrossChainError> {
        if let Ok(tx) = self
            .wallet
            .call::<Value>("gettransaction", &[json!(txid.to_string()), json!(true)])
            && let Some(hex) = tx.get("hex").and_then(Value::as_str)
        {
            return Ok(hex.to_owned());
        }
        Ok(self.node.call::<String>(
            "getrawtransaction",
            &[json!(txid.to_string()), json!(false)],
        )?)
    }
}

impl ExternalLitecoinRuntime {
    fn connect(rpc_url: String) -> Result<Self, CrossChainError> {
        Ok(Self { rpc_url })
    }

    fn block_height(&self) -> Result<u64, CrossChainError> {
        self.rpc("getblockcount", vec![])?
            .as_u64()
            .ok_or(CrossChainError::Scenario("invalid getblockcount response"))
    }

    fn assert_taproot_active(&self) -> Result<(), CrossChainError> {
        let info = self.rpc("getblockchaininfo", vec![])?;
        if taproot_active(&info) {
            Ok(())
        } else {
            Err(CrossChainError::TaprootInactive {
                chain: "litecoin".to_owned(),
            })
        }
    }

    fn fund_output(
        &self,
        output: &TxOut,
        funding: &LitecoinExternalFunding,
    ) -> Result<FundedOutput, CrossChainError> {
        let funding_txid = Txid::from_str(&funding.funding_txid)
            .map_err(|_| CrossChainError::Scenario("invalid litecoin funding txid"))?;
        let raw = self
            .rpc(
                "getrawtransaction",
                vec![json!(funding.funding_txid), json!(false)],
            )?
            .as_str()
            .ok_or(CrossChainError::Scenario(
                "invalid raw transaction response",
            ))?
            .to_owned();
        let funding_tx = decode_tx_hex(&raw)?;
        let prevout = funding_tx
            .output
            .get(funding.funding_vout as usize)
            .cloned()
            .ok_or(CrossChainError::MissingProtocolOutput {
                chain: "litecoin".to_owned(),
            })?;
        let private_key = PrivateKey::from_wif(&funding.funding_wif)
            .map_err(|_| CrossChainError::Scenario("invalid litecoin funding WIF"))?;
        let mut tx = build_p2wpkh_funding_transaction(
            OutPoint::new(funding_txid, funding.funding_vout),
            &prevout,
            output.clone(),
            prevout.script_pubkey.clone(),
            funding.funding_fee_litoshi,
        )?;
        sign_p2wpkh_input(&mut tx, 0, &prevout, &private_key)?;
        let txid = self.broadcast(&tx)?;
        Ok(FundedOutput {
            txid,
            vout: 0,
            txout: output.clone(),
        })
    }

    fn broadcast(&self, tx: &Transaction) -> Result<Txid, CrossChainError> {
        let txid = self
            .rpc("sendrawtransaction", vec![json!(serialize_hex(tx))])?
            .as_str()
            .ok_or(CrossChainError::Scenario(
                "invalid sendrawtransaction response",
            ))?
            .to_owned();
        Txid::from_str(&txid).map_err(|_| CrossChainError::Scenario("invalid txid from RPC"))
    }

    fn rpc(&self, method: &str, params: Vec<Value>) -> Result<Value, CrossChainError> {
        let request = json!({
            "jsonrpc": "1.0",
            "id": "ag-crosschain-demo",
            "method": method,
            "params": params,
        })
        .to_string();
        let mut last_error = String::new();
        for attempt in 0..12 {
            let output = Command::new("curl")
                .args([
                    "-fsS",
                    "--retry",
                    "3",
                    "--retry-all-errors",
                    "--retry-delay",
                    "5",
                    "-X",
                    "POST",
                    &self.rpc_url,
                    "-H",
                    "content-type: application/json",
                    "--data",
                    &request,
                ])
                .output()?;
            if !output.status.success() {
                last_error = format!(
                    "curl status={} stderr={}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
                thread::sleep(Duration::from_secs(5 + attempt * 5));
                continue;
            }
            let response: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
                CrossChainError::ExternalLitecoinRpc {
                    message: format!(
                        "{method}: invalid JSON-RPC response: {}",
                        String::from_utf8_lossy(&output.stdout)
                    ),
                }
            })?;
            if !response.get("error").is_none_or(Value::is_null) {
                return Err(CrossChainError::ExternalLitecoinRpc {
                    message: format!("{method}: {}", response["error"]),
                });
            }
            return response.get("result").cloned().ok_or_else(|| {
                CrossChainError::ExternalLitecoinRpc {
                    message: format!("{method}: JSON-RPC response missing result"),
                }
            });
        }
        Err(CrossChainError::ExternalLitecoinRpc {
            message: format!("{method}: {last_error}"),
        })
    }
}

fn ensure_wallet_client(config: &ChainRpcConfig) -> Result<Client, CrossChainError> {
    let node = Client::new(&config.rpc_url, config.rpc_auth.to_auth())?;
    let wallet_url = wallet_url(&config.rpc_url, &config.wallet_name);
    let wallet = Client::new(&wallet_url, config.rpc_auth.to_auth())?;
    if wallet.call::<Value>("getwalletinfo", &[]).is_ok() {
        return Ok(wallet);
    }

    match node.call::<Value>("createwallet", &[json!(config.wallet_name)]) {
        Ok(_) => {}
        Err(create_err) => {
            if node
                .call::<Value>("loadwallet", &[json!(config.wallet_name)])
                .is_err()
            {
                return Err(CrossChainError::Rpc(create_err));
            }
        }
    }
    Ok(Client::new(&wallet_url, config.rpc_auth.to_auth())?)
}

fn wallet_url(base: &str, wallet: &str) -> String {
    format!("{}/wallet/{}", base.trim_end_matches('/'), wallet)
}

fn get_new_address(wallet: &Client) -> Result<String, CrossChainError> {
    Ok(wallet.call::<String>("getnewaddress", &[])?)
}

fn wallet_balance_sat(wallet: &Client) -> Result<u64, CrossChainError> {
    let balance = wallet.call::<f64>("getbalance", &[])?;
    Ok((balance * 100_000_000.0).round() as u64)
}

fn decode_tx_hex(hex_tx: &str) -> Result<Transaction, CrossChainError> {
    Ok(deserialize(&hex::decode(hex_tx)?)?)
}

fn address_for_script_pubkey(
    node: &Client,
    config: &ChainRpcConfig,
    output: &TxOut,
) -> Result<String, CrossChainError> {
    let decoded = node.call::<Value>(
        "decodescript",
        &[json!(hex::encode(output.script_pubkey.as_bytes()))],
    )?;
    decoded
        .get("address")
        .and_then(Value::as_str)
        .or_else(|| {
            decoded
                .get("segwit")
                .and_then(|segwit| segwit.get("address"))
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned)
        .map(Ok)
        .unwrap_or_else(|| encode_witness_v1_address(config, &output.script_pubkey))
}

fn encode_witness_v1_address(
    config: &ChainRpcConfig,
    script_pubkey: &bitcoin::Script,
) -> Result<String, CrossChainError> {
    let bytes = script_pubkey.as_bytes();
    if bytes.len() != 34 || bytes[0] != 0x51 || bytes[1] != 0x20 {
        return Err(CrossChainError::ScriptAddressUnavailable {
            chain: config.name.clone(),
        });
    }
    let hrp = config.network.witness_v1_hrp();
    let hrp = bech32::Hrp::parse(hrp)
        .map_err(|_| CrossChainError::Scenario("invalid witness v1 bech32 HRP"))?;
    bech32::segwit::encode_v1(hrp, &bytes[2..])
        .map_err(|_| CrossChainError::Scenario("failed to encode witness v1 address"))
}

fn send_to_address(
    wallet: &Client,
    address: &str,
    value_sat: u64,
) -> Result<Txid, CrossChainError> {
    let amount = (value_sat as f64) / 100_000_000.0;
    let txid = wallet.call::<String>("sendtoaddress", &[json!(address), json!(amount)])?;
    Txid::from_str(&txid).map_err(|_| CrossChainError::Scenario("invalid txid from RPC"))
}

fn taproot_active(info: &Value) -> bool {
    info.pointer("/softforks/taproot/active")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || info
            .pointer("/softforks/taproot/bip9/status")
            .and_then(Value::as_str)
            .is_some_and(|status| status == "active")
        || info
            .pointer("/softforks/taproot/status")
            .and_then(Value::as_str)
            .is_some_and(|status| status == "active")
        || info
            .pointer("/bip9_softforks/taproot/status")
            .and_then(Value::as_str)
            .is_some_and(|status| status == "active")
        || info
            .pointer("/deployments/taproot/active")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || info
            .pointer("/deployments/taproot/bip9/status")
            .and_then(Value::as_str)
            .is_some_and(|status| status == "active")
}

pub fn write_summary(
    path: impl AsRef<Path>,
    summary: &CrossChainSummary,
) -> Result<(), CrossChainError> {
    if let Some(parent) = path.as_ref().parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        path,
        serde_json::to_vec_pretty(summary).expect("summary serializes"),
    )?;
    Ok(())
}

pub fn wait_for_rpc(config: &ChainRpcConfig, timeout: Duration) -> Result<(), CrossChainError> {
    let deadline = Instant::now() + timeout;
    loop {
        match Client::new(&config.rpc_url, config.rpc_auth.to_auth())
            .and_then(|client| client.call::<Value>("getblockchaininfo", &[]))
        {
            Ok(_) => return Ok(()),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(250));
            }
            Err(err) => return Err(CrossChainError::Rpc(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        ScriptBuf, Sequence, TxIn, Witness, absolute::LockTime, blockdata::transaction::Version,
    };

    #[test]
    fn witness_signature_accepts_sighash_default_shape() {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![],
        };
        let sig = [7u8; 64];
        tx.input[0].witness.push(sig);
        assert_eq!(witness_signature(&tx).unwrap(), sig);
    }

    #[test]
    fn witness_signature_strips_non_default_sighash_byte() {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![],
        };
        let mut sig = [9u8; 65];
        sig[64] = 1;
        tx.input[0].witness.push(sig);
        assert_eq!(witness_signature(&tx).unwrap(), [9u8; 64]);
    }

    #[test]
    fn taproot_active_accepts_flat_and_bip9_shapes() {
        assert!(taproot_active(
            &json!({"softforks": {"taproot": {"active": true}}})
        ));
        assert!(taproot_active(
            &json!({"softforks": {"taproot": {"bip9": {"status": "active"}}}})
        ));
        assert!(!taproot_active(
            &json!({"softforks": {"taproot": {"bip9": {"status": "started"}}}})
        ));
    }
}
