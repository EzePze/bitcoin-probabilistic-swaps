use std::path::PathBuf;

use ag_integration::{ArtifactProfile, ScenarioKind};
use ag_lightning::DEFAULT_LIGHTNING_ROUNDS;
use bitcoin::Network;
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "ag-cli", about = "Altruistic Gambling artifact runner")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    #[command(subcommand)]
    Demo(DemoCommand),
    #[command(subcommand)]
    Public(PublicCommand),
    #[command(subcommand)]
    Artifact(ArtifactCommand),
    #[command(subcommand)]
    Protocol(ProtocolCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum DemoCommand {
    Simulate(SimulateArgs),
    Regtest(RegtestArgs),
    Lightning(LightningDemoArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum PublicCommand {
    Prepare(PublicPrepareArgs),
    Execute(PublicExecuteArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactCommand {
    Info(ArtifactFileArg),
    Validate(ArtifactFileArg),
    Package(PaperPackageArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProtocolCommand {
    #[command(subcommand)]
    Dealer(ProtocolDealerCommand),
    #[command(subcommand)]
    Party(ProtocolPartyCommand),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProtocolDealerCommand {
    Init(ProtocolDealerInitArgs),
    Respond(ProtocolDealerRespondArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProtocolPartyCommand {
    Accept(ProtocolPartyAcceptArgs),
    Finalize(ProtocolPartyFinalizeArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SimulateArgs {
    #[arg(long, value_enum, default_value_t = ScenarioArg::Winning)]
    pub(crate) scenario: ScenarioArg,
    #[arg(long, default_value = "artifacts/simulated")]
    pub(crate) out_dir: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::GrothDetBp)]
    pub(crate) profile: ProfileArg,
    #[arg(
        long,
        default_value_t = 80,
        help = "Cut-and-choose security parameter; ignored by groth-det-bp"
    )]
    pub(crate) lambda_win: u16,
    #[arg(long, default_value_t = 500)]
    pub(crate) fee_sat: u64,
}

#[derive(Debug, Args)]
pub(crate) struct RegtestArgs {
    #[arg(long, value_enum, default_value_t = ScenarioArg::Winning)]
    pub(crate) scenario: ScenarioArg,
    #[arg(long, default_value = "artifacts/regtest")]
    pub(crate) out_dir: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::GrothDetBp)]
    pub(crate) profile: ProfileArg,
    #[arg(
        long,
        default_value_t = 80,
        help = "Cut-and-choose security parameter; ignored by groth-det-bp"
    )]
    pub(crate) lambda_win: u16,
    #[arg(long, default_value_t = 500)]
    pub(crate) fee_sat: u64,
    #[command(flatten)]
    pub(crate) rpc: RegtestRpcArgs,
    #[arg(long, default_value = "ag-faucet")]
    pub(crate) wallet_name: String,
    #[arg(long, default_value_t = 10)]
    pub(crate) tp_delta: u32,
    #[arg(long, default_value_t = 20)]
    pub(crate) td_delta: u32,
}

#[derive(Debug, Args)]
pub(crate) struct RegtestRpcArgs {
    #[arg(long, default_value = "http://127.0.0.1:18443")]
    pub(crate) rpc_url: String,
    #[arg(long, value_enum, default_value_t = RpcAuthModeArg::Userpass)]
    pub(crate) rpc_auth: RpcAuthModeArg,
    #[arg(long)]
    pub(crate) rpc_user: Option<String>,
    #[arg(long)]
    pub(crate) rpc_pass: Option<String>,
    #[arg(long)]
    pub(crate) rpc_cookie_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct PublicPrepareArgs {
    #[arg(long, value_enum, default_value_t = ScenarioArg::Winning)]
    pub(crate) scenario: ScenarioArg,
    #[arg(long, default_value = "artifacts/public")]
    pub(crate) out_dir: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::GrothDetBp)]
    pub(crate) profile: ProfileArg,
    #[arg(
        long,
        default_value_t = 80,
        help = "Cut-and-choose security parameter; ignored by groth-det-bp"
    )]
    pub(crate) lambda_win: u16,
    #[arg(long, default_value_t = 10_000)]
    pub(crate) ticket_value_sat: u64,
    #[arg(long, default_value_t = 50_000)]
    pub(crate) prize_value_sat: u64,
    #[arg(long, default_value_t = 500)]
    pub(crate) fee_sat: u64,
    #[arg(long, value_enum, default_value_t = NetworkArg::Testnet4)]
    pub(crate) network: NetworkArg,
    #[arg(long, default_value_t = 1)]
    pub(crate) tp_delta: u32,
    #[arg(long, default_value_t = 2)]
    pub(crate) td_delta: u32,
}

#[derive(Debug, Args)]
pub(crate) struct PublicExecuteArgs {
    #[arg(long)]
    pub(crate) plan: PathBuf,
    #[arg(long)]
    pub(crate) dealer_txid: String,
    #[arg(long)]
    pub(crate) dealer_vout: u32,
    #[arg(long)]
    pub(crate) party_txid: String,
    #[arg(long)]
    pub(crate) party_vout: u32,
    #[arg(long, default_value = "http://127.0.0.1:48332")]
    pub(crate) rpc_url: String,
    #[arg(long, value_enum, default_value_t = RpcAuthModeArg::Userpass)]
    pub(crate) rpc_auth: RpcAuthModeArg,
    #[arg(long)]
    pub(crate) rpc_user: Option<String>,
    #[arg(long)]
    pub(crate) rpc_pass: Option<String>,
    #[arg(long)]
    pub(crate) rpc_cookie_file: Option<PathBuf>,
    #[arg(long, default_value_t = 1)]
    pub(crate) confirmation_blocks: u32,
    #[arg(long, default_value_t = 15)]
    pub(crate) poll_interval_secs: u64,
}

#[derive(Debug, Args)]
pub(crate) struct LightningDemoArgs {
    #[arg(long, default_value = "artifacts/lightning")]
    pub(crate) out_dir: PathBuf,
    #[arg(long, value_enum, default_value_t = ProfileArg::GrothDetBp)]
    pub(crate) profile: ProfileArg,
    #[arg(
        long,
        default_value_t = 80,
        help = "Cut-and-choose security parameter; ignored by groth-det-bp"
    )]
    pub(crate) lambda_win: u16,
    #[arg(long, default_value_t = 500)]
    pub(crate) fee_sat: u64,
    #[command(flatten)]
    pub(crate) rpc: RegtestRpcArgs,
    #[arg(long, default_value = "ag-faucet")]
    pub(crate) wallet_name: String,
    #[arg(long, default_value_t = 29735)]
    pub(crate) dealer_port: u16,
    #[arg(long, default_value_t = 29736)]
    pub(crate) party_port: u16,
    #[arg(long, default_value_t = 2_500_000)]
    pub(crate) initial_node_funding_sat: u64,
    #[arg(long, default_value_t = 1_000_000)]
    pub(crate) channel_amount_sat: u64,
    #[arg(long, default_value_t = 500_000_000)]
    pub(crate) push_to_party_msat: u64,
    #[arg(long, default_value_t = 1)]
    pub(crate) funding_confirmation_blocks: u64,
    #[arg(long, default_value_t = 6)]
    pub(crate) channel_ready_blocks: u64,
    #[arg(long, default_value_t = 3600)]
    pub(crate) invoice_expiry_secs: u32,
    #[arg(long, default_value_t = false)]
    pub(crate) no_precompute_ticket_link_proofs: bool,
    #[arg(
        long,
        default_value_t = DEFAULT_LIGHTNING_ROUNDS,
        help = "Number of Lightning HTLC rounds to run over the single channel"
    )]
    pub(crate) lightning_rounds: usize,
    #[arg(
        long,
        default_value_t = DEFAULT_LIGHTNING_ROUNDS,
        help = "1-based round index that should use the winning guess"
    )]
    pub(crate) winning_round: usize,
}

#[derive(Debug, Args)]
pub(crate) struct PaperPackageArgs {
    #[arg(long)]
    pub(crate) winning_artifact: PathBuf,
    #[arg(long)]
    pub(crate) losing_artifact: PathBuf,
    #[arg(long, default_value = "artifacts/paper")]
    pub(crate) out_dir: PathBuf,
    #[arg(
        long,
        default_value_t = false,
        help = "Also copy full scenario JSON files containing protocol evidence and secrets"
    )]
    pub(crate) include_full_artifacts: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ArtifactFileArg {
    #[arg(long)]
    pub(crate) file: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ProtocolDealerInitArgs {
    #[arg(long, default_value = "artifacts/protocol/dealer")]
    pub(crate) out_dir: PathBuf,
    #[arg(
        long,
        default_value_t = 4,
        help = "Bit width for --target-value; integer input supports 1..=32"
    )]
    pub(crate) ell: u8,
    #[arg(long, default_value_t = 1, help = "Winning value encoded in ell bits")]
    pub(crate) target_value: u32,
    #[arg(long, default_value_t = 10_000)]
    pub(crate) ticket_value_sat: u64,
    #[arg(long, default_value_t = 50_000)]
    pub(crate) prize_value_sat: u64,
    #[arg(long, default_value_t = 500)]
    pub(crate) fee_sat: u64,
    #[arg(long, default_value_t = 100)]
    pub(crate) tp_height: u32,
    #[arg(long, default_value_t = 200)]
    pub(crate) td_height: u32,
}

#[derive(Debug, Args)]
pub(crate) struct ProtocolPartyAcceptArgs {
    #[arg(long)]
    pub(crate) offer: PathBuf,
    #[arg(
        long,
        help = "Guess value encoded using the offer's ell; supports ell<=32"
    )]
    pub(crate) guess_value: u32,
    #[arg(long, default_value = "artifacts/protocol/party")]
    pub(crate) out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ProtocolDealerRespondArgs {
    #[arg(long)]
    pub(crate) dealer_private: PathBuf,
    #[arg(long)]
    pub(crate) party_request: PathBuf,
    #[arg(long, default_value = "artifacts/protocol/dealer")]
    pub(crate) out_dir: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ProtocolPartyFinalizeArgs {
    #[arg(long)]
    pub(crate) party_private: PathBuf,
    #[arg(long)]
    pub(crate) dealer_response: PathBuf,
    #[arg(long)]
    pub(crate) claim_secret: PathBuf,
    #[arg(long, default_value = "artifacts/protocol/final")]
    pub(crate) out_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ScenarioArg {
    Winning,
    Losing,
    DealerNeverClaims,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum ProfileArg {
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

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum NetworkArg {
    Bitcoin,
    Testnet,
    Testnet4,
    Signet,
    Regtest,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum RpcAuthModeArg {
    None,
    Userpass,
    Cookiefile,
}

impl From<ScenarioArg> for ScenarioKind {
    fn from(value: ScenarioArg) -> Self {
        match value {
            ScenarioArg::Winning => Self::Winning,
            ScenarioArg::Losing => Self::Losing,
            ScenarioArg::DealerNeverClaims => Self::DealerNeverClaims,
        }
    }
}

impl From<NetworkArg> for Network {
    fn from(value: NetworkArg) -> Self {
        match value {
            NetworkArg::Bitcoin => Self::Bitcoin,
            NetworkArg::Testnet => Self::Testnet,
            NetworkArg::Testnet4 => Self::Testnet4,
            NetworkArg::Signet => Self::Signet,
            NetworkArg::Regtest => Self::Regtest,
        }
    }
}
