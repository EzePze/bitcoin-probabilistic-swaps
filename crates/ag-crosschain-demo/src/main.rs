use std::{path::PathBuf, time::Duration};

use ag_chain::RpcAuthConfig;
use ag_crosschain_demo::{
    ChainNetwork, ChainRpcConfig, CrossChainDemoConfig, DemoMode, LitecoinExternalFunding,
    RWinDemoProfile, funding_addresses, run_crosschain_demo,
    run_crosschain_public_testnet_with_litecoin_funding, run_litecoin_taproot_adaptor_smoke,
    wait_for_rpc, write_summary,
};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(author, version, about = "Bitcoin-Litecoin regtest cross-chain demo")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Run(RunArgs),
    RunPublicWithLtcUtxo(RunPublicWithLtcUtxoArgs),
    SmokeLitecoin(ChainArgs),
    FundingAddresses(FundingAddressArgs),
    WaitRpc(ChainArgs),
}

#[derive(Parser, Debug)]
struct RunArgs {
    #[arg(long, value_enum, default_value_t = NetworkPairArg::Regtest)]
    network: NetworkPairArg,
    #[arg(long, value_enum, default_value_t = ModeArg::Winning)]
    mode: ModeArg,
    #[arg(long, value_enum, default_value_t = ProfileArg::CutAndChooseBatched)]
    profile: ProfileArg,
    #[arg(long, default_value_t = 8)]
    ell: u8,
    #[arg(long, default_value_t = 80)]
    lambda_win: u16,
    #[arg(long, default_value_t = 150_000)]
    reward_sat: u64,
    #[arg(long, default_value_t = 25_000)]
    payment_litoshi: u64,
    #[arg(long, default_value_t = 500)]
    fee_sat: u64,
    #[arg(long, default_value_t = 20)]
    ltc_refund_delta: u32,
    #[arg(long, default_value_t = 50)]
    btc_refund_delta: u32,
    #[command(flatten)]
    btc: BitcoinArgs,
    #[command(flatten)]
    ltc: LitecoinArgs,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct BitcoinArgs {
    #[arg(long)]
    btc_rpc_url: Option<String>,
    #[arg(long, default_value = "user")]
    btc_rpc_user: String,
    #[arg(long, default_value = "pass")]
    btc_rpc_pass: String,
    #[arg(long)]
    btc_wallet: Option<String>,
    #[arg(long)]
    btc_bootstrap_blocks: Option<u64>,
    #[arg(long)]
    btc_confirmations: Option<u64>,
    #[arg(long, default_value_t = 1800)]
    btc_confirmation_timeout_secs: u64,
}

#[derive(Parser, Debug)]
struct LitecoinArgs {
    #[arg(long)]
    ltc_rpc_url: Option<String>,
    #[arg(long, default_value = "user")]
    ltc_rpc_user: String,
    #[arg(long, default_value = "pass")]
    ltc_rpc_pass: String,
    #[arg(long)]
    ltc_wallet: Option<String>,
    #[arg(long)]
    ltc_bootstrap_blocks: Option<u64>,
    #[arg(long)]
    ltc_confirmations: Option<u64>,
    #[arg(long, default_value_t = 1800)]
    ltc_confirmation_timeout_secs: u64,
}

#[derive(Parser, Debug)]
struct ChainArgs {
    #[arg(long, value_enum, default_value_t = ChainArg::LitecoinRegtest)]
    network: ChainArg,
    #[arg(long, default_value = "http://127.0.0.1:19444")]
    rpc_url: String,
    #[arg(long, default_value = "user")]
    rpc_user: String,
    #[arg(long, default_value = "pass")]
    rpc_pass: String,
    #[arg(long, default_value = "ag-crosschain-ltc")]
    wallet: String,
    #[arg(long, default_value_t = 101)]
    bootstrap_blocks: u64,
    #[arg(long, default_value_t = 1)]
    confirmations: u64,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct FundingAddressArgs {
    #[arg(long, value_enum, default_value_t = NetworkPairArg::PublicTestnet)]
    network: NetworkPairArg,
    #[command(flatten)]
    btc: BitcoinArgs,
    #[command(flatten)]
    ltc: LitecoinArgs,
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct RunPublicWithLtcUtxoArgs {
    #[command(flatten)]
    run: RunArgs,
    #[arg(long, default_value = "https://litecoin-testnet.gateway.tatum.io/")]
    ltc_public_rpc_url: String,
    #[arg(long)]
    ltc_funding_txid: String,
    #[arg(long, default_value_t = 0)]
    ltc_funding_vout: u32,
    #[arg(long)]
    ltc_funding_wif: String,
    #[arg(long, default_value_t = 1000)]
    ltc_funding_fee_litoshi: u64,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum NetworkPairArg {
    Regtest,
    PublicTestnet,
}

impl NetworkPairArg {
    fn bitcoin_config(self) -> ChainRpcConfig {
        match self {
            Self::Regtest => ChainRpcConfig::bitcoin_regtest(),
            Self::PublicTestnet => ChainRpcConfig::bitcoin_testnet4(),
        }
    }

    fn litecoin_config(self) -> ChainRpcConfig {
        match self {
            Self::Regtest => ChainRpcConfig::litecoin_regtest(),
            Self::PublicTestnet => ChainRpcConfig::litecoin_testnet(),
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ChainArg {
    BitcoinRegtest,
    BitcoinTestnet4,
    LitecoinRegtest,
    LitecoinTestnet,
}

impl From<ChainArg> for ChainNetwork {
    fn from(value: ChainArg) -> Self {
        match value {
            ChainArg::BitcoinRegtest => Self::BitcoinRegtest,
            ChainArg::BitcoinTestnet4 => Self::BitcoinTestnet4,
            ChainArg::LitecoinRegtest => Self::LitecoinRegtest,
            ChainArg::LitecoinTestnet => Self::LitecoinTestnet,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Winning,
    Losing,
    DealerAbort,
}

impl From<ModeArg> for DemoMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Winning => Self::Winning,
            ModeArg::Losing => Self::Losing,
            ModeArg::DealerAbort => Self::DealerAbort,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProfileArg {
    GrothDetBp,
    CutAndChoose,
    CutAndChooseBatched,
}

impl From<ProfileArg> for RWinDemoProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::GrothDetBp => Self::GrothDetBp,
            ProfileArg::CutAndChoose => Self::CutAndChoose,
            ProfileArg::CutAndChooseBatched => Self::CutAndChooseBatched,
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => {
            let mut config = CrossChainDemoConfig::default_for_mode(args.mode.into());
            config.profile = args.profile.into();
            config.ell = args.ell;
            config.lambda_win = args.lambda_win;
            config.reward_value_sat = args.reward_sat;
            config.payment_value_litoshi = args.payment_litoshi;
            config.fee_sat = args.fee_sat;
            config.ltc_refund_delta = args.ltc_refund_delta;
            config.btc_refund_delta = args.btc_refund_delta;
            config.bitcoin = bitcoin_config(args.network, args.btc);
            config.litecoin = litecoin_config(args.network, args.ltc);
            let summary = run_crosschain_demo(config)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if let Some(path) = args.out {
                write_summary(path, &summary)?;
            }
        }
        Command::RunPublicWithLtcUtxo(args) => {
            let out = args.run.out.clone();
            let mut config = run_config(args.run);
            config.bitcoin.network = ChainNetwork::BitcoinTestnet4;
            config.litecoin.network = ChainNetwork::LitecoinTestnet;
            let summary = run_crosschain_public_testnet_with_litecoin_funding(
                config,
                LitecoinExternalFunding {
                    rpc_url: args.ltc_public_rpc_url,
                    funding_txid: args.ltc_funding_txid,
                    funding_vout: args.ltc_funding_vout,
                    funding_wif: args.ltc_funding_wif,
                    funding_fee_litoshi: args.ltc_funding_fee_litoshi,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if let Some(path) = out {
                write_summary(path, &summary)?;
            }
        }
        Command::SmokeLitecoin(args) => {
            let out = args.out.clone();
            let summary = run_litecoin_taproot_adaptor_smoke(chain_config(args))?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if let Some(path) = out {
                write_summary(path, &summary)?;
            }
        }
        Command::FundingAddresses(args) => {
            let out = args.out.clone();
            let summary = funding_addresses(
                bitcoin_config(args.network, args.btc),
                litecoin_config(args.network, args.ltc),
            )?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(path, serde_json::to_vec_pretty(&summary)?)?;
            }
        }
        Command::WaitRpc(args) => {
            wait_for_rpc(&chain_config(args), Duration::from_secs(30))?;
        }
    }
    Ok(())
}

fn run_config(args: RunArgs) -> CrossChainDemoConfig {
    let mut config = CrossChainDemoConfig::default_for_mode(args.mode.into());
    config.profile = args.profile.into();
    config.ell = args.ell;
    config.lambda_win = args.lambda_win;
    config.reward_value_sat = args.reward_sat;
    config.payment_value_litoshi = args.payment_litoshi;
    config.fee_sat = args.fee_sat;
    config.ltc_refund_delta = args.ltc_refund_delta;
    config.btc_refund_delta = args.btc_refund_delta;
    config.bitcoin = bitcoin_config(args.network, args.btc);
    config.litecoin = litecoin_config(args.network, args.ltc);
    config
}

fn bitcoin_config(network: NetworkPairArg, args: BitcoinArgs) -> ChainRpcConfig {
    let mut config = network.bitcoin_config();
    if let Some(rpc_url) = args.btc_rpc_url {
        config.rpc_url = rpc_url;
    }
    config.rpc_auth = RpcAuthConfig::user_pass(args.btc_rpc_user, args.btc_rpc_pass);
    if let Some(wallet) = args.btc_wallet {
        config.wallet_name = wallet;
    }
    if let Some(blocks) = args.btc_bootstrap_blocks {
        config.bootstrap_blocks = blocks;
    }
    if let Some(confirmations) = args.btc_confirmations {
        config.confirmation_blocks = confirmations;
    }
    config.confirmation_timeout_secs = args.btc_confirmation_timeout_secs;
    config
}

fn litecoin_config(network: NetworkPairArg, args: LitecoinArgs) -> ChainRpcConfig {
    let mut config = network.litecoin_config();
    if let Some(rpc_url) = args.ltc_rpc_url {
        config.rpc_url = rpc_url;
    }
    config.rpc_auth = RpcAuthConfig::user_pass(args.ltc_rpc_user, args.ltc_rpc_pass);
    if let Some(wallet) = args.ltc_wallet {
        config.wallet_name = wallet;
    }
    if let Some(blocks) = args.ltc_bootstrap_blocks {
        config.bootstrap_blocks = blocks;
    }
    if let Some(confirmations) = args.ltc_confirmations {
        config.confirmation_blocks = confirmations;
    }
    config.confirmation_timeout_secs = args.ltc_confirmation_timeout_secs;
    config
}

fn chain_config(args: ChainArgs) -> ChainRpcConfig {
    let network = ChainNetwork::from(args.network);
    ChainRpcConfig {
        name: network.chain_name().into(),
        network,
        rpc_url: args.rpc_url,
        rpc_auth: RpcAuthConfig::user_pass(args.rpc_user, args.rpc_pass),
        wallet_name: args.wallet,
        bootstrap_blocks: args.bootstrap_blocks,
        confirmation_blocks: args.confirmations,
        confirmation_timeout_secs: 30 * 60,
    }
}
