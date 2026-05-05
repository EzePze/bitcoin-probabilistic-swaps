use std::{fs, path::Path};

use ag_integration::{
    CommunicationReport, OnchainCostReport, ScenarioArtifacts, ScenarioKind, TransactionCostReport,
};
use bitcoin::Network;
use serde::Serialize;
use thiserror::Error;

fn write_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), ReportError> {
    fs::write(path, contents)?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), ReportError> {
    write_file(path, serde_json::to_vec_pretty(value)?)
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Serialize)]
struct CommunicationSummary<'a> {
    scenario: &'a str,
    dealer_to_party_bytes: u64,
    party_to_dealer_bytes: u64,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
struct OnchainSummary<'a> {
    scenario: &'a str,
    transaction_count: usize,
    total_fee_sat: u64,
    total_weight_wu: u64,
    total_vsize_vb: u64,
}

pub fn emit_scenario_artifacts(
    out_dir: &Path,
    scenario: ScenarioKind,
    artifacts: &ScenarioArtifacts,
) -> Result<(), ReportError> {
    fs::create_dir_all(out_dir)?;
    let label = scenario.label();
    let artifact_path = out_dir.join(format!("{label}-artifact.json"));
    let session_path = out_dir.join(format!("{label}-session.json"));
    let communication_md_path = out_dir.join(format!("{label}-communication.md"));
    let communication_csv_path = out_dir.join(format!("{label}-communication.csv"));
    let onchain_md_path = out_dir.join(format!("{label}-onchain-costs.md"));
    let onchain_csv_path = out_dir.join(format!("{label}-onchain-costs.csv"));
    write_json(&artifact_path, artifacts)?;
    write_json(&session_path, &artifacts.offchain.session)?;
    write_file(
        &communication_md_path,
        render_communication_markdown(scenario, &artifacts.communication),
    )?;
    write_file(
        &communication_csv_path,
        render_communication_csv(scenario, &artifacts.communication),
    )?;
    write_file(
        &onchain_md_path,
        render_onchain_markdown(scenario, &artifacts.onchain),
    )?;
    write_file(
        &onchain_csv_path,
        render_onchain_csv(scenario, &artifacts.onchain),
    )?;
    if let Some(chain) = &artifacts.chain
        && let Some(links) = render_explorer_links(scenario, chain.network, artifacts)
    {
        write_file(&out_dir.join(format!("{label}-explorer-links.md")), links)?;
    }
    println!(
        "{}",
        serde_json::json!({
            "scenario": label,
            "artifact_path": artifact_path,
            "session_path": session_path,
            "dealer_state": artifacts.offchain.session.dealer_state,
            "party_state": artifacts.offchain.session.party_state,
            "won": artifacts.offchain.won,
            "chain": artifacts.chain.is_some(),
        })
    );
    Ok(())
}

pub fn emit_public_plan(
    out_dir: &Path,
    plan: &ag_integration::PublicFundingPlan,
) -> Result<(), ReportError> {
    fs::create_dir_all(out_dir)?;
    let plan_path = out_dir.join(format!("{}-public-plan.json", plan.scenario.label()));
    write_json(&plan_path, plan)?;
    println!(
        "{}",
        serde_json::json!({
            "scenario": plan.scenario.label(),
            "plan_path": plan_path,
            "network": plan.network,
            "dealer_address": plan.dealer_address,
            "party_address": plan.party_address,
            "tp_delta": plan.tp_delta,
            "td_delta": plan.td_delta,
        })
    );
    Ok(())
}

pub fn package_paper_artifacts(
    out_dir: &Path,
    winning: &ScenarioArtifacts,
    losing: &ScenarioArtifacts,
    include_full_artifacts: bool,
) -> Result<(), ReportError> {
    fs::create_dir_all(out_dir)?;
    let communication_json = out_dir.join("communication.json");
    let communication_md = out_dir.join("communication.md");
    let communication_csv = out_dir.join("communication.csv");
    let onchain_json = out_dir.join("onchain-costs.json");
    let onchain_md = out_dir.join("onchain-costs.md");
    let onchain_csv = out_dir.join("onchain-costs.csv");

    let communication = vec![
        CommunicationSummary {
            scenario: ScenarioKind::Winning.label(),
            dealer_to_party_bytes: winning.communication.dealer_to_party_bytes,
            party_to_dealer_bytes: winning.communication.party_to_dealer_bytes,
            total_bytes: winning.communication.total_bytes,
        },
        CommunicationSummary {
            scenario: ScenarioKind::Losing.label(),
            dealer_to_party_bytes: losing.communication.dealer_to_party_bytes,
            party_to_dealer_bytes: losing.communication.party_to_dealer_bytes,
            total_bytes: losing.communication.total_bytes,
        },
    ];
    let onchain = vec![
        OnchainSummary {
            scenario: ScenarioKind::Winning.label(),
            transaction_count: winning.onchain.transaction_count,
            total_fee_sat: winning.onchain.total_fee_sat,
            total_weight_wu: winning.onchain.total_weight_wu,
            total_vsize_vb: winning.onchain.total_vsize_vb,
        },
        OnchainSummary {
            scenario: ScenarioKind::Losing.label(),
            transaction_count: losing.onchain.transaction_count,
            total_fee_sat: losing.onchain.total_fee_sat,
            total_weight_wu: losing.onchain.total_weight_wu,
            total_vsize_vb: losing.onchain.total_vsize_vb,
        },
    ];

    write_json(&communication_json, &communication)?;
    write_file(
        &communication_md,
        render_combined_communication_markdown(winning, losing),
    )?;
    write_file(
        &communication_csv,
        render_combined_communication_csv(winning, losing),
    )?;
    write_json(&onchain_json, &onchain)?;
    write_file(
        &onchain_md,
        render_combined_onchain_markdown(winning, losing),
    )?;
    write_file(&onchain_csv, render_combined_onchain_csv(winning, losing))?;
    if include_full_artifacts {
        write_json(&out_dir.join("testnet-winning.json"), winning)?;
        write_json(&out_dir.join("testnet-losing.json"), losing)?;
    }

    if let Some(links) = render_combined_explorer_links(winning, losing) {
        write_file(&out_dir.join("explorer-links.md"), links)?;
    }

    Ok(())
}

fn render_communication_markdown(scenario: ScenarioKind, report: &CommunicationReport) -> String {
    let mut out = format!(
        "# {label} Communication\n\
         \n\
         - Dealer to party bytes: `{d2p}`\n\
         - Party to dealer bytes: `{p2d}`\n\
         - Total bytes: `{total}`\n\
         \n\
         | Step | Message type | Flow | Payload bytes | Wire bytes |\n\
         | --- | --- | --- | ---: | ---: |\n",
        label = scenario.label(),
        d2p = report.dealer_to_party_bytes,
        p2d = report.party_to_dealer_bytes,
        total = report.total_bytes,
    );
    for message in &report.messages {
        out.push_str(&format!(
            "| {} | {} | {:?} | {} | {} |\n",
            message.step,
            message.message_type,
            message.flow,
            message.payload_bytes,
            message.wire_bytes,
        ));
    }
    out
}

fn render_communication_csv(scenario: ScenarioKind, report: &CommunicationReport) -> String {
    let mut out = String::from("scenario,step,message_type,flow,payload_bytes,wire_bytes\n");
    for message in &report.messages {
        out.push_str(&format!(
            "{},{},{},{:?},{},{}\n",
            scenario.label(),
            message.step,
            message.message_type,
            message.flow,
            message.payload_bytes,
            message.wire_bytes,
        ));
    }
    out
}

fn render_onchain_markdown(scenario: ScenarioKind, report: &OnchainCostReport) -> String {
    let mut out = format!(
        "# {label} On-Chain Cost\n\
         \n\
         - Transaction count: `{count}`\n\
         - Total fee (sat): `{fee}`\n\
         - Total weight (wu): `{weight}`\n\
         - Total vsize (vB): `{vsize}`\n\
         \n\
         | Label | Txid | Fee (sat) | Weight (wu) | Vsize (vB) | Witness bytes |\n\
         | --- | --- | ---: | ---: | ---: | ---: |\n",
        label = scenario.label(),
        count = report.transaction_count,
        fee = report.total_fee_sat,
        weight = report.total_weight_wu,
        vsize = report.total_vsize_vb,
    );
    for tx in &report.transactions {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            tx.label, tx.txid, tx.fee_sat, tx.weight_wu, tx.vsize_vb, tx.witness_size_bytes,
        ));
    }
    out
}

fn render_onchain_csv(scenario: ScenarioKind, report: &OnchainCostReport) -> String {
    let mut out = String::from(
        "scenario,label,txid,input_value_sat,output_value_sat,fee_sat,total_size_bytes,witness_size_bytes,weight_wu,vsize_vb\n",
    );
    for tx in &report.transactions {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            scenario.label(),
            tx.label,
            tx.txid,
            tx.input_value_sat,
            tx.output_value_sat,
            tx.fee_sat,
            tx.total_size_bytes,
            tx.witness_size_bytes,
            tx.weight_wu,
            tx.vsize_vb,
        ));
    }
    out
}

fn render_combined_communication_markdown(
    winning: &ScenarioArtifacts,
    losing: &ScenarioArtifacts,
) -> String {
    let w = &winning.communication;
    let l = &losing.communication;
    format!(
        "# Off-Chain Communication\n\
         \n\
         | Scenario | Dealer to party bytes | Party to dealer bytes | Total bytes |\n\
         | --- | ---: | ---: | ---: |\n\
         | winning | {} | {} | {} |\n\
         | losing | {} | {} | {} |\n",
        w.dealer_to_party_bytes,
        w.party_to_dealer_bytes,
        w.total_bytes,
        l.dealer_to_party_bytes,
        l.party_to_dealer_bytes,
        l.total_bytes,
    )
}

fn render_combined_communication_csv(
    winning: &ScenarioArtifacts,
    losing: &ScenarioArtifacts,
) -> String {
    let w = &winning.communication;
    let l = &losing.communication;
    format!(
        "scenario,dealer_to_party_bytes,party_to_dealer_bytes,total_bytes\n\
         winning,{},{},{}\n\
         losing,{},{},{}\n",
        w.dealer_to_party_bytes,
        w.party_to_dealer_bytes,
        w.total_bytes,
        l.dealer_to_party_bytes,
        l.party_to_dealer_bytes,
        l.total_bytes,
    )
}

fn render_combined_onchain_markdown(
    winning: &ScenarioArtifacts,
    losing: &ScenarioArtifacts,
) -> String {
    let w = &winning.onchain;
    let l = &losing.onchain;
    format!(
        "# On-Chain Cost\n\
         \n\
         | Scenario | Protocol tx count | Total fee (sat) | Total weight (wu) | Total vsize (vB) |\n\
         | --- | ---: | ---: | ---: | ---: |\n\
         | winning | {} | {} | {} | {} |\n\
         | losing | {} | {} | {} | {} |\n\
         \n\
         ## Winning Transactions\n\n{}\n\n## Losing Transactions\n\n{}\n",
        w.transaction_count,
        w.total_fee_sat,
        w.total_weight_wu,
        w.total_vsize_vb,
        l.transaction_count,
        l.total_fee_sat,
        l.total_weight_wu,
        l.total_vsize_vb,
        render_transaction_table(&w.transactions),
        render_transaction_table(&l.transactions),
    )
}

fn render_combined_onchain_csv(winning: &ScenarioArtifacts, losing: &ScenarioArtifacts) -> String {
    let mut out = String::from(
        "scenario,label,txid,input_value_sat,output_value_sat,fee_sat,total_size_bytes,witness_size_bytes,weight_wu,vsize_vb\n",
    );
    append_transaction_rows(&mut out, "winning", &winning.onchain.transactions);
    append_transaction_rows(&mut out, "losing", &losing.onchain.transactions);
    out
}

fn render_transaction_table(transactions: &[TransactionCostReport]) -> String {
    let mut out = String::from(
        "| Label | Txid | Fee (sat) | Weight (wu) | Vsize (vB) | Witness bytes |\n\
         | --- | --- | ---: | ---: | ---: | ---: |\n",
    );
    for tx in transactions {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            tx.label, tx.txid, tx.fee_sat, tx.weight_wu, tx.vsize_vb, tx.witness_size_bytes,
        ));
    }
    out
}

fn append_transaction_rows(
    out: &mut String,
    scenario: &str,
    transactions: &[TransactionCostReport],
) {
    for tx in transactions {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            scenario,
            tx.label,
            tx.txid,
            tx.input_value_sat,
            tx.output_value_sat,
            tx.fee_sat,
            tx.total_size_bytes,
            tx.witness_size_bytes,
            tx.weight_wu,
            tx.vsize_vb,
        ));
    }
}

fn render_combined_explorer_links(
    winning: &ScenarioArtifacts,
    losing: &ScenarioArtifacts,
) -> Option<String> {
    let winning_links = render_explorer_links(
        ScenarioKind::Winning,
        winning.chain.as_ref()?.network,
        winning,
    )?;
    let losing_links =
        render_explorer_links(ScenarioKind::Losing, losing.chain.as_ref()?.network, losing)?;
    Some(format!(
        "# Explorer Links\n\n{}\n\n{}",
        winning_links, losing_links
    ))
}

fn render_explorer_links(
    scenario: ScenarioKind,
    network: Network,
    artifacts: &ScenarioArtifacts,
) -> Option<String> {
    let base = explorer_base(network)?;
    let chain = artifacts.chain.as_ref()?;
    let mut out = format!("## {}\n\n", scenario.label());
    out.push_str(&format!(
        "- `txD`: [{}]({}/tx/{})\n",
        chain.tx_d, base, chain.tx_d
    ));
    out.push_str(&format!(
        "- `txP`: [{}]({}/tx/{})\n",
        chain.tx_p, base, chain.tx_p
    ));
    if let Some(txid) = chain.tx_pd {
        out.push_str(&format!("- `txPD`: [{}]({}/tx/{})\n", txid, base, txid));
    }
    if let Some(txid) = chain.tx_dp {
        out.push_str(&format!("- `txDP`: [{}]({}/tx/{})\n", txid, base, txid));
    }
    if let Some(txid) = chain.tx_refund_p {
        out.push_str(&format!("- `txrfndP`: [{}]({}/tx/{})\n", txid, base, txid));
    }
    if let Some(txid) = chain.tx_refund_d {
        out.push_str(&format!("- `txrfndD`: [{}]({}/tx/{})\n", txid, base, txid));
    }
    Some(out)
}

fn explorer_base(network: Network) -> Option<&'static str> {
    match network {
        Network::Bitcoin => Some("https://mempool.space"),
        Network::Testnet => Some("https://mempool.space/testnet"),
        Network::Testnet4 => Some("https://mempool.space/testnet4"),
        Network::Signet => Some("https://mempool.space/signet"),
        Network::Regtest => None,
    }
}
