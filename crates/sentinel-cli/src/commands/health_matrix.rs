//! One-shot fleet scorecards using the manifest's existing scan settings.
//!
//! Exit codes follow the rest of the CLI: 0 ok, 1 warn, 2 critical/archived
//! (also used for `--fail-on-regression`, as in `diff` and `scan`), 10 for
//! invalid manifest/baseline/output, and 11 for an RPC failure, which takes
//! precedence over a regression.
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::args::HealthMatrixArgs;
use crate::config::load_manifest;
use sentinel_core::adapters::SorobanRpcClient;
use sentinel_core::domain::RiskLevel;
use sentinel_core::usecases::{ScanContractUseCase, TTLReport};

/// TTL contributes 60 points, maximum entry-size headroom 20, and persistent
/// key-count headroom 20. Budgets are explicit operator scoring targets.
pub fn health_score(report: &TTLReport, warning: u32, entry_budget: u32, byte_budget: u64) -> u8 {
    let remaining = report
        .entries
        .iter()
        .map(|entry| entry.remaining_ledgers)
        .min()
        .unwrap_or(0)
        .max(0) as f64;
    let largest = report
        .entries
        .iter()
        .map(|entry| entry.byte_size)
        .max()
        .unwrap_or(0) as f64;
    let persistent = report
        .entries
        .iter()
        .filter(|entry| entry.durability == sentinel_core::domain::Durability::Persistent)
        .count();
    let ttl = (remaining / f64::from(warning.max(1))).min(1.0);
    let storage = (1.0 - largest / byte_budget.max(1) as f64).clamp(0.0, 1.0);
    let count = (1.0 - persistent as f64 / f64::from(entry_budget.max(1))).clamp(0.0, 1.0);
    let score = (60.0 * ttl + 20.0 * storage + 20.0 * count).round() as u8;
    score.min(match report.overall_status {
        RiskLevel::Ok => 100,
        RiskLevel::Warn => 70,
        RiskLevel::Critical => 40,
        RiskLevel::Archived => 0,
    })
}

/// One contract's scorecard row; also the per-contract shape of the JSON
/// report, so a `--format json` report can be fed back as `--baseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContractRow {
    contract: String,
    #[serde(default)]
    contract_id: String,
    health_score: Option<u8>,
    entries: Option<usize>,
    closest_cliff_days: Option<f64>,
    #[serde(default = "na")]
    daily_rent_est: String,
    #[serde(default)]
    status: String,
    /// Score change versus the baseline; absent without a baseline match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delta: Option<i32>,
}

fn na() -> String {
    "n/a".into()
}

impl ContractRow {
    /// Stable identity for baseline matching: contract id, else the label.
    fn key(&self) -> &str {
        if self.contract_id.is_empty() {
            &self.contract
        } else {
            &self.contract_id
        }
    }
}

/// Baseline comparison summary included in reports when `--baseline` is used.
/// Contract lists hold contract ids (labels when an id is unknown).
#[derive(Debug, Serialize)]
struct BaselineSummary {
    fleet_score: Option<f64>,
    fleet_delta: Option<f64>,
    new_contracts: Vec<String>,
    removed_contracts: Vec<String>,
    /// Contracts whose score dropped, plus removed contracts.
    regressions: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HealthReport {
    contracts: Vec<ContractRow>,
    #[serde(default)]
    fleet_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baseline: Option<BaselineSummary>,
}

// BaselineSummary is output-only; accept and ignore it when a report that
// itself used a baseline is fed back in.
impl<'de> Deserialize<'de> for BaselineSummary {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        serde_json::Value::deserialize(deserializer)?;
        Ok(BaselineSummary {
            fleet_score: None,
            fleet_delta: None,
            new_contracts: Vec::new(),
            removed_contracts: Vec::new(),
            regressions: Vec::new(),
        })
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Mean score over contracts that could be scored.
fn fleet_score(rows: &[ContractRow]) -> Option<f64> {
    let scores: Vec<f64> = rows
        .iter()
        .filter_map(|row| row.health_score.map(f64::from))
        .collect();
    if scores.is_empty() {
        None
    } else {
        Some(round2(scores.iter().sum::<f64>() / scores.len() as f64))
    }
}

/// Annotate `rows` with per-contract deltas and build the summary. Computed
/// over every scanned contract, before any `--min-score` display filter.
fn compare_baseline(rows: &mut [ContractRow], baseline: &HealthReport) -> BaselineSummary {
    let prior: HashMap<&str, &ContractRow> = baseline
        .contracts
        .iter()
        .map(|row| (row.key(), row))
        .collect();
    let mut new_contracts = Vec::new();
    let mut regressions = Vec::new();
    for row in rows.iter_mut() {
        match prior.get(row.key()) {
            Some(old) => {
                if let (Some(now), Some(then)) = (row.health_score, old.health_score) {
                    let delta = i32::from(now) - i32::from(then);
                    row.delta = Some(delta);
                    if delta < 0 {
                        regressions.push(row.key().to_string());
                    }
                }
            }
            None => new_contracts.push(row.key().to_string()),
        }
    }
    let current: std::collections::HashSet<&str> = rows.iter().map(|row| row.key()).collect();
    let removed_contracts: Vec<String> = baseline
        .contracts
        .iter()
        .filter(|row| !current.contains(row.key()))
        .map(|row| row.key().to_string())
        .collect();
    regressions.extend(removed_contracts.iter().cloned());
    let baseline_fleet = baseline
        .fleet_score
        .or_else(|| fleet_score(&baseline.contracts));
    let fleet_delta = match (fleet_score(rows), baseline_fleet) {
        (Some(now), Some(then)) => Some(round2(now - then)),
        _ => None,
    };
    BaselineSummary {
        fleet_score: baseline_fleet,
        fleet_delta,
        new_contracts,
        removed_contracts,
        regressions,
    }
}

fn delta_cell(row: &ContractRow, summary: &BaselineSummary) -> String {
    match row.delta {
        Some(delta) => format!("{delta:+}"),
        None if summary.new_contracts.iter().any(|key| key == row.key()) => "new".into(),
        None => "n/a".into(),
    }
}

fn summary_lines(report: &HealthReport) -> Vec<String> {
    let Some(summary) = &report.baseline else {
        return Vec::new();
    };
    let fmt = |value: Option<f64>| value.map(|v| format!("{v:.2}")).unwrap_or_else(na);
    let signed = summary
        .fleet_delta
        .map(|v| format!("{v:+.2}"))
        .unwrap_or_else(na);
    let list = |items: &[String]| {
        if items.is_empty() {
            "none".to_string()
        } else {
            items.join(", ")
        }
    };
    vec![
        format!(
            "Fleet score: {} (baseline {}, delta {signed})",
            fmt(report.fleet_score),
            fmt(summary.fleet_score)
        ),
        format!("New contracts: {}", list(&summary.new_contracts)),
        format!("Removed contracts: {}", list(&summary.removed_contracts)),
    ]
}

fn render_text(report: &HealthReport) -> String {
    let mut table = comfy_table::Table::new();
    let mut header = vec![
        "Contract",
        "Health Score",
        "Entries",
        "Closest Cliff",
        "Daily Rent Est",
        "Status",
    ];
    if report.baseline.is_some() {
        header.push("Delta");
    }
    table.set_header(header);
    for row in &report.contracts {
        let mut cells = vec![
            row.contract.escape_default().to_string(),
            row.health_score.map(|s| s.to_string()).unwrap_or_else(na),
            row.entries.map(|n| n.to_string()).unwrap_or_else(na),
            row.closest_cliff_days
                .map(|days| format!("{days:.2} days"))
                .unwrap_or_else(na),
            row.daily_rent_est.clone(),
            row.status.clone(),
        ];
        if let Some(summary) = &report.baseline {
            cells.push(delta_cell(row, summary));
        }
        table.add_row(cells);
    }
    let mut out = table.to_string();
    for line in summary_lines(report) {
        out.push('\n');
        out.push_str(&line);
    }
    out
}

fn render_markdown(report: &HealthReport) -> String {
    let escape = |text: &str| text.replace('|', "\\|").replace(['\n', '\r'], " ");
    let mut header =
        "| Contract | Health Score | Entries | Closest Cliff | Daily Rent Est | Status |"
            .to_string();
    let mut separator = "| --- | ---: | ---: | ---: | --- | --- |".to_string();
    if report.baseline.is_some() {
        header.push_str(" Delta |");
        separator.push_str(" ---: |");
    }
    let mut out = format!("{header}\n{separator}");
    for row in &report.contracts {
        let mut line = format!(
            "\n| {} | {} | {} | {} | {} | {} |",
            escape(&row.contract),
            row.health_score.map(|s| s.to_string()).unwrap_or_else(na),
            row.entries.map(|n| n.to_string()).unwrap_or_else(na),
            row.closest_cliff_days
                .map(|days| format!("{days:.2} days"))
                .unwrap_or_else(na),
            escape(&row.daily_rent_est),
            escape(&row.status),
        );
        if let Some(summary) = &report.baseline {
            line.push_str(&format!(" {} |", delta_cell(row, summary)));
        }
        out.push_str(&line);
    }
    for line in summary_lines(report) {
        out.push_str("\n\n");
        out.push_str(&escape(&line));
    }
    out
}

fn render_csv(report: &HealthReport) -> Result<String, String> {
    // RFC 4180: CRLF record terminators and quoting of special fields.
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(Vec::new());
    let mut header = vec![
        "contract",
        "contract_id",
        "health_score",
        "entries",
        "closest_cliff_days",
        "daily_rent_est",
        "status",
    ];
    if report.baseline.is_some() {
        header.push("delta");
    }
    writer
        .write_record(&header)
        .map_err(|e| format!("failed to write CSV: {e}"))?;
    for row in &report.contracts {
        let mut cells = vec![
            row.contract.clone(),
            row.contract_id.clone(),
            row.health_score.map(|s| s.to_string()).unwrap_or_default(),
            row.entries.map(|n| n.to_string()).unwrap_or_default(),
            row.closest_cliff_days
                .map(|days| format!("{days:.2}"))
                .unwrap_or_default(),
            row.daily_rent_est.clone(),
            row.status.clone(),
        ];
        if report.baseline.is_some() {
            cells.push(row.delta.map(|d| format!("{d:+}")).unwrap_or_default());
        }
        writer
            .write_record(&cells)
            .map_err(|e| format!("failed to write CSV: {e}"))?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|e| format!("failed to write CSV: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("CSV output was not UTF-8: {e}"))
}

pub async fn run_health_matrix(args: HealthMatrixArgs) -> i32 {
    let baseline = match &args.baseline {
        Some(path) => {
            let loaded = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read baseline '{}': {e}", path.display()))
                .and_then(|text| {
                    serde_json::from_str::<HealthReport>(&text)
                        .map_err(|e| format!("invalid baseline '{}': {e}", path.display()))
                });
            match loaded {
                Ok(report) => Some(report),
                Err(message) => {
                    eprintln!("Error: {message}");
                    return 10;
                }
            }
        }
        None => None,
    };
    let rpc = std::env::var("SOROBAN_RPC_URL").ok();
    let fleet = match load_manifest(&args.manifest, rpc.as_deref()) {
        Ok(fleet) => fleet,
        Err(_) => {
            eprintln!("Error: invalid fleet manifest");
            return 10;
        }
    };
    let scan = ScanContractUseCase::new(SorobanRpcClient::new(fleet.rpc_url));
    let mut rows: Vec<ContractRow> = Vec::new();
    let mut exit = 0;
    for contract in fleet.contracts {
        let contract_id = contract.request.contract_id_strkey.clone();
        let label = contract.name.clone().unwrap_or_else(|| contract_id.clone());
        let warning = contract.request.threshold_config.warning_ledgers;
        match scan.execute(contract.request).await {
            Ok(report) => {
                let score = health_score(
                    &report,
                    warning,
                    args.entry_budget,
                    args.storage_budget_bytes,
                );
                exit = exit.max(match report.overall_status {
                    RiskLevel::Ok => 0,
                    RiskLevel::Warn => 1,
                    _ => 2,
                });
                let cliff = report
                    .entries
                    .iter()
                    .map(|entry| entry.remaining_days)
                    .reduce(f64::min)
                    .unwrap_or(0.0);
                let rent = match (args.rent_fee_per_kib, args.rent_denominator) {
                    (Some(rate), Some(denominator)) => {
                        // Planning estimate at the scan's observed ledger velocity.
                        let ledgers = (86400.0 / report.ledger_velocity_seconds).ceil() as u128;
                        let bytes: u128 = report
                            .entries
                            .iter()
                            .map(|entry| entry.byte_size as u128)
                            .sum();
                        let numerator = bytes
                            .checked_mul(u128::from(rate))
                            .and_then(|value| value.checked_mul(ledgers));
                        numerator
                            .map(|value| {
                                format!(
                                    "{} stroops",
                                    value.div_ceil(1024 * u128::from(denominator))
                                )
                            })
                            .unwrap_or_else(|| "overflow".into())
                    }
                    _ => "n/a".into(),
                };
                rows.push(ContractRow {
                    contract: label,
                    contract_id,
                    health_score: Some(score),
                    entries: Some(report.entries.len()),
                    closest_cliff_days: Some(round2(cliff)),
                    daily_rent_est: rent,
                    status: report.overall_status.to_string(),
                    delta: None,
                });
            }
            Err(_) => {
                exit = 11;
                rows.push(ContractRow {
                    contract: label,
                    contract_id,
                    health_score: None,
                    entries: None,
                    closest_cliff_days: None,
                    daily_rent_est: "n/a".into(),
                    status: "UNKNOWN".into(),
                    delta: None,
                });
            }
        }
    }

    let fleet = fleet_score(&rows);
    let summary = baseline
        .as_ref()
        .map(|baseline| compare_baseline(&mut rows, baseline));
    if args.fail_on_regression
        && summary
            .as_ref()
            .is_some_and(|summary| !summary.regressions.is_empty())
    {
        // Regression exits 2 like `diff`/`scan`; an RPC failure (11) stands.
        exit = exit.max(2);
    }
    // The score filter only narrows what is displayed; unscored (RPC-failed)
    // contracts always stay visible.
    if let Some(minimum) = args.min_score {
        rows.retain(|row| row.health_score.is_none_or(|score| score < minimum));
    }
    let report = HealthReport {
        contracts: rows,
        fleet_score: fleet,
        baseline: summary,
    };
    let rendered = match args.format.as_str() {
        "json" => serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize report: {e}")),
        "markdown" => Ok(render_markdown(&report)),
        "csv" => render_csv(&report),
        _ => Ok(render_text(&report)),
    };
    let mut rendered = match rendered {
        Ok(text) => text,
        Err(message) => {
            eprintln!("Error: {message}");
            return 10;
        }
    };
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }
    match &args.output {
        Some(path) => match std::fs::write(path, &rendered) {
            Ok(()) => exit,
            Err(e) => {
                eprintln!("Error: cannot write output '{}': {e}", path.display());
                10
            }
        },
        None => {
            print!("{rendered}");
            exit
        }
    }
}
