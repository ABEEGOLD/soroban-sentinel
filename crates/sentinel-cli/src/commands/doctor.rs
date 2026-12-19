use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use comfy_table::{Cell, Color, Table};
use sentinel_core::{LedgerReader, RetryPolicy, SentinelError, SorobanRpcClient};
use serde::Serialize;

use crate::{args::DoctorArgs, commands::resolve_rpc_url, formatters::is_color_disabled};

const MIN_SOROBAN_PROTOCOL: u32 = 20;

#[derive(Debug, Clone, Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: &'static str,
    latency_ms: u64,
    detail: String,
    remediation: Option<String>,
}

impl DoctorCheck {
    fn passed(&self) -> bool {
        self.status == "pass"
    }
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    healthy: bool,
    checks: Vec<DoctorCheck>,
}

fn check(
    name: &'static str,
    ok: bool,
    latency_ms: u64,
    detail: String,
    remediation: impl FnOnce() -> String,
) -> DoctorCheck {
    DoctorCheck {
        name,
        status: if ok { "pass" } else { "fail" },
        latency_ms,
        detail,
        remediation: (!ok).then(remediation),
    }
}

pub async fn run_doctor(args: DoctorArgs) -> i32 {
    let mut checks = Vec::new();
    let expected = match args.network.to_ascii_lowercase().as_str() {
        "mainnet" => Some("Public Global Stellar Network ; September 2015"),
        "testnet" => Some("Test SDF Network ; September 2015"),
        "futurenet" => Some("Test SDF Future Network ; October 2022"),
        _ => None,
    };
    if let (Some(expected), Ok(url)) = (
        expected,
        resolve_rpc_url(&args.network, args.rpc_url.as_deref()),
    ) {
        let rpc = SorobanRpcClient::new_with_timeout(url, Duration::from_secs(5))
            .with_retry_policy(RetryPolicy {
                max_retries: 1,
                ..RetryPolicy::default()
            });
        let ((health, health_ms), (ledger, ledger_ms), (network, network_ms)) = tokio::join!(
            async {
                let started = Instant::now();
                let result = rpc.get_health().await;
                (result, started.elapsed().as_millis() as u64)
            },
            async {
                let started = Instant::now();
                let result = rpc.get_latest_ledger().await;
                (result, started.elapsed().as_millis() as u64)
            },
            async {
                let started = Instant::now();
                let result = rpc.get_network().await;
                (result, started.elapsed().as_millis() as u64)
            }
        );
        checks.push(check(
            "RPC connectivity",
            !matches!(health, Err(SentinelError::RpcConnectionTimeout(_))),
            health_ms,
            format!("{health_ms} ms round trip"),
            || {
                "Check DNS/TLS reachability, then set a reachable endpoint with --rpc-url or \
                 SOROBAN_RPC_URL (for example: export SOROBAN_RPC_URL=https://soroban-testnet.stellar.org)."
                    .into()
            },
        ));
        match health {
            Ok(health) => checks.push(check(
                "RPC health",
                health.status == "healthy" && health.latest_ledger > 0,
                health_ms,
                format!("{} at ledger {}", health.status, health.latest_ledger),
                || {
                    "Verify the endpoint is a healthy Soroban RPC server: curl -s \"$SOROBAN_RPC_URL\" \
                     -H 'Content-Type: application/json' \
                     -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getHealth\"}'."
                        .into()
                },
            )),
            Err(_) => checks.push(check(
                "RPC health",
                false,
                health_ms,
                "No valid getHealth response".into(),
                || {
                    "Confirm the endpoint exposes getHealth and check its response with: curl -s \
                     \"$SOROBAN_RPC_URL\" -H 'Content-Type: application/json' \
                     -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getHealth\"}'."
                        .into()
                },
            )),
        }
        match &ledger {
            Ok(ledger) => checks.push(check(
                "Latest ledger",
                ledger.sequence > 0,
                ledger_ms,
                ledger.sequence.to_string(),
                || {
                    "Verify the RPC endpoint supports getLatestLedger, then retry `sentinel doctor`."
                        .into()
                },
            )),
            Err(_) => checks.push(check(
                "Latest ledger",
                false,
                ledger_ms,
                "No valid getLatestLedger response".into(),
                || {
                    "Verify the RPC endpoint supports getLatestLedger, then retry `sentinel doctor`."
                        .into()
                },
            )),
        }
        match &network {
            Ok(network) => checks.push(check(
                "Network passphrase",
                network.passphrase == expected,
                network_ms,
                format!("Expected {} network", args.network),
                || {
                    format!(
                        "Use --network matching the endpoint (mainnet, testnet, or futurenet) or point \
                         --rpc-url/SOROBAN_RPC_URL at a {} endpoint.",
                        args.network
                    )
                },
            )),
            Err(_) => checks.push(check(
                "Network passphrase",
                false,
                network_ms,
                "No valid getNetwork response".into(),
                || {
                    "Confirm the endpoint exposes getNetwork, or set --rpc-url/SOROBAN_RPC_URL to a \
                     Soroban RPC endpoint."
                        .into()
                },
            )),
        }
        match (&ledger, &network) {
            (Ok(ledger), Ok(network)) => checks.push(check(
                "Protocol",
                ledger.protocol_version >= MIN_SOROBAN_PROTOCOL
                    && network.protocol_version >= MIN_SOROBAN_PROTOCOL,
                ledger_ms.max(network_ms),
                format!(
                    "Ledger protocol {}, network protocol {} (minimum {})",
                    ledger.protocol_version, network.protocol_version, MIN_SOROBAN_PROTOCOL
                ),
                || {
                    format!(
                        "Point --rpc-url/SOROBAN_RPC_URL at a Soroban RPC endpoint running protocol \
                         {MIN_SOROBAN_PROTOCOL} or newer."
                    )
                },
            )),
            _ => checks.push(check(
                "Protocol",
                false,
                ledger_ms.max(network_ms),
                "Protocol version unavailable".into(),
                || {
                    "Confirm getLatestLedger and getNetwork both respond, then retry `sentinel doctor`."
                        .into()
                },
            )),
        }
    } else {
        checks.push(check(
            "RPC configuration",
            false,
            0,
            "Expected an HTTP(S) RPC URL and mainnet, testnet, or futurenet".into(),
            || {
                "Pass --rpc-url https://... (or set SOROBAN_RPC_URL) and --network \
                 mainnet|testnet|futurenet."
                    .into()
            },
        ));
    }

    let report = DoctorReport {
        healthy: checks.iter().all(DoctorCheck::passed),
        checks,
    };
    if args.format == "json" {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("DoctorReport is serializable")
        );
    } else {
        print_text_report(&report, args.no_color, args.fix_suggestions);
    }
    i32::from(!report.healthy)
}

fn print_text_report(report: &DoctorReport, no_color_arg: bool, fix_suggestions: bool) {
    let no_color = is_color_disabled(no_color_arg);
    let mut table = Table::new();
    if no_color {
        table.force_no_tty();
    }
    table.set_header(["Check", "Result", "Details"]);
    for check in &report.checks {
        let mut status = Cell::new(if check.passed() { "PASS" } else { "FAIL" });
        if !no_color && io::stdout().is_terminal() {
            status = status.fg(if check.passed() {
                Color::Green
            } else {
                Color::Red
            });
        }
        table.add_row(vec![
            Cell::new(check.name),
            status,
            Cell::new(&check.detail),
        ]);
    }
    println!("{table}");

    if fix_suggestions {
        let suggestions = report
            .checks
            .iter()
            .filter_map(|check| check.remediation.as_deref().map(|fix| (check.name, fix)))
            .collect::<Vec<_>>();
        if !suggestions.is_empty() {
            println!("\nFix suggestions:");
            for (name, fix) in suggestions {
                println!("- {name}: {fix}");
            }
        }
    }
}
