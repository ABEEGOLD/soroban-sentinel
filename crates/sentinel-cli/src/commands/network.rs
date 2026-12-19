//! Execution logic for `sentinel network`.

use std::time::Duration;

use sentinel_core::adapters::{validate_rpc_url, SorobanRpcClient};
use sentinel_core::usecases::fetch_network_limits;
use sentinel_core::LedgerReader;
use serde::Serialize;

use crate::args::NetworkArgs;
use crate::commands::scan::{resolve_rpc_url, EXIT_INVALID_ARGS, EXIT_RPC_FAILURE};
use crate::commands::velocity::{estimate_ledger_velocity, VelocityEstimate};

#[derive(Serialize)]
struct NetworkOutput<'a> {
    #[serde(flatten)]
    limits: sentinel_core::NetworkLimits,
    #[serde(skip_serializing_if = "Option::is_none")]
    estimated_ledger_close_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    velocity_source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    velocity_note: Option<&'a str>,
}

/// Executes the network limits command.
pub async fn run_network(args: NetworkArgs) -> i32 {
    let rpc_url = match resolve_rpc_url(&args.network, args.rpc_url.as_deref()) {
        Ok(url) => url,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };
    if let Err(error) = validate_rpc_url(&rpc_url) {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }

    let client = SorobanRpcClient::new_with_timeout(rpc_url, Duration::from_secs(10));
    match fetch_network_limits(&client).await {
        Ok(limits) => {
            let velocity = if args.dynamic_velocity {
                Some(resolve_velocity(&client).await)
            } else {
                None
            };
            let output = NetworkOutput {
                limits,
                estimated_ledger_close_seconds: velocity
                    .as_ref()
                    .map(|velocity| velocity.seconds_per_ledger),
                velocity_source: velocity.as_ref().map(|velocity| velocity.source.as_str()),
                velocity_note: velocity
                    .as_ref()
                    .and_then(|velocity| velocity.note.as_deref()),
            };
            if args.format == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&output).expect("NetworkOutput is serializable")
                );
            } else {
                println!("Network: {}", args.network);
                println!("Protocol version: {}", limits.protocol_version);
                println!(
                    "Max entry TTL: {} ledgers (~{:.1} days)",
                    limits.max_entry_ttl,
                    limits.max_entry_ttl as f64 / 17280.0
                );
                println!(
                    "Min persistent TTL: {} ledgers (~{:.1} days)",
                    limits.min_persistent_ttl,
                    limits.min_persistent_ttl as f64 / 17280.0
                );
                println!(
                    "Min temporary TTL: {} ledgers (~{:.1} days)",
                    limits.min_temporary_ttl,
                    limits.min_temporary_ttl as f64 / 17280.0
                );
                println!(
                    "Max contract data entry: {} bytes",
                    limits.max_contract_data_entry_bytes
                );
                if let Some(velocity) = &velocity {
                    println!(
                        "Estimated ledger close time: {:.3}s per ledger ({})",
                        velocity.seconds_per_ledger,
                        velocity.source.as_str()
                    );
                    if let Some(note) = &velocity.note {
                        println!("Velocity note: {note}");
                    }
                }
            }
            0
        }
        Err(error) => {
            eprintln!("Error: {error}");
            match error {
                sentinel_core::SentinelError::InvalidRpcUrl(_) => EXIT_INVALID_ARGS,
                sentinel_core::SentinelError::InvalidContractAddress(_)
                | sentinel_core::SentinelError::InvalidXdrKey(_) => EXIT_INVALID_ARGS,
                _ => EXIT_RPC_FAILURE,
            }
        }
    }
}

async fn resolve_velocity(client: &SorobanRpcClient) -> VelocityEstimate {
    match client.get_latest_ledger().await {
        Ok(latest) => estimate_ledger_velocity(client, latest.sequence).await,
        Err(error) => VelocityEstimate::fallback(format!(
            "could not query latest ledger for velocity ({error}); falling back to default 5.0s ledger time"
        )),
    }
}
