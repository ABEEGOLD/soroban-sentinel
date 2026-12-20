//! Operator-driven TTL bump command.

use std::time::Duration;

use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use stellar_strkey::ed25519::{PrivateKey, PublicKey};
use stellar_xdr::curr::{
    DecoratedSignature, Hash, Limits, ReadXdr, Signature, SignatureHint, TransactionEnvelope,
    TransactionSignaturePayload, TransactionSignaturePayloadTaggedTransaction, VecM, WriteXdr,
};

use crate::args::{BumpArgs, BundleArgs};
use crate::commands::bundle::run_bundle_inner;
use crate::commands::inclusion_fee::{resolve_inclusion_fee, BASELINE_INCLUSION_FEE};
use crate::commands::scan::{resolve_rpc_url, EXIT_INVALID_ARGS, EXIT_RPC_FAILURE};

/// Bounded `getTransaction` polling after `sendTransaction`: at most
/// 60 attempts, 500 ms apart (about 30 seconds), so a submitted bump is
/// only reported as submitted once the network confirms `SUCCESS`.
const GET_TRANSACTION_MAX_ATTEMPTS: usize = 60;
const GET_TRANSACTION_POLL_INTERVAL: Duration = Duration::from_millis(500);

pub async fn run_bump(args: BumpArgs) -> i32 {
    if args.extend_to == 0 {
        eprintln!("Error: --extend-to must be greater than 0");
        return EXIT_INVALID_ARGS;
    }
    if args.submit && args.max_fee.is_none() {
        eprintln!("Error: --max-fee is required with --submit");
        return EXIT_INVALID_ARGS;
    }

    let rpc_url = match resolve_rpc_url(&args.network, args.rpc_url.as_deref()) {
        Ok(url) => url,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let passphrase = match args
        .network_passphrase
        .clone()
        .or_else(|| match args.network.as_str() {
            "testnet" => Some("Test SDF Network ; September 2015".to_string()),
            "mainnet" => Some("Public Global Stellar Network ; September 2015".to_string()),
            "futurenet" => Some("Test SDF Future Network ; October 2022".to_string()),
            "local" => Some("Standalone Network ; February 2017".to_string()),
            _ => None,
        }) {
        Some(value) => value,
        None => {
            eprintln!("Error: --network-passphrase is required when --rpc-url is used with an unknown network");
            return EXIT_INVALID_ARGS;
        }
    };

    let network_report = reqwest::Client::new()
        .post(&rpc_url)
        .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"getNetwork","params":{}}))
        .send()
        .await;
    if let Ok(response) = network_report {
        if let Ok(value) = response.json::<serde_json::Value>().await {
            if let Some(reported) = value
                .pointer("/result/networkPassphrase")
                .and_then(|v| v.as_str())
            {
                if reported != passphrase {
                    eprintln!(
                        "Error: network passphrase mismatch: RPC reports '{}', configured '{}'",
                        reported, passphrase
                    );
                    return EXIT_INVALID_ARGS;
                }
            }
        }
    }

    let base_fee = match &args.fee_percentile {
        Some(percentile) => resolve_inclusion_fee(&rpc_url, percentile).await,
        None => BASELINE_INCLUSION_FEE,
    };

    let bundle_args = BundleArgs {
        contracts: vec![args.contract_id.clone()],
        keys: args.key.clone(),
        key_xdr: args.key_xdr.clone(),
        manifest: None,
        source_account: args.source_account.clone(),
        extend_by: args.extend_to,
        base_fee,
        network: args.network.clone(),
        rpc_url: Some(rpc_url.clone()),
    };

    let output = match run_bundle_inner(bundle_args).await {
        Ok(output) => output,
        Err(error) => {
            eprintln!("Error: {error:?}");
            return EXIT_RPC_FAILURE;
        }
    };

    if output.total_fee_stroops > args.max_fee.unwrap_or(u64::MAX) && args.submit {
        eprintln!(
            "Error: simulated fee {} exceeds --max-fee {}",
            output.total_fee_stroops,
            args.max_fee.unwrap_or_default()
        );
        return EXIT_INVALID_ARGS;
    }

    let mut signed_envelopes = Vec::new();
    if args.submit || std::env::var_os("SENTINEL_SECRET_KEY").is_some() {
        let secret = match std::env::var("SENTINEL_SECRET_KEY") {
            Ok(secret) => secret,
            Err(_) if args.submit => {
                eprintln!("Error: SENTINEL_SECRET_KEY is required with --submit");
                return EXIT_INVALID_ARGS;
            }
            Err(_) => String::new(),
        };

        if args.submit {
            let private = match PrivateKey::from_string(&secret) {
                Ok(key) => key,
                Err(_) => {
                    eprintln!("Error: SENTINEL_SECRET_KEY is not a valid Stellar secret key");
                    return EXIT_INVALID_ARGS;
                }
            };
            let mut seed = private.0;
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
            seed.fill(0);

            for transaction in &output.transactions {
                let mut envelope = TransactionEnvelope::from_xdr_base64(
                    &transaction.transaction_xdr_base64,
                    Limits::none(),
                )
                .expect("bundle output must contain valid envelope XDR");
                let public = PublicKey::from_payload(&signing_key.verifying_key().to_bytes())
                    .expect("valid public key");
                let hint = public.0[28..]
                    .try_into()
                    .expect("32-byte public key hint slice");

                let TransactionEnvelope::Tx(v1) = &mut envelope else {
                    eprintln!("Error: bundle output must contain a v1 transaction envelope");
                    return EXIT_RPC_FAILURE;
                };
                // Stellar signatures cover the SHA-256 hash of the
                // signature payload (network id + tagged transaction),
                // not the passphrase or the base64 envelope text.
                let payload = TransactionSignaturePayload {
                    network_id: Hash(Sha256::digest(passphrase.as_bytes()).into()),
                    tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(
                        v1.tx.clone(),
                    ),
                }
                .to_xdr(Limits::none())
                .expect("valid signature payload XDR");
                let signature = signing_key.sign(&Sha256::digest(payload));
                let mut signatures = v1.signatures.to_vec();
                signatures.push(DecoratedSignature {
                    hint: SignatureHint(hint),
                    signature: Signature(
                        signature
                            .to_bytes()
                            .to_vec()
                            .try_into()
                            .expect("64-byte signature"),
                    ),
                });
                v1.signatures = VecM::try_from(signatures).expect("valid signature list");
                signed_envelopes.push(
                    envelope
                        .to_xdr_base64(Limits::none())
                        .expect("valid signed envelope"),
                );
            }
        }
    }

    if args.submit {
        let client = reqwest::Client::new();
        for envelope in &signed_envelopes {
            if let Err(error) = submit_and_poll(&client, &rpc_url, envelope).await {
                eprintln!("Error: {error}");
                return EXIT_RPC_FAILURE;
            }
        }
    }

    let envelopes = if args.submit {
        signed_envelopes.clone()
    } else {
        output
            .transactions
            .iter()
            .map(|transaction| transaction.transaction_xdr_base64.clone())
            .collect()
    };
    println!(
        "{{\"mode\":\"{}\",\"simulated_fee_stroops\":{},\"submitted\":{},\"envelopes\":{} }}",
        if args.submit { "submit" } else { "dry-run" },
        output.total_fee_stroops,
        args.submit,
        serde_json::to_string(&envelopes).unwrap_or_else(|_| "[]".to_string())
    );

    0
}

/// Sends one signed envelope and polls `getTransaction` until the network
/// reports `SUCCESS`. Any other terminal outcome is an error, so callers
/// never report a rejected or failed transaction as submitted.
async fn submit_and_poll(
    client: &reqwest::Client,
    rpc_url: &str,
    envelope: &str,
) -> Result<(), String> {
    let send_result = rpc_call(
        client,
        rpc_url,
        "sendTransaction",
        serde_json::json!({"transaction": envelope}),
    )
    .await?;
    match send_result.get("status").and_then(|v| v.as_str()) {
        Some("PENDING" | "DUPLICATE") => {}
        Some("ERROR") => {
            let detail = send_result
                .get("errorResultXdr")
                .and_then(|v| v.as_str())
                .map(|xdr| format!(": {xdr}"))
                .unwrap_or_default();
            return Err(format!("sendTransaction returned ERROR{detail}"));
        }
        Some(status) => {
            return Err(format!(
                "sendTransaction returned unexpected status '{status}'"
            ));
        }
        None => return Err("sendTransaction response is missing status".to_string()),
    }
    let hash = send_result
        .get("hash")
        .and_then(|v| v.as_str())
        .filter(|hash| !hash.is_empty())
        .ok_or_else(|| "sendTransaction response is missing hash".to_string())?;

    for attempt in 0..GET_TRANSACTION_MAX_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(GET_TRANSACTION_POLL_INTERVAL).await;
        }
        let result = rpc_call(
            client,
            rpc_url,
            "getTransaction",
            serde_json::json!({"hash": hash}),
        )
        .await?;
        match result.get("status").and_then(|v| v.as_str()) {
            Some("SUCCESS") => return Ok(()),
            Some("FAILED") => {
                return Err(format!(
                    "getTransaction reported FAILED for transaction {hash}"
                ));
            }
            Some("NOT_FOUND") => {}
            Some(status) => {
                return Err(format!(
                    "getTransaction returned unexpected status '{status}' for transaction {hash}"
                ));
            }
            None => return Err("getTransaction response is missing status".to_string()),
        }
    }
    Err(format!(
        "getTransaction did not report SUCCESS for transaction {hash} after {GET_TRANSACTION_MAX_ATTEMPTS} attempts"
    ))
}

/// Performs one JSON-RPC call and returns its `result` value.
async fn rpc_call(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let response = client
        .post(rpc_url)
        .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await
        .map_err(|error| format!("{method} request failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("{method} HTTP {}", response.status()));
    }
    let value = response
        .json::<serde_json::Value>()
        .await
        .map_err(|error| format!("{method} returned invalid JSON: {error}"))?;
    if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
        return Err(format!("{method} failed: {error}"));
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method} response is missing result"))
}
