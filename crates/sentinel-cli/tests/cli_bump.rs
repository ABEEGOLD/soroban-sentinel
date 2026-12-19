use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, Verifier};
use predicates::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use stellar_strkey::ed25519::{PrivateKey, PublicKey as AccountStrkey};
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    AccountEntry, AccountEntryExt, AccountId, Hash, LedgerEntry, LedgerEntryData, LedgerEntryExt,
    Limits, OperationBody, PublicKey, ReadXdr, SequenceNumber, String32, Thresholds,
    TransactionEnvelope, TransactionExt, TransactionSignaturePayload,
    TransactionSignaturePayloadTaggedTransaction, Uint256, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// `EXIT_INVALID_ARGS` from `commands::scan`.
const EXIT_INVALID_ARGS: i32 = 10;
/// `EXIT_RPC_FAILURE` from `commands::scan`.
const EXIT_RPC_FAILURE: i32 = 11;
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const LATEST_LEDGER: u32 = 1_000;
const EXTEND_BY: u32 = 100;
const RESOURCE_FEE: u64 = 200;
const BASE_FEE: u32 = 100;
const TOTAL_FEE: u64 = BASE_FEE as u64 + RESOURCE_FEE;
const TX_HASH: &str = "abababababababababababababababababababababababababababababababab";

/// Deterministic, ephemeral test-only keypair. This seed is public test
/// material for a never-funded account; it must never hold real funds.
fn test_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

fn test_public_key() -> [u8; 32] {
    test_signing_key().verifying_key().to_bytes()
}

fn source_account_strkey() -> String {
    AccountStrkey(test_public_key()).to_string()
}

fn secret_key_strkey() -> String {
    PrivateKey([9; 32]).to_string()
}

fn contract_strkey() -> String {
    Contract([42; 32]).to_string()
}

fn make_account_entry(sequence: i64) -> String {
    let account = AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(test_public_key()))),
        balance: 100_000_000,
        seq_num: SequenceNumber(sequence),
        num_sub_entries: 0,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::try_from(Vec::new()).unwrap(),
        thresholds: Thresholds([1, 1, 1, 1]),
        signers: Default::default(),
        ext: AccountEntryExt::V0,
    };
    LedgerEntry {
        last_modified_ledger_seq: LATEST_LEDGER,
        data: LedgerEntryData::Account(account),
        ext: LedgerEntryExt::V0,
    }
    .to_xdr_base64(Limits::none())
    .unwrap()
}

#[derive(Default)]
struct Seen {
    methods: Vec<String>,
    sent_envelopes: Vec<String>,
    get_transaction_hashes: Vec<String>,
}

#[derive(Clone)]
struct MockConfig {
    reported_passphrase: &'static str,
    /// Status returned by `getTransaction` after an initial `NOT_FOUND`.
    final_get_transaction_status: &'static str,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            reported_passphrase: TESTNET_PASSPHRASE,
            final_get_transaction_status: "SUCCESS",
        }
    }
}

async fn mock_bump_rpc(config: MockConfig) -> (MockServer, Arc<Mutex<Seen>>) {
    let server = MockServer::start().await;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let seen_for_response = Arc::clone(&seen);
    let account_xdr = make_account_entry(25);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let rpc_method = body["method"].as_str().unwrap().to_string();
            seen_for_response
                .lock()
                .unwrap()
                .methods
                .push(rpc_method.clone());

            match rpc_method.as_str() {
                "getNetwork" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "networkPassphrase": config.reported_passphrase,
                        "protocolVersion": 22
                    }
                })),
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": LATEST_LEDGER,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => {
                    let key = body["params"]["keys"][0].clone();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "latestLedger": LATEST_LEDGER,
                            "entries": [{
                                "key": key,
                                "xdr": account_xdr,
                                "lastModifiedLedgerSeq": LATEST_LEDGER
                            }]
                        }
                    }))
                }
                "simulateTransaction" => {
                    let envelope_xdr = body["params"]["transaction"].as_str().unwrap();
                    let envelope =
                        TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none()).unwrap();
                    let TransactionEnvelope::Tx(envelope) = envelope else {
                        panic!("expected v1 transaction envelope");
                    };
                    assert!(envelope.signatures.is_empty());
                    assert_eq!(envelope.tx.fee, BASE_FEE);
                    assert_eq!(envelope.tx.seq_num.0, 26);
                    assert_eq!(envelope.tx.operations.len(), 1);
                    let OperationBody::ExtendFootprintTtl(op) = &envelope.tx.operations[0].body
                    else {
                        panic!("expected ExtendFootprintTtl operation");
                    };
                    assert_eq!(op.extend_to, LATEST_LEDGER + EXTEND_BY);
                    let TransactionExt::V1(mut data) = envelope.tx.ext else {
                        panic!("expected Soroban transaction data");
                    };
                    // Contract instance entry plus the ADMIN persistent key.
                    assert_eq!(data.resources.footprint.read_only.len(), 2);
                    assert!(data.resources.footprint.read_write.is_empty());
                    data.resources.instructions = 12;
                    let data_xdr = data.to_xdr_base64(Limits::none()).unwrap();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "minResourceFee": RESOURCE_FEE.to_string(),
                            "transactionData": data_xdr,
                            "latestLedger": LATEST_LEDGER
                        }
                    }))
                }
                "sendTransaction" => {
                    let envelope_xdr = body["params"]["transaction"].as_str().unwrap().to_string();
                    seen_for_response
                        .lock()
                        .unwrap()
                        .sent_envelopes
                        .push(envelope_xdr);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "hash": TX_HASH,
                            "status": "PENDING",
                            "latestLedger": LATEST_LEDGER,
                            "latestLedgerCloseTime": "1735689600"
                        }
                    }))
                }
                "getTransaction" => {
                    let hash = body["params"]["hash"].as_str().unwrap().to_string();
                    let mut seen = seen_for_response.lock().unwrap();
                    seen.get_transaction_hashes.push(hash);
                    // First poll is still pending; later polls settle.
                    let status = if seen.get_transaction_hashes.len() == 1 {
                        "NOT_FOUND"
                    } else {
                        config.final_get_transaction_status
                    };
                    drop(seen);
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "status": status,
                            "latestLedger": LATEST_LEDGER + 1,
                            "ledger": LATEST_LEDGER + 1
                        }
                    }))
                }
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .mount(&server)
        .await;

    (server, seen)
}

fn bump_command(rpc_url: &str, extend_to: u32) -> Command {
    let mut command = Command::cargo_bin("sentinel").unwrap();
    command
        .env_remove("SENTINEL_SECRET_KEY")
        .env_remove("SOROBAN_RPC_URL")
        .args([
            "bump",
            &contract_strkey(),
            "--key",
            "ADMIN",
            "--extend-to",
            &extend_to.to_string(),
            "--source-account",
            &source_account_strkey(),
            "--rpc-url",
            rpc_url,
        ]);
    command
}

fn decode_envelope(xdr: &str) -> stellar_xdr::curr::TransactionV1Envelope {
    let envelope = TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap();
    let TransactionEnvelope::Tx(envelope) = envelope else {
        panic!("expected v1 transaction envelope");
    };
    envelope
}

fn assert_assembled_transaction(xdr: &str) {
    let envelope = decode_envelope(xdr);
    assert_eq!(envelope.tx.fee, TOTAL_FEE as u32);
    assert_eq!(envelope.tx.seq_num.0, 26);
    assert_eq!(envelope.tx.operations.len(), 1);
    let OperationBody::ExtendFootprintTtl(op) = &envelope.tx.operations[0].body else {
        panic!("expected ExtendFootprintTtl operation");
    };
    assert_eq!(op.extend_to, LATEST_LEDGER + EXTEND_BY);
    let TransactionExt::V1(data) = &envelope.tx.ext else {
        panic!("expected Soroban transaction data");
    };
    assert_eq!(data.resource_fee, RESOURCE_FEE as i64);
    assert_eq!(data.resources.instructions, 12);
    assert_eq!(data.resources.footprint.read_only.len(), 2);
    assert!(data.resources.footprint.read_write.is_empty());
}

#[test]
fn bump_rejects_extend_to_zero_before_rpc() {
    bump_command("http://127.0.0.1:1", 0)
        .assert()
        .code(EXIT_INVALID_ARGS)
        .stderr(predicate::str::contains(
            "--extend-to must be greater than 0",
        ));
}

#[test]
fn bump_rejects_submit_without_max_fee_before_rpc() {
    bump_command("http://127.0.0.1:1", EXTEND_BY)
        .arg("--submit")
        .assert()
        .code(EXIT_INVALID_ARGS)
        .stderr(predicate::str::contains(
            "--max-fee is required with --submit",
        ));
}

#[tokio::test]
async fn bump_rejects_network_passphrase_mismatch() {
    let (server, seen) = mock_bump_rpc(MockConfig {
        reported_passphrase: MAINNET_PASSPHRASE,
        ..MockConfig::default()
    })
    .await;

    bump_command(&server.uri(), EXTEND_BY)
        .assert()
        .code(EXIT_INVALID_ARGS)
        .stderr(
            predicate::str::contains("network passphrase mismatch")
                .and(predicate::str::contains(MAINNET_PASSPHRASE))
                .and(predicate::str::contains(TESTNET_PASSPHRASE)),
        );

    // The mismatch must stop the command before any simulation/submission.
    assert_eq!(seen.lock().unwrap().methods, vec!["getNetwork"]);
}

#[tokio::test]
async fn bump_without_submit_assembles_unsigned_transaction_via_simulation() {
    let (server, seen) = mock_bump_rpc(MockConfig::default()).await;

    let output = bump_command(&server.uri(), EXTEND_BY)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(json["mode"], "dry-run");
    assert_eq!(json["submitted"], false);
    assert_eq!(json["simulated_fee_stroops"], TOTAL_FEE);
    let envelopes = json["envelopes"].as_array().unwrap();
    assert_eq!(envelopes.len(), 1);
    let envelope_xdr = envelopes[0].as_str().unwrap();
    assert!(decode_envelope(envelope_xdr).signatures.is_empty());
    assert_assembled_transaction(envelope_xdr);

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.methods,
        vec![
            "getNetwork",
            "getLatestLedger",
            "getLedgerEntries",
            "simulateTransaction"
        ]
    );
    assert!(seen.sent_envelopes.is_empty());
    assert!(seen.get_transaction_hashes.is_empty());
}

#[tokio::test]
async fn bump_rejects_simulated_fee_above_max_fee_before_send() {
    let (server, seen) = mock_bump_rpc(MockConfig::default()).await;

    bump_command(&server.uri(), EXTEND_BY)
        .env("SENTINEL_SECRET_KEY", secret_key_strkey())
        .args(["--submit", "--max-fee", &(TOTAL_FEE - 1).to_string()])
        .assert()
        .code(EXIT_INVALID_ARGS)
        .stderr(predicate::str::contains(format!(
            "simulated fee {TOTAL_FEE} exceeds --max-fee {}",
            TOTAL_FEE - 1
        )));

    let seen = seen.lock().unwrap();
    assert!(seen.methods.contains(&"simulateTransaction".to_string()));
    assert!(!seen.methods.contains(&"sendTransaction".to_string()));
    assert!(!seen.methods.contains(&"getTransaction".to_string()));
    assert!(seen.sent_envelopes.is_empty());
}

#[tokio::test]
async fn bump_submit_signs_sends_and_polls_until_success() {
    let (server, seen) = mock_bump_rpc(MockConfig::default()).await;

    let output = bump_command(&server.uri(), EXTEND_BY)
        .env("SENTINEL_SECRET_KEY", secret_key_strkey())
        .args(["--submit", "--max-fee", &TOTAL_FEE.to_string()])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(json["mode"], "submit");
    assert_eq!(json["submitted"], true);
    assert_eq!(json["simulated_fee_stroops"], TOTAL_FEE);
    let envelopes = json["envelopes"].as_array().unwrap();
    assert_eq!(envelopes.len(), 1);
    let envelope_xdr = envelopes[0].as_str().unwrap();
    assert_assembled_transaction(envelope_xdr);

    // Exactly one signature, from the env key, over the Stellar transaction
    // signature payload hash for the configured network passphrase.
    let envelope = decode_envelope(envelope_xdr);
    assert_eq!(envelope.signatures.len(), 1);
    let decorated = &envelope.signatures[0];
    assert_eq!(decorated.hint.0, test_public_key()[28..]);
    let signature_bytes: [u8; 64] = decorated
        .signature
        .0
        .to_vec()
        .try_into()
        .expect("64-byte ed25519 signature");
    let payload = TransactionSignaturePayload {
        network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
        tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(envelope.tx.clone()),
    }
    .to_xdr(Limits::none())
    .unwrap();
    let payload_hash = Sha256::digest(payload);
    test_signing_key()
        .verifying_key()
        .verify(
            &payload_hash,
            &Ed25519Signature::from_bytes(&signature_bytes),
        )
        .expect("signature must verify over the transaction payload hash");

    let seen = seen.lock().unwrap();
    assert_eq!(seen.sent_envelopes, vec![envelope_xdr.to_string()]);
    // NOT_FOUND first, then SUCCESS: polling uses the sendTransaction hash.
    assert_eq!(
        seen.get_transaction_hashes,
        vec![TX_HASH.to_string(), TX_HASH.to_string()]
    );
    assert_eq!(
        seen.methods,
        vec![
            "getNetwork",
            "getLatestLedger",
            "getLedgerEntries",
            "simulateTransaction",
            "sendTransaction",
            "getTransaction",
            "getTransaction"
        ]
    );
}

#[tokio::test]
async fn bump_submit_reports_failed_transaction_after_polling() {
    let (server, seen) = mock_bump_rpc(MockConfig {
        final_get_transaction_status: "FAILED",
        ..MockConfig::default()
    })
    .await;

    bump_command(&server.uri(), EXTEND_BY)
        .env("SENTINEL_SECRET_KEY", secret_key_strkey())
        .args(["--submit", "--max-fee", &TOTAL_FEE.to_string()])
        .assert()
        .code(EXIT_RPC_FAILURE)
        .stderr(predicate::str::contains("FAILED"));

    let seen = seen.lock().unwrap();
    assert_eq!(seen.sent_envelopes.len(), 1);
    assert_eq!(
        seen.get_transaction_hashes,
        vec![TX_HASH.to_string(), TX_HASH.to_string()]
    );
}
