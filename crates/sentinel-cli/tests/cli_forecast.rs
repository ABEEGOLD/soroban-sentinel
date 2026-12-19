use assert_cmd::Command;
use predicates::prelude::*;
use sentinel_core::derive_contract_instance_key;
use serde_json::{json, Value};
use stellar_strkey::ed25519::PublicKey as AccountStrkey;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ConfigSettingEntry, ContractDataDurability, ContractDataEntry, ContractExecutable,
    ExtensionPoint, Hash, LedgerEntry, LedgerEntryData, LedgerEntryExt, Limits, OperationBody,
    ReadXdr, ScAddress, ScContractInstance, ScVal, StateArchivalSettings, TransactionEnvelope,
    TransactionExt, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn account() -> String {
    AccountStrkey([7; 32]).to_string()
}

fn instance_entry(contract: [u8; 32]) -> String {
    LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(contract)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: None,
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

fn config_entry(entry: ConfigSettingEntry) -> String {
    LedgerEntry {
        last_modified_ledger_seq: 1,
        data: LedgerEntryData::ConfigSetting(entry),
        ext: LedgerEntryExt::V0,
    }
    .to_xdr_base64(Limits::none())
    .unwrap()
}

#[derive(Clone)]
enum LedgersMock {
    Fixture(Vec<Value>),
    Empty,
    MethodNotFound,
}

async fn mount_forecast_rpc(server: &MockServer, contract_bytes: [u8; 32], ledgers: LedgersMock) {
    let instance_key = derive_contract_instance_key(&contract_bytes).unwrap();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"sequence": 100, "protocolVersion": 22}
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"latestLedger": 100, "entries": [{
                        "key": instance_key, "xdr": instance_entry(contract_bytes),
                        "liveUntilLedgerSeq": 500, "lastModifiedLedgerSeq": 90
                    }]}
                })),
                "simulateTransaction" => {
                    let xdr = body["params"]["transaction"].as_str().unwrap();
                    let envelope = TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap();
                    let TransactionEnvelope::Tx(envelope) = envelope else {
                        panic!("expected envelope")
                    };
                    assert_eq!(envelope.tx.operations.len(), 1);
                    assert!(matches!(
                        envelope.tx.operations[0].body,
                        OperationBody::ExtendFootprintTtl(_)
                    ));
                    let TransactionExt::V1(data) = envelope.tx.ext else {
                        panic!("expected soroban data")
                    };
                    assert_eq!(data.resources.footprint.read_write.len(), 0);
                    assert_eq!(data.resources.footprint.read_only.len(), 2);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "jsonrpc": "2.0", "id": 1, "result": {"minResourceFee": "12345678", "latestLedger": 100}
                    }))
                }
                "getLedgers" => {
                    assert_eq!(body["params"]["startLedger"], 51);
                    assert_eq!(body["params"]["pagination"]["limit"], 50);
                    match &ledgers {
                        LedgersMock::Fixture(items) => ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0", "id": 1, "result": {"ledgers": items}
                        })),
                        LedgersMock::Empty => ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0", "id": 1, "result": {"ledgers": []}
                        })),
                        LedgersMock::MethodNotFound => ResponseTemplate::new(200).set_body_json(json!({
                            "jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}
                        })),
                    }
                }
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(server)
        .await;
}

fn forecast_args(server: &MockServer, contract: &str, format: &str, dynamic: bool) -> Vec<String> {
    let mut args = vec![
        "forecast".to_string(),
        contract.to_string(),
        "--extend-to".to_string(),
        "1000".to_string(),
        "--source".to_string(),
        account(),
        "--rpc-url".to_string(),
        server.uri(),
        "--key".to_string(),
        "ADMIN".to_string(),
        "--format".to_string(),
        format.to_string(),
    ];
    if dynamic {
        args.push("--dynamic-velocity".to_string());
    }
    args
}

fn velocity_ledgers() -> Vec<Value> {
    vec![
        json!({"sequence": 99, "ledgerCloseTime": "1700000000"}),
        json!({"sequence": 100, "ledgerCloseTime": "1700000004"}),
    ]
}

#[tokio::test]
async fn forecast_simulates_selected_footprint_and_reports_xlm() {
    let server = MockServer::start().await;
    let contract_bytes = [9; 32];
    let contract = Contract(contract_bytes).to_string();
    mount_forecast_rpc(&server, contract_bytes, LedgersMock::Empty).await;
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(forecast_args(&server, &contract, "json", false))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["min_resource_fee_stroops"], 12345678);
    assert_eq!(json["min_resource_fee_xlm"], "1.2345678");
    assert_eq!(json["covered_entries"].as_array().unwrap().len(), 2);
    assert!(json.get("estimated_ledger_close_seconds").is_none());
}

#[tokio::test]
async fn forecast_dynamic_velocity_adjusts_forecast_date_from_get_ledgers() {
    let server = MockServer::start().await;
    let contract_bytes = [9; 32];
    let contract = Contract(contract_bytes).to_string();
    mount_forecast_rpc(
        &server,
        contract_bytes,
        LedgersMock::Fixture(velocity_ledgers()),
    )
    .await;
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(forecast_args(&server, &contract, "json", true))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["estimated_ledger_close_seconds"], 4.0);
    assert_eq!(json["velocity_source"], "dynamic");
    assert_eq!(json["estimated_seconds_until_target"], 3600);
    let target = json["estimated_target_time_utc"].as_str().unwrap();
    assert_eq!(target.len(), 20);
    assert!(target.ends_with('Z'));
    assert_eq!(&target[4..5], "-");
    assert_eq!(&target[10..11], "T");
}

#[tokio::test]
async fn forecast_dynamic_velocity_text_reports_estimate_and_target_date() {
    let server = MockServer::start().await;
    let contract_bytes = [9; 32];
    let contract = Contract(contract_bytes).to_string();
    mount_forecast_rpc(
        &server,
        contract_bytes,
        LedgersMock::Fixture(velocity_ledgers()),
    )
    .await;
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(forecast_args(&server, &contract, "text", true))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Estimated ledger close time: 4.000s per ledger (dynamic)")
                .and(predicate::str::contains("Estimated target time:")),
        );
}

#[tokio::test]
async fn forecast_dynamic_velocity_falls_back_on_empty_or_method_not_found() {
    for ledgers in [LedgersMock::Empty, LedgersMock::MethodNotFound] {
        let server = MockServer::start().await;
        let contract_bytes = [9; 32];
        let contract = Contract(contract_bytes).to_string();
        mount_forecast_rpc(&server, contract_bytes, ledgers).await;
        let output = Command::cargo_bin("sentinel")
            .unwrap()
            .args(forecast_args(&server, &contract, "json", true))
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["estimated_ledger_close_seconds"], 5.0);
        assert_eq!(json["velocity_source"], "fallback");
        assert_eq!(json["estimated_seconds_until_target"], 4500);
        assert!(json["velocity_note"]
            .as_str()
            .unwrap()
            .contains("getLedgers"));
    }
}

#[tokio::test]
async fn forecast_dynamic_velocity_fallback_text_reports_note() {
    let server = MockServer::start().await;
    let contract_bytes = [9; 32];
    let contract = Contract(contract_bytes).to_string();
    mount_forecast_rpc(&server, contract_bytes, LedgersMock::MethodNotFound).await;
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(forecast_args(&server, &contract, "text", true))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Estimated ledger close time: 5.000s per ledger (fallback)")
                .and(predicate::str::contains("Velocity note:"))
                .and(predicate::str::contains("getLedgers")),
        );
}

#[tokio::test]
async fn network_dynamic_velocity_reports_get_ledgers_estimate_and_fallback() {
    let archival_xdr = config_entry(ConfigSettingEntry::StateArchival(StateArchivalSettings {
        max_entry_ttl: 6_312_000,
        min_temporary_ttl: 16,
        min_persistent_ttl: 120_960,
        persistent_rent_rate_denominator: 1215,
        temp_rent_rate_denominator: 2430,
        max_entries_to_archive: 100,
        bucket_list_size_window_sample_size: 30,
        bucket_list_window_sample_period: 64,
        eviction_scan_size: 100_000,
        starting_eviction_scan_level: 6,
    }));
    let size_xdr = config_entry(ConfigSettingEntry::ContractDataEntrySizeBytes(65_536));
    let archival_xdr_fallback = archival_xdr.clone();
    let size_xdr_fallback = size_xdr.clone();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"sequence": 100, "protocolVersion": 22}
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"entries": [
                        {"key": "archival", "xdr": archival_xdr, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1},
                        {"key": "size", "xdr": size_xdr, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1}
                    ]}
                })),
                "getLedgers" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"ledgers": velocity_ledgers()}
                })),
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(&server)
        .await;

    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "network",
            "--rpc-url",
            &server.uri(),
            "--format",
            "json",
            "--dynamic-velocity",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["protocol_version"], 22);
    assert_eq!(json["max_entry_ttl"], 6_312_000);
    assert_eq!(json["estimated_ledger_close_seconds"], 4.0);
    assert_eq!(json["velocity_source"], "dynamic");

    let fallback_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"sequence": 100, "protocolVersion": 22}
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"entries": [
                        {"key": "archival", "xdr": archival_xdr_fallback, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1},
                        {"key": "size", "xdr": size_xdr_fallback, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1}
                    ]}
                })),
                "getLedgers" => ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": 1, "result": {"ledgers": []}
                })),
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(&fallback_server)
        .await;
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "network",
            "--rpc-url",
            &fallback_server.uri(),
            "--dynamic-velocity",
        ])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Estimated ledger close time: 5.000s per ledger (fallback)")
                .and(predicate::str::contains("Velocity note:"))
                .and(predicate::str::contains("getLedgers")),
        );
}

#[test]
fn forecast_rejects_invalid_source_without_rpc() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "forecast",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--extend-to",
            "1000",
            "--source",
            "not-an-account",
        ])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("invalid source account"));
}
