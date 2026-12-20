use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use predicates::prelude::*;
use sentinel_core::adapters::derive_contract_instance_key;
use serde_json::{json, Value};
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

static NEXT_MANIFEST: AtomicUsize = AtomicUsize::new(0);

struct ManifestFile(PathBuf);

impl ManifestFile {
    fn new(contents: String) -> Self {
        let file = std::env::temp_dir().join(format!(
            "sentinel-watch-{}-{}.toml",
            std::process::id(),
            NEXT_MANIFEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&file, contents).unwrap();
        Self(file)
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("sentinel").unwrap();
        command
            .args([
                "watch",
                "--interval",
                "1",
                "--max-iterations",
                "2",
                "--max-consecutive-failures",
                "1",
                "--config",
            ])
            .arg(&self.0)
            .env_remove("SOROBAN_RPC_URL");
        command
    }
}

impl Drop for ManifestFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn contract(bytes: [u8; 32], name: &str) -> String {
    format!(
        "[[contracts]]\nid = '{}'\nname = '{name}'\n",
        stellar_strkey::Contract(bytes)
    )
}

fn instance_entry(id: [u8; 32], ttl: u32) -> Value {
    let xdr = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(id)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: None,
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    json!({
        "key": derive_contract_instance_key(&id).unwrap(),
        "xdr": xdr,
        "liveUntilLedgerSeq": ttl,
        "lastModifiedLedgerSeq": 900
    })
}

async fn mock_fleet() -> MockServer {
    let server = MockServer::start().await;
    let warning = instance_entry([1; 32], 51_000);
    let critical = instance_entry([2; 32], 10_000);
    let ok = instance_entry([4; 32], 200_000);
    Mock::given(method("POST"))
        .respond_with(move |req: &wiremock::Request| {
            let call: Value = serde_json::from_slice(&req.body).unwrap();
            let response = match call["method"].as_str().unwrap() {
                "getLatestLedger" => json!({"result": {"sequence": 1000, "protocolVersion": 22}}),
                "getLedgers" => json!({"result": {"ledgers": []}}),
                "getLedgerEntries" => {
                    let key = &call["params"]["keys"][0];
                    if let Some(entry) = [&warning, &critical, &ok]
                        .into_iter()
                        .find(|entry| &entry["key"] == key)
                    {
                        json!({"result": {"latestLedger": 1000, "entries": [entry]}})
                    } else {
                        json!({"error": {"code": -32602, "message": "mock RPC failure"}})
                    }
                }
                method => panic!("Unexpected method {method}"),
            };
            let mut response = response;
            response["jsonrpc"] = json!("2.0");
            response["id"] = call["id"].clone();
            ResponseTemplate::new(200).set_body_json(response)
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn polls_even_after_partial_failure() {
    let server = mock_fleet().await;
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}{}{}",
        server.uri(),
        contract([1; 32], "Token"),
        contract([2; 32], "Pool"),
        contract([3; 32], "Offline")
    ));
    let output = manifest
        .command()
        .args(["--format", "json"])
        .assert()
        .success();
    let text = std::str::from_utf8(&output.get_output().stdout).unwrap();
    assert_eq!(text.lines().count(), 2);
    for line in text.lines() {
        let value: Value = serde_json::from_str(line).unwrap();
        let rows = value["contracts"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.iter().filter(|r| r.get("error").is_some()).count(), 1);
    }
}

#[test]
fn validates_targets() {
    let bad = ManifestFile::new("bad = true".into());
    bad.command()
        .assert()
        .failure()
        .stderr(predicate::str::contains("Error"));
    bad.command()
        .arg(stellar_strkey::Contract([1; 32]).to_string())
        .assert()
        .failure();
    Command::cargo_bin("sentinel")
        .unwrap()
        .arg("watch")
        .assert()
        .failure();
}

#[tokio::test]
async fn watch_state_file_prevents_duplicate_alerts_across_restarts() {
    let rpc = MockServer::start().await;
    let webhook = MockServer::start().await;
    let contract_bytes = [8u8; 32];
    let contract = Contract(contract_bytes).to_string();
    let key = derive_contract_instance_key(&contract_bytes).unwrap();
    let xdr = instance_entry(contract_bytes, 1000)["xdr"].clone();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"sequence":100,"protocolVersion":22}}),
                ),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"latestLedger":100,"entries":[{"key":key,"xdr":xdr,"liveUntilLedgerSeq":1000,"lastModifiedLedgerSeq":90}]}}),
                ),
                "getLedgers" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"ledgers":[]}}),
                ),
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(&rpc)
        .await;
    Mock::given(method("POST"))
        .and(path("/hooks/alert"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let state_file = dir.path().join("watch-state.json");
    let webhook_url = format!("{}/hooks/alert", webhook.uri());
    for run in 0..2 {
        Command::cargo_bin("sentinel")
            .unwrap()
            .args([
                "watch",
                &contract,
                "--rpc-url",
                &rpc.uri(),
                "--interval",
                "1",
                "--max-iterations",
                "1",
                "--state-file",
                state_file.to_str().unwrap(),
                "--alert-mattermost",
                &webhook_url,
            ])
            .assert()
            .success();
        let _ = run;
    }
    // State persisted with version 1, and the breaching key alerted only once.
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(state["version"], 1);
    assert!(!state["reported"].as_object().unwrap().is_empty());
    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "duplicate alert fired after restart");
}

#[tokio::test]
async fn watch_corrupted_state_file_warns_and_starts_fresh() {
    let rpc = MockServer::start().await;
    let contract_bytes = [8u8; 32];
    let contract = Contract(contract_bytes).to_string();
    let key = derive_contract_instance_key(&contract_bytes).unwrap();
    let xdr = instance_entry(contract_bytes, 1000)["xdr"].clone();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"sequence":100,"protocolVersion":22}}),
                ),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"latestLedger":100,"entries":[{"key":key,"xdr":xdr,"liveUntilLedgerSeq":1000000,"lastModifiedLedgerSeq":90}]}}),
                ),
                "getLedgers" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"ledgers":[]}}),
                ),
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(&rpc)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let state_file = dir.path().join("watch-state.json");
    std::fs::write(&state_file, "not json at all").unwrap();
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "watch",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--interval",
            "1",
            "--max-iterations",
            "1",
            "--state-file",
            state_file.to_str().unwrap(),
        ])
        .assert()
        .success()
        .get_output()
        .stderr
        .clone();
    assert!(String::from_utf8_lossy(&output).contains("corrupted watch state file"));
    // Fresh valid state was written over the corrupted file.
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(state["version"], 1);
}

/// A window from `from` to `to` minutes relative to the current UTC time.
fn window_around_now(from: i64, to: i64) -> String {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let now = (since_epoch.as_secs() / 60) as i64;
    let clock = |offset: i64| {
        let minute = (now + offset).rem_euclid(1_440);
        format!("{:02}:{:02}", minute / 60, minute % 60)
    };
    format!("{}-{}", clock(from), clock(to))
}

#[tokio::test]
async fn maintenance_window_suppresses_only_warn_alerts_while_active() {
    let rpc = mock_fleet().await;
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}{}",
        rpc.uri(),
        contract([1; 32], "Warning"),
        contract([2; 32], "Critical")
    ));
    for (window, state, alerts) in [
        (window_around_now(-60, 60), "active", 1),
        (window_around_now(120, 180), "inactive", 2),
    ] {
        let webhook = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&webhook)
            .await;
        let expected = format!("Maintenance window: {state}");
        manifest
            .command()
            .args(["--alert-mattermost", &webhook.uri()])
            .args(["--maintenance-window", &window, "--suppress-warn-in-window"])
            .assert()
            .success()
            .stderr(predicate::str::contains(expected));
        assert_eq!(webhook.received_requests().await.unwrap().len(), alerts);
    }
}

#[test]
fn maintenance_window_rejects_malformed_ranges() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .arg("watch")
        .arg(Contract([1; 32]).to_string())
        .args(["--maintenance-window", "25:00-26:00"])
        .assert()
        .code(10);
}
