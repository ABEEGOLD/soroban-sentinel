use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use predicates::prelude::*;
use sentinel_core::adapters::derive_contract_instance_key;
use serde_json::{json, Value};
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::method;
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
