use assert_cmd::Command;
use serde_json::{json, Value};
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ConfigSettingEntry, LedgerEntry, LedgerEntryData, LedgerEntryExt, Limits,
    StateArchivalSettings, WriteXdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const TESTNET: &str = "Test SDF Network ; September 2015";

fn config_entry(entry: ConfigSettingEntry) -> String {
    LedgerEntry {
        last_modified_ledger_seq: 1,
        data: LedgerEntryData::ConfigSetting(entry),
        ext: LedgerEntryExt::V0,
    }
    .to_xdr_base64(Limits::none())
    .unwrap()
}

async fn mock_rpc(passphrase: &'static str) -> MockServer {
    let archival = config_entry(ConfigSettingEntry::StateArchival(StateArchivalSettings {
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
    let size = config_entry(ConfigSettingEntry::ContractDataEntrySizeBytes(65_536));
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let result = match body["method"].as_str().unwrap() {
                "getHealth" => json!({"status": "healthy", "latestLedger": 100}),
                "getNetwork" => json!({"passphrase": passphrase, "protocolVersion": 22}),
                "getLatestLedger" => json!({"sequence": 100, "protocolVersion": 22}),
                "getLedgerEntries" => json!({"latestLedger": 100, "entries": [
                    {"key": "archival", "xdr": archival, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1},
                    {"key": "size", "xdr": size, "liveUntilLedgerSeq": 100, "lastModifiedLedgerSeq": 1}
                ]}),
                method => panic!("unexpected method: {method}"),
            };
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
        })
        .mount(&server)
        .await;
    server
}

fn dry_run() -> Command {
    let mut command = Command::cargo_bin("sentinel").unwrap();
    command
        .args(["dry-run", "--format", "json"])
        .env_remove("SOROBAN_RPC_URL");
    command
}

fn report(command: &mut Command, code: i32) -> Value {
    let output = command.assert().code(code);
    serde_json::from_slice(&output.get_output().stdout).unwrap()
}

#[tokio::test]
async fn single_contract_is_ready() {
    let server = mock_rpc(TESTNET).await;
    let contract = Contract([1; 32]).to_string();
    let value = report(
        dry_run().args([contract.as_str(), "--rpc-url", &server.uri(), "--key", "COUNTER"]),
        0,
    );
    assert_eq!(value["ready"], true);
    assert_eq!(value["checks"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn fleet_manifest_lists_every_contract() {
    let server = mock_rpc(TESTNET).await;
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("sentinel.toml");
    let contracts = format!(
        "[[contracts]]\nid = '{}'\n[[contracts]]\nid = '{}'\n",
        Contract([1; 32]),
        Contract([2; 32])
    );
    std::fs::write(
        &manifest,
        format!("[defaults]\nrpc_url = '{}'\n{contracts}", server.uri()),
    )
    .unwrap();
    let value = report(dry_run().arg("--config").arg(&manifest), 0);
    assert_eq!(value["ready"], true);
    // manifest, two contracts, health, passphrase and state archival
    assert_eq!(value["checks"].as_array().unwrap().len(), 6);
}

#[tokio::test]
async fn passphrase_mismatch_is_not_ready() {
    let server = mock_rpc("Public Global Stellar Network ; September 2015").await;
    let contract = Contract([1; 32]).to_string();
    let value = report(dry_run().args([contract.as_str(), "--rpc-url", &server.uri()]), 10);
    assert_eq!(value["ready"], false);
}

#[test]
fn unreachable_rpc_and_bad_input_have_distinct_exit_codes() {
    let contract = Contract([1; 32]).to_string();
    let value = report(
        dry_run().args([contract.as_str(), "--rpc-url", "http://127.0.0.1:1"]),
        11,
    );
    assert_eq!(value["ready"], false);

    let value = report(dry_run().arg("not-a-contract"), 10);
    assert_eq!(value["ready"], false);
}
