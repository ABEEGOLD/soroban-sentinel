use assert_cmd::Command;
use sentinel_core::derive_contract_instance_key;
use serde_json::Value;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn instance_xdr(contract: [u8; 32]) -> String {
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

#[tokio::test]
async fn watch_state_file_prevents_duplicate_alerts_across_restarts() {
    let rpc = MockServer::start().await;
    let webhook = MockServer::start().await;
    let contract_bytes = [8u8; 32];
    let contract = Contract(contract_bytes).to_string();
    let key = derive_contract_instance_key(&contract_bytes).unwrap();
    let xdr = instance_xdr(contract_bytes);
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
    let xdr = instance_xdr(contract_bytes);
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
