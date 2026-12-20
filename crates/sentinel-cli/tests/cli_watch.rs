use std::{fs, process::Command, process::Stdio, time::Duration};

use sentinel_core::adapters::derive_contract_instance_key;
use serde_json::{json, Value};
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONTRACT_BYTES: [u8; 32] = [1; 32];

fn instance_entry(ttl: u32) -> Value {
    let xdr = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(CONTRACT_BYTES)),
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
        "key": derive_contract_instance_key(&CONTRACT_BYTES).unwrap(),
        "xdr": xdr,
        "liveUntilLedgerSeq": ttl,
        "lastModifiedLedgerSeq": 900
    })
}

async fn run_watch(ttl: u32, should_page: bool) {
    let contract_id = stellar_strkey::Contract(CONTRACT_BYTES).to_string();
    let rpc = MockServer::start().await;
    let slack = MockServer::start().await;
    let pagerduty = MockServer::start().await;
    let entry = instance_entry(ttl);
    Mock::given(method("POST"))
        .respond_with(move |request: &wiremock::Request| {
            let call: Value = serde_json::from_slice(&request.body).unwrap();
            let mut response = match call["method"].as_str().unwrap() {
                "getLatestLedger" => {
                    json!({"result": {"sequence": 1000, "protocolVersion": 22}})
                }
                "getLedgers" => json!({"result": {"ledgers": []}}),
                "getLedgerEntries" => {
                    json!({"result": {"latestLedger": 1000, "entries": [entry]}})
                }
                method => panic!("Unexpected RPC method {method}"),
            };
            response["jsonrpc"] = json!("2.0");
            response["id"] = call["id"].clone();
            ResponseTemplate::new(200).set_body_json(response)
        })
        .mount(&rpc)
        .await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&slack)
        .await;
    if should_page {
        Mock::given(method("POST"))
            .and(path("/v2/enqueue"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&pagerduty)
            .await;
    }

    let path =
        std::env::temp_dir().join(format!("sentinel-watch-routes-{}.toml", std::process::id()));
    fs::write(
        &path,
        format!(
            "[defaults]\nrpc_url = '{}'\n\n[[contracts]]\nid = '{contract_id}'\n[[contracts.alert_routes]]\nmin_level = 'warn'\nchannels = ['slack']\n[[contracts.alert_routes]]\nmin_level = 'critical'\nchannels = ['pagerduty']\n",
            rpc.uri()
        ),
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args([
            "watch",
            &contract_id,
            "--config",
            path.to_str().unwrap(),
            "--rpc-url",
            &rpc.uri(),
            "--interval",
            "60",
            "--alert-webhook",
            &slack.uri(),
            "--pagerduty-routing-key",
            "test-routing",
            "--pagerduty-endpoint",
            &format!("{}/v2/enqueue", pagerduty.uri()),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let expected_pd_requests = usize::from(should_page);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let slack_requests = slack.received_requests().await.unwrap_or_default();
            let pd_requests = pagerduty.received_requests().await.unwrap_or_default();
            if !slack_requests.is_empty() && pd_requests.len() >= expected_pd_requests {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("watch did not deliver the expected routed alerts");

    let slack_requests = slack.received_requests().await.unwrap();
    let pd_requests = pagerduty.received_requests().await.unwrap();
    assert_eq!(slack_requests.len(), 1);
    assert_eq!(pd_requests.len(), expected_pd_requests);
    if should_page {
        let payload: Value = serde_json::from_slice(&pd_requests[0].body).unwrap();
        assert_eq!(payload["payload"]["severity"], "critical");
    }
    let slack_payload: Value = serde_json::from_slice(&slack_requests[0].body).unwrap();
    assert!(slack_payload
        .to_string()
        .contains(if should_page { "CRITICAL" } else { "WARN" }));
    child.kill().unwrap();
    child.wait().unwrap();
    fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn warn_routes_to_slack_and_critical_escalates_to_pagerduty_and_slack() {
    run_watch(51_000, false).await;
    run_watch(10_000, true).await;
}
