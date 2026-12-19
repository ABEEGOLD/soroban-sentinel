//! Integration tests for `sentinel deps` against a wiremock Soroban RPC.
//!
//! Fixture contracts are identified by a repeated byte (1, 2, 3, ...); each
//! one's instance storage references the next, forming chains/cycles the
//! BFS traversal must discover, bound, and deduplicate.

use std::collections::HashMap;

use assert_cmd::Command;
use sentinel_core::derive_contract_instance_key;
use serde_json::Value;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScMap, ScMapEntry, ScSymbol, ScVal,
    ScVec, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LATEST_LEDGER: u32 = 1_000;
const LIVE_UNTIL: u32 = 1_000_000;

fn contract(byte: u8) -> String {
    Contract([byte; 32]).to_string()
}

fn sym(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(s.try_into().unwrap()))
}

/// Instance-entry XDR for contract `byte` referencing each of `refs`.
fn instance_xdr(byte: u8, refs: &[u8]) -> String {
    let deps = ScVal::Vec(Some(ScVec(
        refs.iter()
            .map(|r| ScVal::Address(ScAddress::Contract(Hash([*r; 32]))))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    )));
    let storage = ScMap(
        vec![ScMapEntry {
            key: sym("DEPS"),
            val: deps,
        }]
        .try_into()
        .unwrap(),
    );
    LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash([byte; 32])),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash([1u8; 32])),
            storage: Some(storage),
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// Starts a mock RPC serving `getLatestLedger` and `getLedgerEntries` for
/// the given `(contract byte, referenced bytes)` fixture graph. Unknown keys
/// are omitted from the response, like a real RPC omits missing entries.
async fn start_rpc(fixtures: &[(u8, &[u8])]) -> MockServer {
    let entries: HashMap<String, String> = fixtures
        .iter()
        .map(|(byte, refs)| {
            (
                derive_contract_instance_key(&[*byte; 32]).unwrap(),
                instance_xdr(*byte, refs),
            )
        })
        .collect();
    let rpc = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {"sequence": LATEST_LEDGER, "protocolVersion": 22}
                })),
                "getLedgerEntries" => {
                    let keys = body["params"]["keys"].as_array().unwrap();
                    let found: Vec<Value> = keys
                        .iter()
                        .filter_map(|k| {
                            let key = k.as_str().unwrap();
                            entries.get(key).map(|xdr| {
                                serde_json::json!({
                                    "key": key, "xdr": xdr,
                                    "liveUntilLedgerSeq": LIVE_UNTIL,
                                    "lastModifiedLedgerSeq": 100
                                })
                            })
                        })
                        .collect();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0", "id": 1,
                        "result": {"latestLedger": LATEST_LEDGER, "entries": found}
                    }))
                }
                other => panic!("unexpected RPC method {other}"),
            }
        })
        .mount(&rpc)
        .await;
    rpc
}

fn run_deps(rpc: &MockServer, extra_args: &[&str]) -> Vec<u8> {
    let mut args: Vec<String> = vec![
        "deps".to_string(),
        contract(1),
        "--rpc-url".to_string(),
        rpc.uri(),
    ];
    args.extend(extra_args.iter().map(|a| a.to_string()));
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(&args)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone()
}

#[tokio::test]
async fn deps_multi_hop_discovery_json_default_depth() {
    // 1 -> 2 -> 3 -> 4 with the default depth of 2: 4 must not appear.
    let rpc = start_rpc(&[(1, &[2]), (2, &[3]), (3, &[4]), (4, &[])]).await;
    let output = run_deps(&rpc, &["--format", "json"]);
    let report: Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(report["root"], contract(1));
    assert_eq!(report["max_depth"], 2);
    assert_eq!(report["latest_ledger"], LATEST_LEDGER);
    assert_eq!(report["has_cycle"], false);
    let nodes = report["nodes"].as_array().unwrap();
    let ids: Vec<&str> = nodes
        .iter()
        .map(|n| n["contract_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![contract(1), contract(2), contract(3)]);
    assert_eq!(nodes[2]["depth"], 2);
    assert_eq!(nodes[2]["expanded"], false);
    assert_eq!(nodes[0]["dependencies"][0], contract(2));
    assert!(nodes.iter().all(|n| n["found"] == true));
    assert!(nodes.iter().all(|n| n["ttl_risk"] == "OK"));
    let edges = report["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0]["from"], contract(1));
    assert_eq!(edges[0]["to"], contract(2));
    assert_eq!(edges[1]["to"], contract(3));
}

#[tokio::test]
async fn deps_depth_three_reaches_third_hop_text() {
    let rpc = start_rpc(&[(1, &[2]), (2, &[3]), (3, &[4]), (4, &[])]).await;
    let output = run_deps(&rpc, &["--depth", "3"]);
    let text = String::from_utf8(output).unwrap();
    for byte in [1u8, 2, 3, 4] {
        assert!(text.contains(&contract(byte)), "missing {byte} in:\n{text}");
    }
    assert!(text.contains("ttl_risk=OK"));
    // Indented tree: deeper hops are indented further.
    assert!(text.contains(&format!("\n      {}", contract(4))));
}

#[tokio::test]
async fn deps_cycle_terminates_and_is_flagged() {
    // 1 -> 2 -> 1: traversal must terminate with each node once.
    let rpc = start_rpc(&[(1, &[2]), (2, &[1])]).await;
    let output = run_deps(&rpc, &["--depth", "5", "--format", "json"]);
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(report["has_cycle"], true);
    let edges = report["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0]["cycle"], false);
    assert_eq!(edges[1]["from"], contract(2));
    assert_eq!(edges[1]["to"], contract(1));
    assert_eq!(edges[1]["cycle"], true);
}

#[tokio::test]
async fn deps_mermaid_and_dot_output() {
    let rpc = start_rpc(&[(1, &[2]), (2, &[1])]).await;

    let mermaid = String::from_utf8(run_deps(&rpc, &["--format", "mermaid"])).unwrap();
    assert!(mermaid.starts_with("graph TD\n"), "{mermaid}");
    assert!(mermaid.contains(&contract(1)), "{mermaid}");
    assert!(mermaid.contains("n0 --> n1"), "{mermaid}");
    assert!(mermaid.contains("n1 -.->|cycle| n0"), "{mermaid}");

    let dot = String::from_utf8(run_deps(&rpc, &["--format", "dot"])).unwrap();
    assert!(dot.starts_with("digraph deps {"), "{dot}");
    assert!(
        dot.contains(&format!("\"{}\" -> \"{}\";", contract(1), contract(2))),
        "{dot}"
    );
    assert!(
        dot.contains(&format!(
            "\"{}\" -> \"{}\" [style=dashed, label=\"cycle\"];",
            contract(2),
            contract(1)
        )),
        "{dot}"
    );
}

#[tokio::test]
async fn deps_no_ttl_risk_skips_risk_status() {
    let rpc = start_rpc(&[(1, &[2]), (2, &[])]).await;
    let output = run_deps(&rpc, &["--format", "json", "--no-ttl-risk"]);
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["latest_ledger"], Value::Null);
    assert!(report["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|n| n["ttl_risk"].is_null()));
    // No getLatestLedger call should have been made.
    let requests = rpc.received_requests().await.unwrap();
    assert!(requests.iter().all(|r| {
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        body["method"] == "getLedgerEntries"
    }));
}

#[tokio::test]
async fn deps_rejects_out_of_range_depth_before_rpc() {
    let rpc = start_rpc(&[(1, &[2]), (2, &[])]).await;
    for depth in ["0", "6"] {
        let assert = Command::cargo_bin("sentinel")
            .unwrap()
            .args([
                "deps",
                &contract(1),
                "--rpc-url",
                &rpc.uri(),
                "--depth",
                depth,
            ])
            .assert()
            .code(10);
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
        assert!(stderr.contains("depth"), "depth {depth}: {stderr}");
    }
    let requests = rpc.received_requests().await.unwrap();
    assert!(
        requests.is_empty(),
        "depth rejection must happen before any RPC call, got {} request(s)",
        requests.len()
    );
}
