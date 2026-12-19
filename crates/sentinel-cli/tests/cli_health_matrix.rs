use assert_cmd::Command;
use sentinel_cli::commands::health_matrix::health_score;
use sentinel_core::adapters::derive_contract_instance_key;
use sentinel_core::domain::{Durability, EntryType, RiskLevel};
use sentinel_core::usecases::{StorageEntryReport, TTLReport};
use serde_json::{json, Value};
use stellar_xdr::curr::*;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn score_uses_documented_weights_and_status_caps() {
    let mut report = TTLReport {
        contract_id: stellar_strkey::Contract([1; 32]).to_string(),
        network: "testnet".into(),
        latest_ledger: 100,
        ledger_velocity_seconds: 5.0,
        entries: vec![StorageEntryReport::new(
            "key",
            EntryType::PersistentData,
            Durability::Persistent,
            500,
            150,
            50,
            250.0,
            250.0 / 86400.0,
            RiskLevel::Warn,
        )],
        overall_status: RiskLevel::Warn,
        archival_recommendations: vec![],
        sac_asset_info: None,
        burn_rate: Default::default(),
        contract_code_hash: None,
        contract_bytecode_size: None,
        contract_upgrade: None,
    };
    // 60*(50/100) + 20*(1-500/1000) + 20*(1-1/10) = 58.
    assert_eq!(health_score(&report, 100, 10, 1000), 58);
    report.overall_status = RiskLevel::Critical;
    assert_eq!(health_score(&report, 100, 10, 1000), 40);
    report.overall_status = RiskLevel::Archived;
    assert_eq!(health_score(&report, 100, 10, 1000), 0);
}

async fn fleet() -> (MockServer, tempfile::NamedTempFile) {
    let server = MockServer::start().await;
    let values: Vec<Value> = [(1_u8, 201000), (2, 51000), (3, 10000)]
        .into_iter()
        .map(|(id, ttl)| {
            let data = LedgerEntryData::ContractData(ContractDataEntry {
                ext: ExtensionPoint::V0,
                contract: ScAddress::Contract(Hash([id; 32])),
                key: ScVal::LedgerKeyContractInstance,
                durability: ContractDataDurability::Persistent,
                val: ScVal::ContractInstance(ScContractInstance {
                    executable: ContractExecutable::StellarAsset,
                    storage: None,
                }),
            });
            json!({
                "key": derive_contract_instance_key(&[id; 32]).unwrap(),
                "xdr": data.to_xdr_base64(Limits::none()).unwrap(),
                "liveUntilLedgerSeq": ttl,
                "lastModifiedLedgerSeq": 900
            })
        })
        .collect();
    Mock::given(method("POST"))
        .respond_with(move |request: &wiremock::Request| {
            let call: Value = serde_json::from_slice(&request.body).unwrap();
            if call["method"] == "getLedgerEntries"
                && call["params"]["keys"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(derive_contract_instance_key(&[4; 32]).unwrap()))
            {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": call["id"],
                    "error": {"code": -32602, "message": "fixture RPC failure"}
                }));
            }
            let result = match call["method"].as_str().unwrap() {
                "getLatestLedger" => json!({"sequence": 1000, "protocolVersion": 22}),
                "getLedgers" => json!({"ledgers": []}),
                "getLedgerEntries" => {
                    let keys = call["params"]["keys"].as_array().unwrap();
                    let entries: Vec<_> = values
                        .iter()
                        .filter(|entry| keys.contains(&entry["key"]))
                        .collect();
                    json!({"entries": entries, "latestLedger": 1000})
                }
                _ => panic!("unexpected method"),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": call["id"], "result": result
            }))
        })
        .mount(&server)
        .await;
    let manifest = tempfile::NamedTempFile::new().unwrap();
    let mut text = format!("[defaults]\nrpc_url='{}'\n", server.uri());
    for (id, name) in [(1_u8, "Healthy"), (2, "Warning"), (3, "Critical")] {
        text.push_str(&format!(
            "[[contracts]]\nid='{}'\nname='{name}'\n",
            stellar_strkey::Contract([id; 32])
        ));
    }
    std::fs::write(manifest.path(), text).unwrap();
    (server, manifest)
}

#[tokio::test]
async fn binary_renders_all_columns_and_filters_failing_scores() {
    let (_server, manifest) = fleet().await;
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["health-matrix", "--manifest"])
        .arg(manifest.path())
        .env_remove("SOROBAN_RPC_URL")
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    for label in [
        "Contract",
        "Health Score",
        "Entries",
        "Closest Cliff",
        "Daily Rent Est",
        "Status",
        "Healthy",
        "Warning",
        "Critical",
        "n/a",
    ] {
        assert!(text.contains(label), "{text}");
    }
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["health-matrix", "--manifest"])
        .arg(manifest.path())
        .args([
            "--min-score",
            "70",
            "--rent-fee-per-kib",
            "1000",
            "--rent-denominator",
            "10",
        ])
        .env_remove("SOROBAN_RPC_URL")
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let filtered = String::from_utf8(output).unwrap();
    assert!(!filtered.contains("Healthy"));
    assert!(filtered.contains("Warning"));
    assert!(filtered.contains("Critical"));
    assert!(filtered.contains("stroops"));
}

#[test]
fn invalid_score_filter_and_incomplete_rent_parameters_are_rejected() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "health-matrix",
            "--manifest",
            "missing",
            "--min-score",
            "101",
        ])
        .assert()
        .code(10);
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "health-matrix",
            "--manifest",
            "missing",
            "--rent-fee-per-kib",
            "1",
        ])
        .assert()
        .code(10);
}

#[tokio::test]
async fn rpc_failure_stays_visible_when_filter_hides_healthy_contracts() {
    let (_server, manifest) = fleet().await;
    use std::io::Write;
    let mut append = std::fs::OpenOptions::new()
        .append(true)
        .open(manifest.path())
        .unwrap();
    writeln!(
        append,
        "[[contracts]]\nid='{}'\nname='Unavailable'",
        stellar_strkey::Contract([4; 32])
    )
    .unwrap();
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["health-matrix", "--manifest"])
        .arg(manifest.path())
        .args(["--min-score", "0"])
        .env_remove("SOROBAN_RPC_URL")
        .assert()
        .code(11)
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Unavailable"));
    assert!(text.contains("UNKNOWN"));
    assert!(!text.contains("Healthy"));
}

fn healthy_manifest(server: &MockServer, name: &str) -> tempfile::NamedTempFile {
    let manifest = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        manifest.path(),
        format!(
            "[defaults]\nrpc_url='{}'\n[[contracts]]\nid='{}'\nname='{name}'\n",
            server.uri(),
            stellar_strkey::Contract([1; 32])
        ),
    )
    .unwrap();
    manifest
}

fn run_health(manifest: &std::path::Path, extra: Vec<String>) -> (i32, String) {
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["health-matrix", "--manifest"])
        .arg(manifest)
        .args(&extra)
        .env_remove("SOROBAN_RPC_URL")
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}

#[tokio::test]
async fn baseline_regression_detection_and_exit_code() {
    let (server, _fleet_manifest) = fleet().await;
    let manifest = healthy_manifest(&server, "Healthy");
    let healthy_id = stellar_strkey::Contract([1; 32]).to_string();
    let removed_id = stellar_strkey::Contract([9; 32]).to_string();

    // A prior `--format json` report becomes the baseline, with one extra
    // contract that has since left the fleet.
    let (code, stdout) = run_health(manifest.path(), strings(&["--format", "json"]));
    assert_eq!(code, 0, "{stdout}");
    let mut baseline: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(baseline["contracts"][0]["contract_id"], healthy_id);
    assert!(baseline["fleet_score"].as_f64().unwrap() > 0.0);
    baseline["contracts"].as_array_mut().unwrap().push(json!({
        "contract": "Gone", "contract_id": removed_id, "health_score": 90,
        "entries": 1, "closest_cliff_days": 10.0,
        "daily_rent_est": "n/a", "status": "OK"
    }));
    let baseline_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(baseline_file.path(), baseline.to_string()).unwrap();
    let baseline_path = baseline_file.path().to_str().unwrap().to_string();

    // A tighter storage budget drops the score: delta, fleet delta, the
    // removed contract and the regression list all show it, but without
    // --fail-on-regression the healthy status still exits 0.
    let regressed = vec![
        "--format".into(),
        "json".into(),
        "--baseline".into(),
        baseline_path.clone(),
        "--storage-budget-bytes".into(),
        "1".into(),
    ];
    let (code, stdout) = run_health(manifest.path(), regressed.clone());
    assert_eq!(code, 0, "{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert!(report["contracts"][0]["delta"].as_i64().unwrap() < 0);
    assert!(report["baseline"]["fleet_delta"].as_f64().unwrap() < 0.0);
    assert_eq!(report["baseline"]["new_contracts"], json!([]));
    assert_eq!(report["baseline"]["removed_contracts"], json!([removed_id]));
    let regressions = report["baseline"]["regressions"].as_array().unwrap();
    assert!(regressions.contains(&json!(healthy_id)));
    assert!(regressions.contains(&json!(removed_id)));

    // --fail-on-regression turns the same run into exit code 2.
    let mut failing = regressed;
    failing.push("--fail-on-regression".into());
    let (code, _) = run_health(manifest.path(), failing);
    assert_eq!(code, 2);

    // A contract absent from the baseline is new, not a regression.
    let empty = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(empty.path(), r#"{"contracts":[],"fleet_score":null}"#).unwrap();
    let (code, stdout) = run_health(
        manifest.path(),
        vec![
            "--format".into(),
            "json".into(),
            "--baseline".into(),
            empty.path().to_str().unwrap().into(),
            "--fail-on-regression".into(),
        ],
    );
    assert_eq!(code, 0, "{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["baseline"]["new_contracts"], json!([healthy_id]));
    assert_eq!(report["baseline"]["regressions"], json!([]));

    // An unreadable baseline is an invalid-args error.
    let (code, _) = run_health(
        manifest.path(),
        strings(&["--baseline", "/nonexistent/baseline.json"]),
    );
    assert_eq!(code, 10);
}

#[tokio::test]
async fn markdown_and_csv_exporters() {
    let (server, _fleet_manifest) = fleet().await;
    // A comma in the label exercises RFC 4180 quoting in CSV output.
    let manifest = healthy_manifest(&server, "Acme, Inc");

    let (code, stdout) = run_health(manifest.path(), strings(&["--format", "markdown"]));
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.starts_with(
        "| Contract | Health Score | Entries | Closest Cliff | Daily Rent Est | Status |\n| --- |"
    ));
    assert!(stdout.contains("| Acme, Inc |"));
    assert!(!stdout.contains("Delta"));

    let (code, stdout) = run_health(manifest.path(), strings(&["--format", "csv"]));
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.starts_with(
        "contract,contract_id,health_score,entries,closest_cliff_days,daily_rent_est,status\r\n"
    ));
    assert!(stdout.contains("\"Acme, Inc\""), "{stdout}");

    // With a baseline, both exporters gain a signed delta column.
    let (_, json_out) = run_health(manifest.path(), strings(&["--format", "json"]));
    let baseline_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(baseline_file.path(), &json_out).unwrap();
    let baseline_path = baseline_file.path().to_str().unwrap().to_string();
    let compared = |format: &str| {
        vec![
            "--format".into(),
            format.into(),
            "--baseline".into(),
            baseline_path.clone(),
            "--storage-budget-bytes".into(),
            "1".into(),
        ]
    };
    let (_, stdout) = run_health(manifest.path(), compared("json"));
    let delta = serde_json::from_str::<Value>(&stdout).unwrap()["contracts"][0]["delta"]
        .as_i64()
        .unwrap();
    assert!(delta < 0);

    let (code, stdout) = run_health(manifest.path(), compared("markdown"));
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("| Status | Delta |"), "{stdout}");
    assert!(stdout.contains(&format!("| {delta:+} |")), "{stdout}");
    assert!(stdout.contains("Fleet score:"), "{stdout}");
    assert!(stdout.contains("Removed contracts: none"), "{stdout}");

    let (code, stdout) = run_health(manifest.path(), compared("csv"));
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains(",status,delta\r\n"), "{stdout}");
    assert!(stdout.contains(&format!(",{delta:+}\r\n")), "{stdout}");
}

#[tokio::test]
async fn output_writes_report_to_disk() {
    let (server, _fleet_manifest) = fleet().await;
    let manifest = healthy_manifest(&server, "Healthy");
    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("report.md");
    let (code, stdout) = run_health(
        manifest.path(),
        vec![
            "--format".into(),
            "markdown".into(),
            "--output".into(),
            out_path.to_str().unwrap().into(),
        ],
    );
    assert_eq!(code, 0);
    assert!(stdout.is_empty(), "{stdout}");
    let written = std::fs::read_to_string(&out_path).unwrap();
    assert!(written.contains("| Contract | Health Score |"), "{written}");
    assert!(written.contains("| Healthy |"), "{written}");

    let (code, _) = run_health(
        manifest.path(),
        strings(&["--output", "/nonexistent-dir/report.md"]),
    );
    assert_eq!(code, 10);
}
