use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_json, method},
    Mock, MockServer, ResponseTemplate,
};

async fn respond(server: &MockServer, name: &str, result: Value) {
    Mock::given(method("POST"))
        .and(body_json(
            json!({"jsonrpc":"2.0","id":1,"method":name,"params":{}}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc":"2.0","id":1,"result":result})),
        )
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_doctor_endpoint(
    server: &MockServer,
    health: Value,
    passphrase: &str,
    protocol: u32,
) {
    respond(server, "getHealth", health).await;
    respond(
        server,
        "getLatestLedger",
        json!({"sequence":42,"protocolVersion":protocol}),
    )
    .await;
    respond(
        server,
        "getNetwork",
        json!({"passphrase":passphrase,"protocolVersion":protocol}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_reports_healthy_endpoint_and_rejects_wrong_network_or_protocol() {
    for (network, passphrase, protocol, success) in [
        ("testnet", "Test SDF Network ; September 2015", 22, true),
        (
            "mainnet",
            "Public Global Stellar Network ; September 2015",
            22,
            true,
        ),
        (
            "futurenet",
            "Test SDF Future Network ; October 2022",
            22,
            true,
        ),
        ("mainnet", "Test SDF Network ; September 2015", 22, false),
        ("testnet", "Test SDF Network ; September 2015", 19, false),
    ] {
        let server = MockServer::start().await;
        mount_doctor_endpoint(
            &server,
            json!({"status":"healthy","latestLedger":42}),
            passphrase,
            protocol,
        )
        .await;
        cargo_bin_cmd!("sentinel")
            .args(["doctor", "--rpc-url", &server.uri(), "--network", network])
            .assert()
            .code(i32::from(!success))
            .stdout(
                predicate::str::contains("42")
                    .and(predicate::str::contains("ms round trip"))
                    .and(predicate::str::contains(if success {
                        "PASS"
                    } else {
                        "FAIL"
                    })),
            );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_json_reports_structured_healthy_checks() {
    let server = MockServer::start().await;
    mount_doctor_endpoint(
        &server,
        json!({"status":"healthy","latestLedger":42}),
        "Test SDF Network ; September 2015",
        22,
    )
    .await;
    let output = cargo_bin_cmd!("sentinel")
        .args(["doctor", "--rpc-url", &server.uri(), "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["healthy"], true);
    let checks = json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    for check in checks {
        assert_eq!(check["status"], "pass");
        assert!(check["name"].is_string());
        assert!(check["latency_ms"].is_u64());
        assert!(check["detail"].is_string());
        assert!(check["remediation"].is_null());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_json_reports_degraded_checks_with_remediation() {
    let server = MockServer::start().await;
    mount_doctor_endpoint(
        &server,
        json!({"status":"unhealthy","latestLedger":0}),
        "Test SDF Network ; September 2015",
        19,
    )
    .await;
    let output = cargo_bin_cmd!("sentinel")
        .args([
            "doctor",
            "--rpc-url",
            &server.uri(),
            "--network",
            "mainnet",
            "--format",
            "json",
        ])
        .assert()
        .code(1)
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["healthy"], false);
    let checks = json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    let rpc_health = checks
        .iter()
        .find(|check| check["name"] == "RPC health")
        .unwrap();
    assert_eq!(rpc_health["status"], "fail");
    assert!(rpc_health["remediation"]
        .as_str()
        .unwrap()
        .contains("getHealth"));
    let passphrase = checks
        .iter()
        .find(|check| check["name"] == "Network passphrase")
        .unwrap();
    assert_eq!(passphrase["status"], "fail");
    assert!(passphrase["remediation"]
        .as_str()
        .unwrap()
        .contains("--network"));
    let protocol = checks
        .iter()
        .find(|check| check["name"] == "Protocol")
        .unwrap();
    assert_eq!(protocol["status"], "fail");
    assert!(protocol["remediation"]
        .as_str()
        .unwrap()
        .contains("protocol"));
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_text_fix_suggestions_prints_failed_check_hints() {
    let server = MockServer::start().await;
    mount_doctor_endpoint(
        &server,
        json!({"status":"healthy","latestLedger":42}),
        "Test SDF Network ; September 2015",
        19,
    )
    .await;
    cargo_bin_cmd!("sentinel")
        .args(["doctor", "--rpc-url", &server.uri(), "--fix-suggestions"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("FAIL")
                .and(predicate::str::contains("Fix suggestions:"))
                .and(predicate::str::contains("SOROBAN_RPC_URL")),
        );
}

#[test]
fn doctor_rejects_invalid_format_with_invalid_args_exit_code() {
    cargo_bin_cmd!("sentinel")
        .args(["doctor", "--format", "xml"])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("invalid value"));
}

#[test]
fn doctor_bad_rpc_url_exits_one() {
    cargo_bin_cmd!("sentinel")
        .args(["doctor", "--rpc-url", "file:///tmp/example"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("RPC configuration"));
}
