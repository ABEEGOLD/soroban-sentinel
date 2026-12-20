use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn alert_test_requires_a_channel() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["alert-test"])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("at least one alert channel"));
}

#[test]
fn alert_test_dry_run_prints_payload_without_sending() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["alert-test", "--webhook-url", "https://example.com/hooks/test", "--alert-kind", "slack", "--dry-run", "--format", "json"])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("[TEST]"))
        .stdout(predicate::str::contains("synthetic alert"));
}

#[tokio::test]
async fn alert_test_delivers_to_multiple_wiremock_channels() {
    let slack = MockServer::start().await;
    let discord = MockServer::start().await;

    Mock::given(method("POST")).and(path("/slack"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&slack)
        .await;
    Mock::given(method("POST")).and(path("/discord"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&discord)
        .await;

    let slack_url = format!("{}/slack", slack.uri());
    let discord_url = format!("{}/discord", discord.uri());

    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args(["alert-test", "--webhook-url", &slack_url, "--alert-kind", "slack", "--alert-teams", &discord_url, "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let result: Value = serde_json::from_slice(&output).unwrap();
    let results = result["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|entry| entry["success"] == true));

    assert_eq!(slack.received_requests().await.unwrap().len(), 1);
    assert_eq!(discord.received_requests().await.unwrap().len(), 1);
}
