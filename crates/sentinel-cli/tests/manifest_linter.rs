use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use predicates::prelude::*;

const CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
static NEXT_MANIFEST: AtomicUsize = AtomicUsize::new(0);

fn manifest(contents: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "sentinel-manifest-linter-{}-{}.toml",
        std::process::id(),
        NEXT_MANIFEST.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, contents).unwrap();
    path
}

#[test]
fn rejects_unknown_and_secret_values_in_route_channels_before_rpc() {
    for channel in [
        "unknown",
        "https://hooks.example.invalid/token",
        "xoxb-secret",
    ] {
        let path = manifest(&format!(
            "[[contracts]]\nid = '{CONTRACT}'\n[[contracts.alert_routes]]\nmin_level = 'warn'\nchannels = ['{channel}']\n"
        ));
        Command::cargo_bin("sentinel")
            .unwrap()
            .args(["check", "--config"])
            .arg(&path)
            .assert()
            .code(10)
            .stderr(predicate::str::contains("channel name"))
            .stderr(predicate::str::contains(channel).not());
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn rejects_invalid_route_levels_and_empty_channels() {
    for (route, message) in [
        ("min_level = 'urgent'\nchannels = ['slack']", "min_level"),
        ("min_level = 'warn'\nchannels = []", "at least one channel"),
    ] {
        let path = manifest(&format!(
            "[[contracts]]\nid = '{CONTRACT}'\n[[contracts.alert_routes]]\n{route}\n"
        ));
        Command::cargo_bin("sentinel")
            .unwrap()
            .args(["check", "--config"])
            .arg(&path)
            .assert()
            .code(10)
            .stderr(predicate::str::contains(message));
        fs::remove_file(path).unwrap();
    }
}
