//! Loading and preflight validation for one-shot contract manifests.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use sentinel_core::adapters::{
    derive_persistent_symbol_key, derive_persistent_xdr_key, parse_contract_id,
};
use sentinel_core::domain::DEFAULT_WARNING_LEDGERS;
use sentinel_core::usecases::ScanRequest;
use serde::Deserialize;

use crate::commands::scan::{resolve_rpc_url, resolve_threshold_config};

const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_CONTRACTS: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    #[serde(default)]
    defaults: Defaults,
    contracts: Vec<toml::Value>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Defaults {
    network: Option<String>,
    rpc_url: Option<String>,
    #[serde(alias = "threshold")]
    warning_threshold: Option<u32>,
    critical_threshold: Option<u32>,
    alert_routes: Option<AlertRoute>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    id: String,
    name: Option<String>,
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    key_xdr: Vec<String>,
    #[serde(alias = "threshold")]
    warning_threshold: Option<u32>,
    critical_threshold: Option<u32>,
    alert_routes: Option<Vec<AlertRoute>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLevel {
    Warn,
    Critical,
    Archived,
}

impl AlertLevel {
    pub fn includes(self, status: sentinel_core::RiskLevel) -> bool {
        use sentinel_core::RiskLevel;

        match self {
            Self::Warn => status >= RiskLevel::Warn,
            Self::Critical => status >= RiskLevel::Critical,
            Self::Archived => status == RiskLevel::Archived,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRoute {
    pub min_level: AlertLevel,
    pub channels: Vec<String>,
}

pub struct ManifestScan {
    pub rpc_url: String,
    pub default_alert_routes: Option<Vec<AlertRoute>>,
    pub contracts: Vec<ContractScan>,
}

pub struct ContractScan {
    pub name: Option<String>,
    pub alert_routes: Option<Vec<AlertRoute>>,
    pub request: ScanRequest,
}

/// Read a bounded manifest and validate the entire fleet before returning scan requests.
pub fn load_manifest(path: &Path, rpc_env: Option<&str>) -> Result<ManifestScan, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take((MAX_FILE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| format!("{}: {error}", path.display()))?;
    parse_manifest(&bytes, rpc_env).map_err(|error| format!("{}: {error}", path.display()))
}

fn parse_manifest(bytes: &[u8], rpc_env: Option<&str>) -> Result<ManifestScan, String> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("manifest exceeds {MAX_FILE_BYTES} bytes"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "manifest must be UTF-8".to_owned())?;
    let raw: Manifest = toml::from_str(text).map_err(|error| error.to_string())?;
    if !(1..=MAX_CONTRACTS).contains(&raw.contracts.len()) {
        return Err(format!(
            "manifest must contain 1 to {MAX_CONTRACTS} contracts"
        ));
    }

    let defaults = raw.defaults;
    let network = defaults.network.as_deref().unwrap_or("testnet");
    if let Some(url) = &defaults.rpc_url {
        resolve_rpc_url(network, Some(url))
            .map_err(|_| "defaults.rpc_url must be a valid HTTP(S) URL".to_owned())?;
    }
    let endpoint = rpc_env.or(defaults.rpc_url.as_deref());
    let rpc_url = resolve_rpc_url(network, endpoint).map_err(|error| {
        if rpc_env.is_some() {
            "SOROBAN_RPC_URL must be a valid HTTP(S) URL".to_owned()
        } else {
            format!("defaults: {error}")
        }
    })?;
    let warning = defaults
        .warning_threshold
        .unwrap_or(DEFAULT_WARNING_LEDGERS);
    resolve_threshold_config(warning, defaults.critical_threshold)
        .map_err(|error| format!("defaults: {error}"))?;
    validate_alert_route(defaults.alert_routes.as_ref(), "defaults.alert_routes")?;

    let contracts = raw
        .contracts
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let label = value.get("id").and_then(toml::Value::as_str).map_or_else(
                || format!("contracts[{}]", index + 1),
                |id| format!("contract {id}"),
            );
            let result = (|| -> Result<ContractScan, String> {
                let contract: Contract = value
                    .try_into()
                    .map_err(|e: toml::de::Error| e.to_string())?;
                let id = parse_contract_id(&contract.id).map_err(|e| e.to_string())?;
                let thresholds = resolve_threshold_config(
                    contract.warning_threshold.unwrap_or(warning),
                    contract.critical_threshold.or(defaults.critical_threshold),
                )?;
                validate_alert_routes(contract.alert_routes.as_deref(), "contracts.alert_routes")?;
                for key in &contract.keys {
                    derive_persistent_symbol_key(&id, key)
                        .map_err(|error| format!("keys entry {key:?}: {error}"))?;
                }
                for (index, key) in contract.key_xdr.iter().enumerate() {
                    derive_persistent_xdr_key(&id, key)
                        .map_err(|error| format!("key_xdr[{}]: {error}", index + 1))?;
                }
                Ok(ContractScan {
                    name: contract.name,
                    alert_routes: contract.alert_routes,
                    request: ScanRequest::new(contract.id)
                        .with_network(network)
                        .with_threshold_config(thresholds)
                        .with_persistent_symbols(contract.keys)
                        .with_persistent_xdr_keys(contract.key_xdr),
                })
            })();
            result.map_err(|error| format!("{label}: {error}"))
        })
        .collect::<Result<_, _>>()?;

    Ok(ManifestScan {
        rpc_url,
        default_alert_routes: defaults.alert_routes.map(|route| vec![route]),
        contracts,
    })
}

fn validate_alert_routes(routes: Option<&[AlertRoute]>, field: &str) -> Result<(), String> {
    let Some(routes) = routes else {
        return Ok(());
    };
    for (index, route) in routes.iter().enumerate() {
        let label = format!("{field}[{}]", index + 1);
        validate_alert_route(Some(route), &label)?;
    }
    Ok(())
}

fn validate_alert_route(route: Option<&AlertRoute>, field: &str) -> Result<(), String> {
    let Some(route) = route else {
        return Ok(());
    };
    if route.channels.is_empty() {
        return Err(format!(
            "{field}.channels must contain at least one channel"
        ));
    }
    for channel in &route.channels {
        if !matches!(
            channel.as_str(),
            "slack" | "discord" | "pagerduty" | "opsgenie" | "datadog"
        ) {
            return Err(format!(
                "{field}.channels contains an unsupported channel; use a channel name, not a URL or credential"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    #[test]
    fn example_config_parses_and_resolves_overrides() {
        let config = parse_manifest(
            include_bytes!("../../../sentinel.example.toml"),
            Some("https://rpc.example.com"),
        )
        .unwrap();
        assert_eq!(config.rpc_url, "https://rpc.example.com");
        assert_eq!(config.contracts.len(), 2);
        assert_eq!(config.contracts[0].name.as_deref(), Some("Token"));
        assert_eq!(config.contracts[0].request.persistent_symbols, ["COUNTER"]);
        let pool = &config.contracts[1].request;
        assert_eq!(pool.network.as_deref(), Some("testnet"));
        assert_eq!(pool.threshold_config.warning_ledgers, 86400);
        assert_eq!(pool.threshold_config.critical_ledgers, 17280);
    }

    #[test]
    fn invalid_contract_fields_and_keys_include_contract_id() {
        for (line, expected) in [
            ("unexpected = 1", "unknown field"),
            ("warning_threshold = 0", "Warning threshold"),
            ("critical_threshold = 999999", "Critical threshold"),
            ("key_xdr = ['invalid!']", "key_xdr[1]"),
        ] {
            let input = format!("[[contracts]]\nid = '{ID}'\n{line}");
            let error = parse_manifest(input.as_bytes(), None).err().unwrap();
            assert!(error.contains(ID), "{error}");
            assert!(error.contains(expected), "{error}");
        }
        let error = parse_manifest(b"[[contracts]]\nid = 'bad-id'", None)
            .err()
            .unwrap();
        assert!(error.contains("bad-id"), "{error}");
    }

    #[test]
    fn manifest_bounds_and_default_fields_are_validated() {
        let oversized = vec![b' '; MAX_FILE_BYTES + 1];
        let contract = format!("[[contracts]]\nid = '{ID}'\n");
        let too_many = contract.repeat(MAX_CONTRACTS + 1);
        for (input, expected) in [
            (oversized.as_slice(), "exceeds"),
            (too_many.as_bytes(), "1 to 100"),
            (b"contracts = []".as_slice(), "1 to 100"),
            (
                b"contracts = []\nunknown = true".as_slice(),
                "unknown field",
            ),
        ] {
            let error = parse_manifest(input, None).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
        let unknown_default = format!("[defaults]\nunknown = true\n{contract}");
        let error = parse_manifest(unknown_default.as_bytes(), None)
            .err()
            .unwrap();
        assert!(error.contains("unknown field"), "{error}");
    }

    #[test]
    fn alert_routes_parse_and_reject_unknown_or_secret_values() {
        let input = format!(
            "[defaults]\n[defaults.alert_routes]\nmin_level = 'critical'\nchannels = ['slack', 'pagerduty']\n\n[[contracts]]\nid = '{ID}'\n[[contracts.alert_routes]]\nmin_level = 'warn'\nchannels = ['slack']\n"
        );
        let manifest = parse_manifest(input.as_bytes(), None).unwrap();
        assert_eq!(
            manifest.default_alert_routes.as_ref().unwrap()[0].channels,
            ["slack", "pagerduty"]
        );
        assert_eq!(
            manifest.contracts[0].alert_routes.as_ref().unwrap()[0].min_level,
            AlertLevel::Warn
        );

        for channel in [
            "unknown",
            "https://hooks.example.invalid/token",
            "xoxb-secret",
        ] {
            let input = format!(
                "[[contracts]]\nid = '{ID}'\n[[contracts.alert_routes]]\nmin_level = 'warn'\nchannels = ['{channel}']\n"
            );
            let error = parse_manifest(input.as_bytes(), None).err().unwrap();
            assert!(error.contains("channel name"), "{error}");
            assert!(!error.contains(channel), "{error}");
        }
    }
}
