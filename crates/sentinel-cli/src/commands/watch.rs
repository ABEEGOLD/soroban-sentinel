use std::{collections::HashSet, time::Duration};

use sentinel_core::{AlertKind, AlertMinLevel, AlertNotifier, RiskLevel, WebhookAlertNotifier};

use crate::{
    alerts::{
        datadog::{DatadogAdapter, DatadogSite},
        incident::{IncidentDispatcher, Provider},
    },
    args::WatchArgs,
    commands::{scan::prepare_scan, EXIT_INVALID_ARGS},
    config::{load_manifest, AlertRoute},
    formatters::{render_json, render_text_with_options},
};

pub async fn run_watch(args: WatchArgs) -> i32 {
    if args.scan.baseline.is_some() || args.scan.fail_on_regression {
        eprintln!("Error: baseline comparison is available with sentinel scan");
        return EXIT_INVALID_ARGS;
    }
    let format = args.scan.format.to_ascii_lowercase();
    if !matches!(format.as_str(), "json" | "text") {
        eprintln!("Error: --format must be text or json");
        return EXIT_INVALID_ARGS;
    }
    if let Err(error) = sentinel_core::parse_contract_id(&args.scan.contract_id) {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }
    let (usecase, request) = match prepare_scan(&args.scan) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let default_config = std::path::Path::new("sentinel.toml");
    let config_path = args
        .config
        .as_deref()
        .or_else(|| default_config.is_file().then_some(default_config));
    let routes = if let Some(path) = config_path {
        let rpc_override = args.scan.rpc_url.as_deref();
        let manifest = match load_manifest(path, rpc_override) {
            Ok(manifest) => manifest,
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        };
        let contract_routes = manifest
            .contracts
            .iter()
            .find(|contract| {
                contract
                    .request
                    .contract_id_strkey
                    .eq_ignore_ascii_case(&args.scan.contract_id)
            })
            .and_then(|contract| contract.alert_routes.clone());
        contract_routes.or(manifest.default_alert_routes)
    } else {
        None
    };
    let routed_channels = routes.as_deref().map(|routes| {
        routes
            .iter()
            .flat_map(|route| route.channels.iter().cloned())
            .collect::<HashSet<_>>()
    });

    if let Some(routes) = routes.as_deref() {
        for channel in routes.iter().flat_map(|route| &route.channels) {
            let configured = match channel.as_str() {
                "slack" => args.scan.alert_webhook.is_some() && args.scan.alert_kind == "slack",
                "discord" => args.scan.alert_webhook.is_some() && args.scan.alert_kind == "discord",
                "pagerduty" => args.pagerduty_routing_key.is_some(),
                "opsgenie" => args.opsgenie_api_key.is_some(),
                "datadog" => args.datadog_api_key.is_some(),
                _ => false,
            };
            if !configured {
                eprintln!(
                    "Error: alert route channel '{channel}' has no matching configured credentials"
                );
                return EXIT_INVALID_ARGS;
            }
        }
    }

    let pagerduty_endpoint = match resolve_endpoint(
        args.pagerduty_endpoint.as_deref(),
        "https://events.pagerduty.com/v2/enqueue",
        "PagerDuty",
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };
    let opsgenie_endpoint = "https://api.opsgenie.com/v2/alerts"
        .parse()
        .expect("valid Opsgenie URL");
    let providers = [
        args.pagerduty_routing_key.map(|routing_key| {
            (
                "pagerduty",
                Provider::PagerDuty {
                    endpoint: pagerduty_endpoint,
                    routing_key,
                },
            )
        }),
        args.opsgenie_api_key.map(|api_key| {
            (
                "opsgenie",
                Provider::Opsgenie {
                    endpoint: opsgenie_endpoint,
                    api_key,
                },
            )
        }),
    ];
    let mut dispatchers = Vec::new();
    for (channel, provider) in providers.into_iter().flatten() {
        match IncidentDispatcher::new(provider) {
            Ok(dispatcher) => dispatchers.push((channel, dispatcher)),
            Err(_) => {
                eprintln!("Error: could not initialize incident HTTP client");
                return EXIT_INVALID_ARGS;
            }
        }
    }

    let mut webhook = if args.scan.alert_webhook.is_some() {
        match WebhookAlertNotifier::new(args.scan.alert_webhook.as_deref().unwrap_or_default()) {
            Ok(notifier) => Some(notifier),
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };
    let webhook_kind = match args.scan.alert_kind.as_str() {
        "slack" => AlertKind::Slack,
        "discord" => AlertKind::Discord,
        _ => {
            eprintln!("Error: --alert-kind must be slack or discord");
            return EXIT_INVALID_ARGS;
        }
    };
    let global_webhook_level = match args.scan.alert_min_level.as_str() {
        "warn" => AlertMinLevel::Warn,
        "critical" => AlertMinLevel::Critical,
        _ => {
            eprintln!("Error: --alert-min-level must be warn or critical");
            return EXIT_INVALID_ARGS;
        }
    };

    // Build the optional Datadog adapter when credentials are provided.
    let mut datadog: Option<DatadogAdapter> = if let Some(api_key) = args.datadog_api_key {
        let site = match DatadogSite::parse(&args.datadog_site) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error: {e}");
                return EXIT_INVALID_ARGS;
            }
        };
        match DatadogAdapter::new(api_key, &site) {
            Ok(adapter) => Some(adapter),
            Err(_) => {
                eprintln!("Error: could not initialize Datadog HTTP client");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };

    loop {
        match usecase.execute_with_keys(request.clone()).await {
            Ok((report, keys)) => {
                let output = if format == "json" {
                    render_json(&report)
                } else {
                    Ok(render_text_with_options(&report, args.scan.no_color))
                };
                match output {
                    Ok(output) => println!("{output}"),
                    Err(error) => eprintln!("Watch report failed: {error}"),
                }
                for (channel, dispatcher) in &mut dispatchers {
                    let routed_report = routes
                        .as_deref()
                        .map(|routes| report_for_channel(&report, routes, channel));
                    let report_to_send = routed_report.as_ref().unwrap_or(&report);
                    if let Err(error) = dispatcher.observe(report_to_send, &keys).await {
                        eprintln!("Watch notification failed: {error}");
                    }
                }
                if let Some(notifier) = webhook.as_mut() {
                    let channel = if webhook_kind == AlertKind::Slack {
                        "slack"
                    } else {
                        "discord"
                    };
                    let routed_report = routes
                        .as_deref()
                        .map(|routes| report_for_channel(&report, routes, channel));
                    let report_to_send = routed_report.as_ref().unwrap_or(&report);
                    let min_level = if routes.is_some() {
                        AlertMinLevel::Warn
                    } else {
                        global_webhook_level
                    };
                    if let Err(error) = notifier
                        .notify(report_to_send, webhook_kind, min_level)
                        .await
                    {
                        eprintln!("Watch notification failed: {error}");
                    }
                }
                if let Some(dd) = datadog.as_mut() {
                    let routed_report = routes
                        .as_deref()
                        .map(|routes| report_for_channel(&report, routes, "datadog"));
                    if routes.is_none()
                        || routed_channels
                            .as_ref()
                            .is_some_and(|channels| channels.contains("datadog"))
                    {
                        if let Err(error) =
                            dd.observe(routed_report.as_ref().unwrap_or(&report)).await
                        {
                            eprintln!("Datadog notification failed: {error}");
                        }
                    }
                }
            }
            Err(
                error @ (sentinel_core::SentinelError::InvalidXdrKey(_)
                | sentinel_core::SentinelError::InvalidContractAddress(_)),
            ) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
            Err(error) => eprintln!("Watch scan failed: {error}"),
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}

fn report_for_channel(
    report: &sentinel_core::TTLReport,
    routes: &[AlertRoute],
    channel: &str,
) -> sentinel_core::TTLReport {
    let mut filtered = report.clone();
    for entry in &mut filtered.entries {
        if !routes.iter().any(|route| {
            route
                .channels
                .iter()
                .any(|configured| configured == channel)
                && route.min_level.includes(entry.status)
        }) {
            entry.status = RiskLevel::Ok;
        }
    }
    filtered.overall_status = filtered
        .entries
        .iter()
        .map(|entry| entry.status)
        .max()
        .unwrap_or(RiskLevel::Ok);
    filtered
}

fn resolve_endpoint(raw: Option<&str>, default: &str, name: &str) -> Result<reqwest::Url, String> {
    let endpoint = raw.unwrap_or(default);
    let parsed = reqwest::Url::parse(endpoint).map_err(|_| format!("Invalid {name} endpoint"))?;
    let loopback = parsed.host_str().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
    });
    if parsed.scheme() != "https" && !loopback {
        return Err(format!(
            "{name} endpoint must use HTTPS, except loopback test endpoints"
        ));
    }
    Ok(parsed)
}
