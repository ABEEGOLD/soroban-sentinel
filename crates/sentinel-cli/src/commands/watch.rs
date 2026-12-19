use std::{collections::HashMap, time::Duration};

use sentinel_core::{
    AlertMinLevel, HysteresisFilter, HysteresisSnapshot, RiskLevel, StorageEntry, TTLReport,
};

use crate::{
    adapters::{
        alert_mattermost::MattermostAlertDispatcher,
        alert_teams::TeamsAlertDispatcher,
        alert_telegram::{
            SentinelEvent, TelegramAlertDispatcher, ENV_TELEGRAM_BOT_TOKEN, ENV_TELEGRAM_CHAT_ID,
        },
    },
    alerts::{
        datadog::{DatadogAdapter, DatadogSite},
        incident::{dedup_key, IncidentDispatcher, Provider},
    },
    args::WatchArgs,
    commands::{scan::prepare_scan, EXIT_INVALID_ARGS, EXIT_OK},
    formatters::{render_json, render_text_with_options},
};

/// Builds a configured [`MattermostAlertDispatcher`] when `--alert-mattermost` is supplied.
pub fn build_mattermost_dispatcher(
    args: &WatchArgs,
) -> Result<Option<MattermostAlertDispatcher>, String> {
    let Some(webhook_url) = args.alert_mattermost.as_deref() else {
        return Ok(None);
    };

    let min_level = match args.scan.alert_min_level.as_str() {
        "warn" => AlertMinLevel::Warn,
        "critical" => AlertMinLevel::Critical,
        other => return Err(format!("invalid --alert-min-level value: {other}")),
    };

    let mut dispatcher = MattermostAlertDispatcher::new(webhook_url)
        .map_err(|error| error.to_string())?
        .with_min_level(min_level);

    if let Some(channel) = args.alert_mattermost_channel.as_deref() {
        dispatcher = dispatcher.with_channel(channel);
    }
    if let Some(username) = args.alert_mattermost_username.as_deref() {
        dispatcher = dispatcher.with_username(username);
    }

    Ok(Some(dispatcher))
}

/// Initializes an optional [`TelegramAlertDispatcher`] from CLI/environment credentials.
pub fn init_telegram_dispatcher(
    bot_token: Option<String>,
    chat_id: Option<String>,
) -> Result<Option<TelegramAlertDispatcher>, String> {
    match (bot_token, chat_id) {
        (Some(token), Some(chat_id)) => TelegramAlertDispatcher::new(token, chat_id)
            .map(Some)
            .map_err(|error| error.to_string()),
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(format!(
            "both {ENV_TELEGRAM_BOT_TOKEN} and {ENV_TELEGRAM_CHAT_ID} must be set to enable Telegram alerts"
        )),
    }
}

/// Emits and dispatches [`SentinelEvent::RiskThresholdBreached`] alerts to Telegram for
/// every entry that has entered or changed to a non-`Ok` risk level since the previous scan.
///
/// Entries that return to `RiskLevel::Ok` are cleared from `reported` so future
/// regressions trigger a fresh alert. Failed deliveries remain eligible on the next scan.
pub async fn dispatch_telegram_report(
    dispatcher: &TelegramAlertDispatcher,
    report: &TTLReport,
    keys: &[String],
    reported: &mut HashMap<String, RiskLevel>,
) -> Result<usize, String> {
    if report.entries.len() != keys.len() {
        return Err("Report entries and ledger keys differ in count".into());
    }

    let mut dispatched = 0usize;
    let mut errors = Vec::new();

    for (entry, key) in report.entries.iter().zip(keys) {
        let dedup = dedup_key(&report.network, &report.contract_id, key);
        if entry.status == RiskLevel::Ok {
            reported.remove(&dedup);
            continue;
        }
        if reported.get(&dedup).copied() == Some(entry.status) {
            continue;
        }

        let storage_entry = StorageEntry::new(
            &entry.key_identifier,
            entry.entry_type,
            entry.durability,
            entry.byte_size,
            entry.live_until_ledger,
            report.latest_ledger,
        );
        let event = SentinelEvent::risk_threshold_breached(
            &report.contract_id,
            &report.network,
            storage_entry,
            entry.remaining_ledgers,
            entry.status,
        );

        match dispatcher.handle_event(&event).await {
            Ok(true) => {
                reported.insert(dedup, entry.status);
                dispatched += 1;
            }
            Ok(false) => {
                reported.remove(&dedup);
            }
            Err(error) => {
                errors.push(error.to_string());
            }
        }
    }

    if errors.is_empty() {
        Ok(dispatched)
    } else {
        Err(errors.join(", "))
    }
}

/// Load persisted hysteresis state. A missing file means fresh state; a
/// corrupted or unsupported-version file warns and also starts fresh.
pub fn load_hysteresis_state(path: &std::path::Path) -> HysteresisFilter {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return HysteresisFilter::new()
        }
        Err(error) => {
            eprintln!(
                "Warning: could not read watch state file {}: {error}; starting fresh",
                path.display()
            );
            return HysteresisFilter::new();
        }
    };
    match serde_json::from_str::<HysteresisSnapshot>(&contents)
        .map_err(|e| e.to_string())
        .and_then(HysteresisFilter::from_snapshot)
    {
        Ok(filter) => filter,
        Err(error) => {
            eprintln!(
                "Warning: corrupted watch state file {}: {error}; starting fresh",
                path.display()
            );
            HysteresisFilter::new()
        }
    }
}

/// Persist hysteresis state atomically: write a temp file in the same
/// directory, then rename over the target.
pub fn save_hysteresis_state(
    path: &std::path::Path,
    filter: &HysteresisFilter,
) -> std::io::Result<()> {
    let snapshot = filter.snapshot();
    let json = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let tmp = match dir {
        Some(dir) => dir.join(format!(
            ".{}.tmp-{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        )),
        None => std::path::PathBuf::from(format!(
            ".{}.tmp-{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        )),
    };
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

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
    let plan = if let Some(path) = &args.config {
        crate::config::load_manifest(path, args.scan.rpc_url.as_deref()).map(|fleet| {
            (
                sentinel_core::usecases::ScanContractUseCase::new(
                    sentinel_core::adapters::SorobanRpcClient::new(fleet.rpc_url),
                ),
                fleet
                    .contracts
                    .into_iter()
                    .map(|contract| contract.request)
                    .collect::<Vec<_>>(),
            )
        })
    } else {
        let contract_id = args.contract_id.clone().unwrap_or_default();
        sentinel_core::parse_contract_id(&contract_id)
            .map_err(|e| e.to_string())
            .and_then(|_| {
                prepare_scan(&crate::args::ScanArgs {
                    contract_id,
                    options: args.scan.clone(),
                })
            })
            .map(|(scan, request)| (scan, vec![request]))
    };
    let (scan, requests) = match plan {
        Ok(plan) => plan,
        Err(e) => {
            eprintln!("Error: {e}");
            return EXIT_INVALID_ARGS;
        }
    };
    let scan = std::sync::Arc::new(scan);
    let webhook = match args
        .scan
        .alert_webhook
        .as_deref()
        .map(sentinel_core::WebhookAlertNotifier::new)
        .transpose()
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return EXIT_INVALID_ARGS;
        }
    };
    let mut webhook_seen = HashMap::new();
    let mut mattermost_seen = HashMap::new();
    let mattermost_dispatcher = match build_mattermost_dispatcher(&args) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let mut teams = if let Some(webhook_url) = args.alert_teams.as_deref() {
        match TeamsAlertDispatcher::new(webhook_url) {
            Ok(dispatcher) => Some(dispatcher),
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };

    let providers = [
        args.pagerduty_routing_key
            .map(|routing_key| Provider::PagerDuty {
                endpoint: "https://events.pagerduty.com/v2/enqueue"
                    .parse()
                    .expect("valid PagerDuty URL"),
                routing_key,
            }),
        args.opsgenie_api_key.map(|api_key| Provider::Opsgenie {
            endpoint: "https://api.opsgenie.com/v2/alerts"
                .parse()
                .expect("valid Opsgenie URL"),
            api_key,
        }),
    ];
    let mut dispatchers: Vec<_> = match providers
        .into_iter()
        .flatten()
        .map(IncidentDispatcher::new)
        .collect()
    {
        Ok(value) => value,
        Err(_) => {
            eprintln!("Error: could not initialize incident HTTP client");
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

    let telegram_dispatcher =
        match init_telegram_dispatcher(args.telegram_bot_token, args.telegram_chat_id) {
            Ok(dispatcher) => dispatcher,
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        };
    let mut hysteresis = match &args.state_file {
        Some(path) => load_hysteresis_state(path),
        None => HysteresisFilter::new(),
    };
    let mut telegram_reported: HashMap<String, RiskLevel> = hysteresis
        .reported
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let mut iteration: u64 = 0;

    let mut iterations = 0;
    let mut failures = 0;
    loop {
        iterations += 1;
        let mut succeeded = false;
        let mut summary = Vec::new();
        for batch in requests.chunks(8) {
            let mut tasks = tokio::task::JoinSet::new();
            for request in batch.iter().cloned() {
                let scan = scan.clone();
                tasks.spawn(async move {
                    let id = request.contract_id_strkey.clone();
                    (id, scan.execute_with_keys(request).await)
                });
            }
            while let Some(result) = tasks.join_next().await {
                let (id, result) = match result {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("Watch task failed: {e}");
                        continue;
                    }
                };
                match result {
                    Ok((report, keys)) => {
                        succeeded = true;
                        if args.config.is_some() && format == "json" {
                            summary.push(serde_json::json!(report));
                        } else {
                            let output = if format == "json" {
                                render_json(&report)
                            } else {
                                Ok(render_text_with_options(&report, args.scan.no_color))
                            };
                            match output {
                                Ok(output) => println!("{output}"),
                                Err(error) => eprintln!("Watch report failed: {error}"),
                            }
                        }
                        if let Some(notifier) = &webhook {
                            use sentinel_core::{AlertKind, AlertNotifier};
                            let kind = if args.scan.alert_kind == "discord" {
                                AlertKind::Discord
                            } else {
                                AlertKind::Slack
                            };
                            let min = if args.scan.alert_min_level == "critical" {
                                AlertMinLevel::Critical
                            } else {
                                AlertMinLevel::Warn
                            };
                            let (changes, pending) =
                                changed_entries(&report, &keys, &mut webhook_seen);
                            if !changes.entries.is_empty() {
                                if notifier.notify(&changes, kind, min).await.is_ok() {
                                    webhook_seen.extend(pending)
                                } else {
                                    eprintln!("Watch webhook notification failed")
                                }
                            }
                        }
                        for dispatcher in &mut dispatchers {
                            if let Err(error) = dispatcher.observe(&report, &keys).await {
                                eprintln!("Watch notification failed: {error}");
                            }
                        }
                        if let Some(dd) = datadog.as_mut() {
                            if let Err(error) = dd.observe(&report).await {
                                eprintln!("Datadog notification failed: {error}");
                            }
                        }
                        if let Some(dispatcher) = mattermost_dispatcher.as_ref() {
                            let (changes, pending) =
                                changed_entries(&report, &keys, &mut mattermost_seen);
                            if !changes.entries.is_empty() {
                                match dispatcher.dispatch(&changes).await {
                                    Ok(_) => mattermost_seen.extend(pending),
                                    Err(error) => {
                                        eprintln!("Watch Mattermost notification failed: {error}");
                                    }
                                }
                            }
                        }
                        if let Some(dispatcher) = &telegram_dispatcher {
                            if let Err(error) = dispatch_telegram_report(
                                dispatcher,
                                &report,
                                &keys,
                                &mut telegram_reported,
                            )
                            .await
                            {
                                eprintln!("Watch Telegram notification failed: {error}");
                            }
                        }
                        if let Some(teams) = teams.as_mut() {
                            if let Err(error) = teams.observe(&report).await {
                                eprintln!("Teams notification failed: {error}");
                            }
                        }
                    }
                    Err(error) => {
                        eprintln!("Watch scan failed for {id}: {error}");
                        if args.config.is_none()
                            && matches!(
                                error,
                                sentinel_core::SentinelError::InvalidXdrKey(_)
                                    | sentinel_core::SentinelError::InvalidContractAddress(_)
                            )
                        {
                            return EXIT_INVALID_ARGS;
                        }
                        summary
                            .push(serde_json::json!({"contract_id":id,"error":error.to_string()}));
        iteration += 1;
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
                // With persisted state, an already-reported breach must not
                // re-fire alerts after a restart.
                let has_new_alert = report.entries.iter().zip(&keys).any(|(entry, key)| {
                    entry.status != RiskLevel::Ok
                        && !hysteresis.already_reported(
                            &dedup_key(&report.network, &report.contract_id, key),
                            entry.status,
                        )
                });
                let dispatch_alerts = args.state_file.is_none() || has_new_alert;
                if dispatch_alerts {
                    for dispatcher in &mut dispatchers {
                        if let Err(error) = dispatcher.observe(&report, &keys).await {
                            eprintln!("Watch notification failed: {error}");
                        }
                    }
                    if let Some(dd) = datadog.as_mut() {
                        if let Err(error) = dd.observe(&report).await {
                            eprintln!("Datadog notification failed: {error}");
                        }
                    }
                    if let Some(dispatcher) = mattermost_dispatcher.as_ref() {
                        if let Err(error) = dispatcher.dispatch(&report).await {
                            eprintln!("Watch Mattermost notification failed: {error}");
                        }
                    }
                    if let Some(dispatcher) = &telegram_dispatcher {
                        if let Err(error) = dispatch_telegram_report(
                            dispatcher,
                            &report,
                            &keys,
                            &mut telegram_reported,
                        )
                        .await
                        {
                            eprintln!("Watch Telegram notification failed: {error}");
                        }
                    }
                    if let Some(teams) = teams.as_mut() {
                        if let Err(error) = teams.observe(&report).await {
                            eprintln!("Teams notification failed: {error}");
                        }
                    }
                }
                for (entry, key) in report.entries.iter().zip(&keys) {
                    hysteresis.observe(
                        &dedup_key(&report.network, &report.contract_id, key),
                        entry.status,
                    );
                }
                if let Some(path) = &args.state_file {
                    if let Err(error) = save_hysteresis_state(path, &hysteresis) {
                        eprintln!("Warning: could not persist watch state: {error}");
                    }
                }
            }
        }
        if args.config.is_some() && format == "json" {
            println!("{}", serde_json::json!({"contracts":summary}));
        }
        failures = if succeeded { 0 } else { failures + 1 };
        if args
            .max_consecutive_failures
            .is_some_and(|max| failures >= max)
        {
            return super::EXIT_RPC_FAILURE;
        }
        if args.max_iterations == Some(iterations) {
            return if succeeded {
                super::EXIT_OK
            } else {
                super::EXIT_RPC_FAILURE
            };
        }
        if args.max_iterations.is_some_and(|max| iteration >= max) {
            return EXIT_OK;
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}

fn changed_entries(
    report: &TTLReport,
    keys: &[String],
    seen: &mut HashMap<String, RiskLevel>,
) -> (TTLReport, HashMap<String, RiskLevel>) {
    let mut changes = report.clone();
    let mut pending = HashMap::new();
    changes.entries.clear();
    for (entry, key) in report.entries.iter().zip(keys) {
        let id = dedup_key(&report.network, &report.contract_id, key);
        if entry.status == RiskLevel::Ok {
            seen.remove(&id);
        } else if seen.get(&id) != Some(&entry.status) {
            changes.entries.push(entry.clone());
            pending.insert(id, entry.status);
        }
    }
    (changes, pending)
}
