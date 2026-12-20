use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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

/// A daily UTC window in minutes after midnight, `start` inclusive and `end` exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MaintenanceWindow {
    start: u32,
    end: u32,
}

impl MaintenanceWindow {
    fn parse(input: &str) -> Result<Self, String> {
        let invalid = || {
            format!(
                "invalid --maintenance-window '{input}': \
                 expected HH:MM-HH:MM (UTC) with different start and end"
            )
        };
        let (start, end) = input.split_once('-').ok_or_else(invalid)?;
        let start = parse_time(start).ok_or_else(invalid)?;
        let end = parse_time(end).ok_or_else(invalid)?;
        if start == end {
            return Err(invalid());
        }
        Ok(Self { start, end })
    }

    fn contains(self, minute: u32) -> bool {
        if self.start < self.end {
            (self.start..self.end).contains(&minute)
        } else {
            minute >= self.start || minute < self.end
        }
    }
}

fn parse_time(input: &str) -> Option<u32> {
    let (hours, minutes) = input.split_once(':')?;
    let two_digits =
        |part: &str| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_digit());
    if !two_digits(hours) || !two_digits(minutes) {
        return None;
    }
    let (hours, minutes) = (hours.parse::<u32>().ok()?, minutes.parse::<u32>().ok()?);
    (hours < 24 && minutes < 60).then_some(hours * 60 + minutes)
}

fn utc_minute_of_day() -> u32 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    ((seconds % 86_400) / 60) as u32
}

/// The report and its ledger keys with `Warn` entries removed, for alerting.
fn without_warn(report: &TTLReport, keys: &[String]) -> (TTLReport, Vec<String>) {
    let mut filtered = report.clone();
    let mut filtered_keys = Vec::new();
    filtered.entries.clear();
    for (entry, key) in report.entries.iter().zip(keys) {
        if entry.status != RiskLevel::Warn {
            filtered.entries.push(entry.clone());
            filtered_keys.push(key.clone());
        }
    }
    (filtered, filtered_keys)
}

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
    let window = match args
        .maintenance_window
        .as_deref()
        .map(MaintenanceWindow::parse)
        .transpose()
    {
        Ok(window) => window,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };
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
    let mut webhook_seen = telegram_reported.clone();
    let mut mattermost_seen = telegram_reported.clone();

    let mut iterations = 0;
    let mut failures = 0;
    loop {
        iterations += 1;
        let mut succeeded = false;
        let mut summary = Vec::new();
        let in_window = window.is_some_and(|window| window.contains(utc_minute_of_day()));
        let suppress_warn = in_window && args.suppress_warn_in_window;
        if window.is_some() {
            // stderr keeps JSON output on stdout parseable.
            eprintln!(
                "Maintenance window: {}{}",
                if in_window { "active" } else { "inactive" },
                if suppress_warn {
                    " (Warn alerts suppressed)"
                } else {
                    ""
                }
            );
        }
        if let Some(dd) = datadog.as_mut() {
            dd.set_suppress_warn(suppress_warn);
        }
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
                        let (alert_report, alert_keys) = if suppress_warn {
                            without_warn(&report, &keys)
                        } else {
                            (report.clone(), keys.clone())
                        };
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
                                changed_entries(&alert_report, &alert_keys, &mut webhook_seen);
                            if !changes.entries.is_empty() {
                                if notifier.notify(&changes, kind, min).await.is_ok() {
                                    webhook_seen.extend(pending)
                                } else {
                                    eprintln!("Watch webhook notification failed")
                                }
                            }
                        }
                        for dispatcher in &mut dispatchers {
                            if let Err(error) =
                                dispatcher.observe(&alert_report, &alert_keys).await
                            {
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
                                changed_entries(&alert_report, &alert_keys, &mut mattermost_seen);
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
                                &alert_report,
                                &alert_keys,
                                &mut telegram_reported,
                            )
                            .await
                            {
                                eprintln!("Watch Telegram notification failed: {error}");
                            }
                        }
                        if let Some(teams) = teams.as_mut() {
                            if let Err(error) = teams.observe(&alert_report).await {
                                eprintln!("Teams notification failed: {error}");
                            }
                        }
                        if args.state_file.is_some() {
                            for (entry, key) in alert_report.entries.iter().zip(&alert_keys) {
                                hysteresis.observe(
                                    &dedup_key(&report.network, &report.contract_id, key),
                                    entry.status,
                                );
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
                    }
                }
            }
        }
        if let Some(path) = &args.state_file {
            if let Err(error) = save_hysteresis_state(path, &hysteresis) {
                eprintln!("Warning: could not persist watch state: {error}");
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
                EXIT_OK
            } else {
                super::EXIT_RPC_FAILURE
            };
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

#[cfg(test)]
mod maintenance_window_tests {
    use super::{parse_time, MaintenanceWindow};

    #[test]
    fn parses_and_matches_same_day_and_overnight_windows() {
        let day = MaintenanceWindow::parse("09:00-10:30").unwrap();
        assert!(day.contains(540) && day.contains(629));
        assert!(!day.contains(539) && !day.contains(630));

        let night = MaintenanceWindow::parse("23:00-01:00").unwrap();
        assert!(night.contains(1_380) && night.contains(0) && night.contains(59));
        assert!(!night.contains(60) && !night.contains(720));
    }

    #[test]
    fn rejects_malformed_ranges() {
        for input in [
            "",
            "09:00",
            "9:00-10:00",
            "24:00-01:00",
            "09:60-10:00",
            "09:00-09:00",
        ] {
            assert!(MaintenanceWindow::parse(input).is_err(), "{input}");
        }
        assert_eq!(parse_time("+1:00"), None);
    }
}
