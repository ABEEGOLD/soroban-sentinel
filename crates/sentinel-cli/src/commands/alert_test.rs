//! Synthetic alert delivery and payload validation.

use reqwest::{Client, Url};
use serde_json::{json, Value};

use crate::{args::AlertTestArgs, commands::EXIT_INVALID_ARGS};

#[derive(Debug)]
struct ChannelPayload {
    name: &'static str,
    url: String,
    payload: Value,
    headers: Vec<(String, String)>,
}

fn validate_url(name: &str, raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|_| format!("Invalid {name} URL"))?;
    let is_loopback = url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1");
    if url.scheme() != "https" && !is_loopback {
        return Err(format!("{name} URL must use HTTPS, except loopback test endpoints"));
    }
    Ok(url.to_string())
}

fn synthetic_summary(channel: &str) -> String {
    format!("[TEST] Soroban Sentinel synthetic alert via {channel}")
}

fn build_channels(args: &AlertTestArgs) -> Result<Vec<ChannelPayload>, String> {
    let mut channels = Vec::new();

    if let Some(raw) = args.webhook_url.as_deref() {
        let url = validate_url("webhook", raw)?;
        let summary = synthetic_summary("webhook");
        let payload = match args.alert_kind.as_str() {
            "slack" => json!({
                "text": summary,
                "blocks": [{"type":"section","text":{"type":"mrkdwn","text":"*[TEST]* Soroban Sentinel synthetic alert"}}]
            }),
            "discord" => json!({
                "embeds": [{"title":"[TEST] Soroban Sentinel","description":"Synthetic alert delivery test","color":16776960}]
            }),
            _ => unreachable!("clap validates alert-kind"),
        };
        channels.push(ChannelPayload { name: "webhook", url, payload, headers: Vec::new() });
    }

    if let Some(raw) = args.alert_telegram.as_deref() {
        let url = validate_url("Telegram", raw)?;
        channels.push(ChannelPayload {
            name: "telegram",
            url,
            payload: json!({"text":"[TEST] Soroban Sentinel synthetic alert","parse_mode":"Markdown"}),
            headers: Vec::new(),
        });
    }
    if let Some(raw) = args.alert_teams.as_deref() {
        let url = validate_url("Teams", raw)?;
        channels.push(ChannelPayload {
            name: "teams",
            url,
            payload: json!({"@type":"MessageCard","@context":"http://schema.org/extensions","summary":"[TEST] Soroban Sentinel","text":"<b>[TEST] Soroban Sentinel synthetic alert</b>"}),
            headers: Vec::new(),
        });
    }
    if let Some(raw) = args.alert_mattermost.as_deref() {
        let url = validate_url("Mattermost", raw)?;
        channels.push(ChannelPayload {
            name: "mattermost",
            url,
            payload: json!({"text":"**[TEST]** Soroban Sentinel synthetic alert"}),
            headers: Vec::new(),
        });
    }
    if let Some(raw) = args.alert_google_chat.as_deref() {
        let url = validate_url("Google Chat", raw)?;
        channels.push(ChannelPayload {
            name: "google_chat",
            url,
            payload: json!({"text":"*[TEST]* Soroban Sentinel synthetic alert"}),
            headers: Vec::new(),
        });
    }

    if args.alert_matrix_homeserver.is_some()
        || args.alert_matrix_room_id.is_some()
        || args.alert_matrix_access_token.is_some()
    {
        let homeserver = args.alert_matrix_homeserver.as_deref()
            .ok_or_else(|| "Matrix homeserver is required".to_string())?;
        let room = args.alert_matrix_room_id.as_deref()
            .ok_or_else(|| "Matrix room ID is required".to_string())?;
        let token = args.alert_matrix_access_token.as_deref()
            .ok_or_else(|| "Matrix access token is required".to_string())?;
        let homeserver = validate_url("Matrix homeserver", homeserver)?;
        let mut url = Url::parse(&homeserver).map_err(|_| "Invalid Matrix homeserver URL")?;
        let room = room.trim_start_matches('!').replace(':', "%3A");
        url.set_path(&format!("/_matrix/client/v3/rooms/%21{room}/send/m.room.message/test"));
        channels.push(ChannelPayload {
            name: "matrix",
            url: url.to_string(),
            payload: json!({"msgtype":"m.text","body":"[TEST] Soroban Sentinel synthetic alert","format":"org.matrix.custom.html","formatted_body":"<strong>[TEST]</strong> Soroban Sentinel synthetic alert"}),
            headers: vec![("Authorization".into(), format!("Bearer {token}"))],
        });
    }

    if let Some(routing_key) = args.pagerduty_routing_key.as_deref() {
        let url = match args.pagerduty_endpoint.as_deref() {
            Some(raw) => validate_url("PagerDuty", raw)?,
            None => "https://events.pagerduty.com/v2/enqueue".to_string(),
        };
        channels.push(ChannelPayload {
            name: "pagerduty",
            url,
            payload: json!({"routing_key":routing_key,"event_action":"trigger","dedup_key":"soroban-sentinel-alert-test","payload":{"summary":"[TEST] Soroban Sentinel synthetic alert","source":"soroban-sentinel","severity":"info"}}),
            headers: Vec::new(),
        });
    }
    if let Some(api_key) = args.opsgenie_api_key.as_deref() {
        let url = match args.opsgenie_endpoint.as_deref() {
            Some(raw) => validate_url("Opsgenie", raw)?,
            None => "https://api.opsgenie.com/v2/alerts".to_string(),
        };
        channels.push(ChannelPayload {
            name: "opsgenie",
            url,
            payload: json!({"message":"[TEST] Soroban Sentinel synthetic alert","alias":"soroban-sentinel-alert-test","source":"soroban-sentinel","priority":"P3"}),
            headers: vec![("Authorization".into(), format!("GenieKey {api_key}"))],
        });
    }
    if let Some(api_key) = args.datadog_api_key.as_deref() {
        let url = match args.datadog_endpoint.as_deref() {
            Some(raw) => validate_url("Datadog", raw)?,
            None => {
                let base = if args.datadog_site == "datadoghq.eu" { "https://api.datadoghq.eu" } else { "https://api.datadoghq.com" };
                format!("{base}/api/v1/events")
            }
        };
        channels.push(ChannelPayload {
            name: "datadog",
            url,
            payload: json!({"title":"[TEST] Soroban Sentinel","text":"Synthetic alert delivery test","alert_type":"info","source_type_name":"soroban-sentinel","tags":["test:true"]}),
            headers: vec![("DD-API-KEY".into(), api_key.to_string())],
        });
    }

    Ok(channels)
}

fn text_output(channels: &[ChannelPayload]) -> String {
    let mut lines = vec!["Synthetic alert test".to_string()];
    for channel in channels {
        lines.push(format!("{}: {}", channel.name, channel.payload));
    }
    lines.join("\n")
}

pub async fn run_alert_test(args: AlertTestArgs) -> i32 {
    let format = args.format.to_ascii_lowercase();
    if !matches!(format.as_str(), "text" | "json") {
        eprintln!("Error: --format must be text or json");
        return EXIT_INVALID_ARGS;
    }

    let channels = match build_channels(&args) {
        Ok(channels) if !channels.is_empty() => channels,
        Ok(_) => {
            eprintln!("Error: at least one alert channel must be configured");
            return EXIT_INVALID_ARGS;
        }
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    if args.dry_run {
        if format == "json" {
            let rendered = channels.iter().map(|channel| json!({
                "channel": channel.name,
                "url": channel.url,
                "payload": channel.payload,
            })).collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&rendered).unwrap_or_else(|_| "[]".to_string()));
        } else {
            println!("{}", text_output(&channels));
        }
        return 0;
    }

    let client = match Client::builder().timeout(std::time::Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build() {
        Ok(client) => client,
        Err(_) => {
            eprintln!("Error: could not initialize alert HTTP client");
            return EXIT_INVALID_ARGS;
        }
    };

    let mut results = Vec::new();
    let mut any_failure = false;
    for channel in channels {
        let mut request = client.post(&channel.url).json(&channel.payload);
        for (name, value) in &channel.headers {
            request = request.header(name, value);
        }
        let (success, status, error) = match request.send().await {
            Ok(response) => {
                let status = response.status();
                if status.is_success() { (true, status.as_u16(), None) } else { (false, status.as_u16(), Some(format!("HTTP {status}"))) }
            }
            Err(request_error) => (false, 0, Some(request_error.to_string())),
        };
        if !success { any_failure = true; }
        results.push(json!({"channel":channel.name,"success":success,"status":status,"error":error}));
    }

    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&json!({"results":results})).unwrap_or_else(|_| "{}".to_string()));
    } else {
        for result in results {
            let channel = result["channel"].as_str().unwrap_or("unknown");
            if result["success"].as_bool().unwrap_or(false) {
                println!("{channel}: success (HTTP {})", result["status"]);
            } else {
                println!("{channel}: failed ({})", result["error"].as_str().unwrap_or("request failed"));
            }
        }
    }

    if any_failure { 11 } else { 0 }
}
