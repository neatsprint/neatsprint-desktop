//! Opt-in crash reporting (M3-T35).
//!
//! Panics are always written to a local crash log, scrubbed of PII. Sending to a
//! Sentry-compatible DSN only happens when the user opts in. The opt-in settings live
//! in a small JSON file so the panic hook never has to touch the encrypted store.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::db::data_directory;

const CONFIG_FILE: &str = "telemetry.json";
const CRASH_FILE: &str = "crashes.log";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryConfig {
    pub opt_in: bool,
    pub dsn: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashReport {
    pub at: String,
    pub version: String,
    pub os: String,
    pub message: String,
    pub location: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryStatus {
    pub opt_in: bool,
    pub dsn_configured: bool,
    pub crash_log: String,
    pub last_crash_at: Option<String>,
}

pub fn config_path() -> PathBuf {
    data_directory().join(CONFIG_FILE)
}

pub fn crash_log_path() -> PathBuf {
    data_directory().join(CRASH_FILE)
}

pub fn load_config() -> TelemetryConfig {
    fs::read(config_path())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_config(config: &TelemetryConfig) -> std::io::Result<()> {
    let path = config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        path,
        serde_json::to_vec_pretty(config).map_err(std::io::Error::other)?,
    )
}

pub fn status() -> TelemetryStatus {
    let config = load_config();
    let last = fs::read_to_string(crash_log_path())
        .ok()
        .and_then(|content| content.lines().last().map(str::to_string))
        .and_then(|line| serde_json::from_str::<serde_json::Value>(&line).ok())
        .and_then(|value| {
            value
                .get("at")
                .and_then(|at| at.as_str())
                .map(str::to_string)
        });
    TelemetryStatus {
        opt_in: config.opt_in,
        dsn_configured: config
            .dsn
            .as_deref()
            .map(|dsn| !dsn.is_empty())
            .unwrap_or(false),
        crash_log: crash_log_path().display().to_string(),
        last_crash_at: last,
    }
}

pub fn hidden_status() -> TelemetryStatus {
    TelemetryStatus {
        opt_in: false,
        dsn_configured: false,
        crash_log: String::new(),
        last_crash_at: None,
    }
}

/// Remove emails, usernames in paths and token-like strings.
pub fn scrub(text: &str) -> String {
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static USER_PATH: OnceLock<Regex> = OnceLock::new();
    static TOKEN: OnceLock<Regex> = OnceLock::new();

    let email = EMAIL.get_or_init(|| Regex::new(r"[\w.+-]+@[\w-]+\.[\w.-]+").expect("email regex"));
    let user_path = USER_PATH.get_or_init(|| {
        Regex::new(r"(?i)([a-z]:\\users\\|/home/|/users/)[^\\/\s]+").expect("path regex")
    });
    let token = TOKEN.get_or_init(|| {
        Regex::new(r"\b(?:Bearer\s+)?[A-Za-z0-9_\-\.]{40,}\b").expect("token regex")
    });

    let scrubbed = email.replace_all(text, "[redacted-email]");
    let scrubbed = user_path.replace_all(&scrubbed, "${1}<user>");
    token.replace_all(&scrubbed, "[redacted-token]").to_string()
}

fn build_report(info: &PanicHookInfo<'_>) -> CrashReport {
    let message = match info.payload().downcast_ref::<&str>() {
        Some(text) => (*text).to_string(),
        None => info
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_else(|| "panic".to_string()),
    };
    CrashReport {
        at: Utc::now().to_rfc3339(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        message: scrub(&message),
        location: info
            .location()
            .map(|location| scrub(&format!("{}:{}", location.file(), location.line()))),
    }
}

pub fn record_to(path: &Path, report: &CrashReport) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut handle = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(
        handle,
        "{}",
        serde_json::to_string(report).map_err(std::io::Error::other)?
    )
}

pub fn record(report: &CrashReport) -> std::io::Result<()> {
    record_to(&crash_log_path(), report)
}

/// Best-effort Sentry store API delivery; never blocks a crash for long.
fn send(report: &CrashReport, dsn: &str) {
    let Some((scheme, rest)) = dsn.split_once("://") else {
        return;
    };
    let Some((key, host_project)) = rest.split_once('@') else {
        return;
    };
    let Some((host, project)) = host_project.rsplit_once('/') else {
        return;
    };
    let url = format!("{scheme}://{host}/api/{project}/store/");
    let body = serde_json::json!({
        "message": report.message,
        "level": "error",
        "platform": "native",
        "release": format!("neatsprint-agent@{}", report.version),
        "tags": { "os": report.os, "location": report.location },
    });
    let auth = format!(
        "Sentry sentry_version=7, sentry_key={key}, sentry_client=neatsprint-agent/{}",
        report.version
    );

    let client = match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(client) => client,
        Err(_) => return,
    };
    let _ = client
        .post(url)
        .header("X-Sentry-Auth", auth)
        .json(&body)
        .send();
}

/// Install the panic hook once, at startup.
pub fn install_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let report = build_report(info);
        let _ = record(&report);
        let config = load_config();
        if config.opt_in {
            if let Some(dsn) = config.dsn.as_deref().filter(|value| !value.is_empty()) {
                send(&report, dsn);
            }
        }
        previous(info);
    }));
}

/// Write a scrubbed sample report (used by the UI "send test report" action).
pub fn write_test_report() -> Result<CrashReport, String> {
    let report = build_test_report();
    record(&report).map_err(|error| error.to_string())?;
    let config = load_config();
    if config.opt_in {
        if let Some(dsn) = config.dsn.as_deref().filter(|value| !value.is_empty()) {
            send(&report, dsn);
        }
    }
    Ok(report)
}

pub(crate) fn build_test_report() -> CrashReport {
    CrashReport {
        at: Utc::now().to_rfc3339(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        message: scrub(
            "Test report for owner@example.com from C:\\Users\\someone\\AppData and Bearer abcdefghijklmnopqrstuvwxyz0123456789abcdef",
        ),
        location: Some("self-test".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::scrub;

    #[test]
    fn scrubbing_removes_pii_and_tokens() {
        let text = scrub(
            "mail owner@example.com from C:\\Users\\laksiri\\secret and Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9ABCDEFGHIJKLMNOPQRSTUV",
        );
        assert!(!text.contains("owner@example.com"));
        assert!(!text.contains("laksiri"));
        assert!(!text.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9ABCDEFGHIJKLMNOPQRSTUV"));
        assert!(text.contains("[redacted-email]"));
        assert!(text.contains("<user>"));
    }

    #[test]
    fn test_report_is_recorded_locally() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("crashes.log");
        let report = super::build_test_report();
        super::record_to(&path, &report).expect("record");
        assert!(report.message.contains("[redacted-email]"));
        let content = std::fs::read_to_string(path).expect("log");
        assert!(content.contains("self-test"));
    }
}
