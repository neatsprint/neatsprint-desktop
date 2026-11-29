//! Agent diagnostics (M3-T36).
//!
//! A single support-friendly snapshot: version, platform, device identity (masked),
//! local store, capture and sync state, and the transparency log path.

use serde::Serialize;

use crate::db::{DbError, LocalStore};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostics {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub device_id: String,
    pub device_state: String,
    pub signed_in: bool,
    pub database_path: String,
    pub database_bytes: u64,
    pub database_encrypted: bool,
    pub schema_version: i64,
    pub pending_worklogs: i64,
    pub pending_screenshots: i64,
    pub cached_tasks: usize,
    pub capture_enabled: bool,
    pub monitors: usize,
    pub last_capture_at: Option<String>,
    pub last_push_at: Option<String>,
    pub last_pull_at: Option<String>,
    pub transparency_log: String,
}

pub fn mask(device_id: &str) -> String {
    if device_id.len() <= 8 {
        return device_id.to_string();
    }
    format!("{}…", &device_id[..8])
}

pub fn collect(store: &LocalStore) -> Result<Diagnostics, DbError> {
    let status = store.status()?;
    let capture = crate::capture::status(store).ok();
    let sync = crate::sync::status(store)?;
    let device_id = crate::device::stored_device_id()
        .ok()
        .flatten()
        .unwrap_or_default();

    Ok(Diagnostics {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        device_id: mask(&device_id),
        device_state: crate::remote::state(store)?.as_str().to_string(),
        signed_in: crate::device::signed_in(),
        database_path: status.path,
        database_bytes: status.bytes,
        database_encrypted: status.encrypted,
        schema_version: status.schema_version,
        pending_worklogs: sync.pending_worklogs,
        pending_screenshots: sync.pending_screenshots,
        cached_tasks: store.tasks()?.len(),
        capture_enabled: capture.as_ref().map(|value| value.enabled).unwrap_or(false),
        monitors: capture.as_ref().map(|value| value.monitored).unwrap_or(0),
        last_capture_at: capture.and_then(|value| value.last_capture_at),
        last_push_at: sync.last_push_at,
        last_pull_at: sync.last_pull_at,
        transparency_log: crate::transparency::log_path().display().to_string(),
    })
}

/// Plain text version for copying into a support ticket.
pub fn render(diagnostics: &Diagnostics) -> String {
    let lines = vec![
        format!("NeatSprint Agent {}", diagnostics.version),
        format!("OS: {} {}", diagnostics.os, diagnostics.arch),
        format!(
            "Device: {} ({})",
            diagnostics.device_id, diagnostics.device_state
        ),
        format!("Signed in: {}", diagnostics.signed_in),
        format!(
            "Database: {} ({} bytes, encrypted {}, schema v{})",
            diagnostics.database_path,
            diagnostics.database_bytes,
            diagnostics.database_encrypted,
            diagnostics.schema_version
        ),
        format!(
            "Queued: {} worklogs, {} screenshots; {} cached tasks",
            diagnostics.pending_worklogs, diagnostics.pending_screenshots, diagnostics.cached_tasks
        ),
        format!(
            "Capture: enabled {}, {} monitor(s), last {:?}",
            diagnostics.capture_enabled, diagnostics.monitors, diagnostics.last_capture_at
        ),
        format!(
            "Sync: last push {:?}, last pull {:?}",
            diagnostics.last_push_at, diagnostics.last_pull_at
        ),
        format!("Transparency log: {}", diagnostics.transparency_log),
    ];
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{collect, mask, render};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [41u8; 32];

    #[test]
    fn diagnostics_render_the_expected_facts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        let diagnostics = collect(&store).expect("diagnostics");
        assert_eq!(diagnostics.schema_version, crate::db::SCHEMA_VERSION);
        assert!(diagnostics.database_encrypted);
        assert_eq!(diagnostics.device_state, "active");
        let text = render(&diagnostics);
        assert!(text.contains("NeatSprint Agent"));
        assert!(text.contains(&format!("schema v{}", crate::db::SCHEMA_VERSION)));
    }

    #[test]
    fn device_ids_are_masked() {
        assert_eq!(mask("01a222b0-8fcc-723e"), "01a222b0…");
        assert_eq!(mask("short"), "short");
    }
}
