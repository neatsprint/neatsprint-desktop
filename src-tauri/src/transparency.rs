//! User-readable transparency log (M3-T30).
//!
//! Every event the agent sends to the server — and every capture it creates or deletes —
//! is appended as one JSON line to `transparency.log` beside the local database. The file
//! is plain text, rotates at 2 MB, and never contains tokens, bodies or pixels.

use std::fs::{self, OpenOptions};
use std::io::{Error, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{json, Value};

use crate::db::data_directory;

const LOG_FILE: &str = "transparency.log";
const MAX_BYTES: u64 = 2 * 1024 * 1024;

pub fn log_path() -> PathBuf {
    data_directory().join(LOG_FILE)
}

fn write_to(path: &Path, event: &str, detail: Value) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    rotate_if_needed(path, MAX_BYTES)?;

    let line = json!({
        "at": Utc::now().to_rfc3339(),
        "event": event,
        "detail": detail,
    });
    let mut handle = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(
        handle,
        "{}",
        serde_json::to_string(&line).map_err(Error::other)?
    )
}

/// Append an event. Failures are traced, never bubbled into product flows.
pub fn log(event: &str, detail: Value) {
    if let Err(error) = write_to(&log_path(), event, detail) {
        tracing::warn!(%error, event, "transparency log write failed");
    }
}

/// Keep the live file bounded; the previous generation is kept as `transparency.log.1`.
pub fn rotate_if_needed(path: &Path, limit: u64) -> Result<(), Error> {
    let size = fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if size >= limit {
        let previous = path.with_extension("log.1");
        let _ = fs::remove_file(&previous);
        fs::rename(path, previous)?;
    }
    Ok(())
}

/// Last `limit` lines, oldest first.
pub fn tail(limit: usize) -> Vec<String> {
    tail_at(&log_path(), limit)
}

pub fn tail_at(path: &Path, limit: usize) -> Vec<String> {
    let content = fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..]
        .iter()
        .map(|line| (*line).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::{rotate_if_needed, tail_at, write_to};

    #[test]
    fn events_are_appended_as_readable_json_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("transparency.log");

        write_to(
            &path,
            "api.request",
            json!({"method": "GET", "path": "/work/entries"}),
        )
        .expect("write");
        write_to(&path, "capture.created", json!({"bytes": 1234})).expect("write");

        let lines = tail_at(&path, 10);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"event\":\"api.request\""));
        assert!(lines[1].contains("\"event\":\"capture.created\""));
        assert!(lines[0].contains("\"at\":"));
        assert!(!lines.join(" ").contains("token"));
    }

    #[test]
    fn rotation_keeps_the_previous_generation() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("transparency.log");
        fs::write(&path, "x".repeat(20)).expect("seed");

        rotate_if_needed(&path, 10).expect("rotate");

        assert!(!path.exists());
        assert!(dir.path().join("transparency.log.1").exists());
    }
}
