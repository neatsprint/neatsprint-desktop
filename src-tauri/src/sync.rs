//! Offline sync engine (M3-T29).
//!
//! Pushes queued worklogs in batches with exponential backoff and pulls assigned tasks.
//! The server is authoritative: duplicates are reported in `skipped` and removed locally,
//! and failed rows keep their error and retry time.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use std::time::Duration as StdDuration;

use crate::api::{ApiClient, IdleSegmentPayload, SyncEntry};
use crate::db::{DbError, LocalStore, PendingWorklog};

pub const SYNC_BATCH_SIZE: usize = 50;
const KEY_LAST_PUSH: &str = "sync.last_push_at";
const KEY_LAST_PULL: &str = "sync.last_pull_at";
const KEY_LAST_ERROR: &str = "sync.last_error";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatus {
    pub pending_worklogs: i64,
    pub pending_screenshots: i64,
    pub tasks: i64,
    pub last_push_at: Option<String>,
    pub last_pull_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncReport {
    pub pushed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub tasks: usize,
    pub uploaded: usize,
    pub deletions: usize,
    pub error: Option<String>,
}

/// 30 s, 2 min, 10 min, 30 min, then hourly.
pub fn backoff(attempts: i64) -> Duration {
    match attempts {
        0 => Duration::seconds(30),
        1 => Duration::minutes(2),
        2 => Duration::minutes(10),
        3 => Duration::minutes(30),
        _ => Duration::hours(1),
    }
}

fn settle_error(store: &LocalStore, error: Option<&str>) -> Result<(), DbError> {
    store.set_sync_state(KEY_LAST_ERROR, error.unwrap_or_default())
}

pub fn hidden_status() -> SyncStatus {
    SyncStatus {
        pending_worklogs: 0,
        pending_screenshots: 0,
        tasks: 0,
        last_push_at: None,
        last_pull_at: None,
        last_error: None,
    }
}

pub fn status(store: &LocalStore) -> Result<SyncStatus, DbError> {
    Ok(SyncStatus {
        pending_worklogs: store.pending_worklogs()?,
        pending_screenshots: store.pending_screenshots()?,
        tasks: store.tasks()?.len() as i64,
        last_push_at: store
            .sync_state(KEY_LAST_PUSH)?
            .filter(|value| !value.is_empty()),
        last_pull_at: store
            .sync_state(KEY_LAST_PULL)?
            .filter(|value| !value.is_empty()),
        last_error: store
            .sync_state(KEY_LAST_ERROR)?
            .filter(|value| !value.is_empty()),
    })
}

fn entry_from(row: &PendingWorklog) -> SyncEntry {
    let clean = |value: &Option<String>| value.clone().filter(|text| !text.is_empty());
    // Legacy rows have no segments column value and fall back to totals only.
    let idle_segments = row
        .segments
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Vec<crate::idle::StopSegment>>(raw).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|segment| IdleSegmentPayload {
            started_at: segment.started_at.to_rfc3339(),
            ended_at: segment.ended_at.to_rfc3339(),
            idle_seconds: segment.seconds,
        })
        .collect();
    SyncEntry {
        client_id: row.client_id.clone(),
        item_id: clean(&row.item_id),
        sprint_id: clean(&row.sprint_id),
        started_at: row.started_at.clone(),
        ended_at: row.ended_at.clone(),
        duration_seconds: row.duration_seconds,
        idle_seconds: row.idle_seconds,
        idle_note: clean(&row.idle_note),
        idle_segments,
        source: "TIMER".to_string(),
        comment: row.comment.clone(),
    }
}

fn due_batch() -> Result<Vec<PendingWorklog>, DbError> {
    let now = Utc::now().to_rfc3339();
    crate::db::with_store(|store| store.due_worklogs(&now, SYNC_BATCH_SIZE))
}

/// Push due worklogs, then refresh the task cache. Safe to call repeatedly.
pub async fn run_once(client: &ApiClient) -> SyncReport {
    let mut report = SyncReport::default();

    crate::live::retry_pending_stop(client).await;
    if let Err(error) = crate::live::ensure_capture_lease(client).await {
        crate::transparency::log(
            "capture.lease",
            serde_json::json!({ "ok": false, "error": error }),
        );
    }
    report.deletions = crate::live::submit_pending_deletions(client).await;
    report.uploaded = crate::live::upload_pending(client).await;
    crate::live::maybe_heartbeat(client).await;

    match due_batch() {
        Ok(batch) if !batch.is_empty() => {
            let entries: Vec<SyncEntry> = batch.iter().map(entry_from).collect();
            match client.sync_worklogs(&entries).await {
                Ok(ack) => {
                    report.pushed = ack.created.len();
                    report.skipped = ack.skipped.len();
                    crate::transparency::log(
                        "sync.push",
                        serde_json::json!({
                            "pushed": report.pushed,
                            "skipped": report.skipped,
                            "failed": 0,
                        }),
                    );
                    let ids: Vec<String> = batch.iter().map(|row| row.client_id.clone()).collect();
                    let _ = crate::db::with_store(|store| {
                        for id in &ids {
                            store.delete_worklog(id)?;
                        }
                        store.set_sync_state(KEY_LAST_PUSH, &Utc::now().to_rfc3339())?;
                        settle_error(store, None)?;
                        Ok(())
                    });
                }
                Err(error) => {
                    let message = error.to_string();
                    crate::transparency::log(
                        "sync.push",
                        serde_json::json!({
                            "pushed": 0,
                            "failed": batch.len(),
                            "error": message,
                        }),
                    );
                    let _ = crate::db::with_store(|store| {
                        for row in &batch {
                            let attempts = row.attempts + 1;
                            let next = Utc::now() + backoff(attempts);
                            store.mark_worklog_attempt(
                                &row.client_id,
                                attempts,
                                Some(&next.to_rfc3339()),
                                Some(&message),
                            )?;
                        }
                        settle_error(store, Some(&message))?;
                        Ok(())
                    });
                    report.failed = batch.len();
                    report.error = Some(message);
                }
            }
        }
        Ok(_) => {}
        Err(error) => report.error = Some(error.to_string()),
    }

    let clear_error = report.error.is_none();
    match client.fetch_my_tasks().await {
        Ok(tasks) => {
            report.tasks = tasks.len();
            crate::transparency::log("sync.pull", serde_json::json!({ "tasks": report.tasks }));
            let _ = crate::db::with_store(|store| {
                store.replace_tasks(&tasks)?;
                store.set_sync_state(KEY_LAST_PULL, &Utc::now().to_rfc3339())?;
                if clear_error {
                    settle_error(store, None)?;
                }
                Ok(())
            });
        }
        Err(error) => {
            if report.error.is_none() {
                let message = error.to_string();
                report.error = Some(message.clone());
                let _ = crate::db::with_store(|store| settle_error(store, Some(&message)));
            }
        }
    }

    report
}

/// Push every 20 s and pull tasks every 5 minutes while signed in.
pub fn spawn_worker() {
    std::thread::spawn(move || {
        let mut last_pull: Option<DateTime<Utc>> = None;
        loop {
            std::thread::sleep(StdDuration::from_secs(20));
            if !crate::device::signed_in() {
                continue;
            }
            let client = ApiClient::from_env();
            let due_pull = last_pull
                .map(|last| (Utc::now() - last).num_seconds() >= 300)
                .unwrap_or(true);
            let report = tauri::async_runtime::block_on(run_once(&client));
            let _ = tauri::async_runtime::block_on(crate::remote::poll(&client));
            if due_pull || report.tasks > 0 {
                last_pull = Some(Utc::now());
            }
            if report.failed > 0 {
                tracing::warn!(
                    failed = report.failed,
                    "worklog sync failed; retrying with backoff"
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};

    use super::{backoff, status};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [21u8; 32];

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        (dir, store)
    }

    fn queue(store: &LocalStore, id: &str) {
        store
            .enqueue_worklog(
                id,
                Some("item-1"),
                None,
                "2026-11-28T09:00:00Z",
                "2026-11-28T09:30:00Z",
                1800,
                None,
            )
            .expect("enqueue");
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff(0), Duration::seconds(30));
        assert_eq!(backoff(1), Duration::minutes(2));
        assert_eq!(backoff(2), Duration::minutes(10));
        assert_eq!(backoff(3), Duration::minutes(30));
        assert_eq!(backoff(9), Duration::hours(1));
    }

    #[test]
    fn clearing_the_error_resets_the_status() {
        let (_dir, store) = store();
        store
            .set_sync_state(super::KEY_LAST_ERROR, "network down")
            .expect("seed error");
        assert_eq!(
            status(&store).expect("status").last_error.as_deref(),
            Some("network down")
        );

        super::settle_error(&store, None).expect("clear");
        assert!(status(&store).expect("status").last_error.is_none());

        super::settle_error(&store, Some("still down")).expect("set");
        assert_eq!(
            status(&store).expect("status").last_error.as_deref(),
            Some("still down")
        );
    }

    #[test]
    fn due_selection_respects_backoff_and_status_counts() {
        let (_dir, store) = store();
        queue(&store, "a");
        queue(&store, "b");

        let due = store
            .due_worklogs(&Utc::now().to_rfc3339(), 50)
            .expect("due");
        assert_eq!(due.len(), 2);

        let future = (Utc::now() + Duration::minutes(5)).to_rfc3339();
        store
            .mark_worklog_attempt("a", 1, Some(&future), Some("offline"))
            .expect("mark");
        let due = store
            .due_worklogs(&Utc::now().to_rfc3339(), 50)
            .expect("due");
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].client_id, "b");

        let snapshot = status(&store).expect("status");
        assert_eq!(snapshot.pending_worklogs, 2);
        assert_eq!(snapshot.last_error, None);

        store.delete_worklog("b").expect("delete");
        assert_eq!(status(&store).expect("status").pending_worklogs, 1);
    }
}
