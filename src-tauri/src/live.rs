//! Live server session and capture uploads (M3-T41/T42).
//!
//! The local timer remains the source of truth for durations, but while online it also
//! opens a work + monitoring session so the web shows the running timer, and it uploads
//! captures (decrypted in memory) to the server, which KMS-encrypts them.

use chrono::{Duration, Utc};
use serde_json::json;

use crate::api::{
    ApiClient, CaptureDeletionIntentUpload, CaptureReceiptUpload, IdleSegmentPayload,
};
use crate::db::{DbError, LocalStore};
use crate::idle::IdleSegmentView;
use crate::timer::TimerSnapshot;

const K_WORK: &str = "timer.work_session";
const K_MONITOR: &str = "timer.monitor_session";
const K_PENDING_STOP: &str = "timer.pending_stop";
const K_LAST_HEARTBEAT: &str = "timer.last_heartbeat";

fn get(store: &LocalStore, key: &str) -> Option<String> {
    store
        .sync_state(key)
        .ok()
        .flatten()
        .filter(|value| !value.is_empty())
}

const TERMINAL_START_ERRORS: &[&str] = &[
    "sprint_required",
    "invalid_item",
    "invalid_sprint",
    "agent_upgrade_required",
    "managed_device_required",
    "permission_denied",
    "device_inactive",
    "Timer already running.",
];

fn terminal_start_error(error: &str) -> bool {
    TERMINAL_START_ERRORS
        .iter()
        .any(|code| error.contains(code))
}

fn start_error_message(error: &str) -> String {
    if error.contains("sprint_required") {
        "Choose a task in a sprint to log time, or ask an admin to allow logging time without a sprint."
            .to_string()
    } else {
        error
            .strip_prefix("the server rejected the request: ")
            .unwrap_or(error)
            .to_string()
    }
}

/// Local policy gate before a timer starts. Returns an outer error for store failures and an
/// inner error for the policy rejection.
fn start_allowed(
    store: &crate::db::LocalStore,
    item_id: Option<&str>,
) -> Result<Result<(), String>, crate::db::DbError> {
    if store.allow_time_without_sprint() {
        return Ok(Ok(()));
    }
    match item_id {
        None => Ok(Err(
            "Choose a task in a sprint to log time, or ask an admin to allow logging time without a sprint."
                .to_string(),
        )),
        Some(id) => {
            let task = store.tasks()?.into_iter().find(|task| task.id == id);
            match task {
                Some(task) if task.sprint_id.is_some() => Ok(Ok(())),
                Some(_) => Ok(Err(
                    "Choose a task in a sprint to log time, or pick another task.".to_string(),
                )),
                // Unknown cached task: let the server validate the item/sprint.
                None => Ok(Ok(())),
            }
        }
    }
}

pub async fn start_timer(item_id: Option<&str>) -> Result<TimerSnapshot, String> {
    if !crate::device::signed_in() {
        return Err("Sign in to track work.".to_string());
    }
    // Respect the tenant policy before starting: when a sprint/task is required, an empty
    // selection can never sync, so refuse the start locally as well as on the server.
    crate::db::with_store(|store| start_allowed(store, item_id))
        .map_err(|error| error.to_string())??;
    let was_idle =
        crate::db::with_store(crate::timer::is_idle).map_err(|error| error.to_string())?;
    let snapshot = crate::db::with_store(|store| crate::timer::start(store, item_id))
        .map_err(|error| error.to_string())?;
    // Starting while running or paused is a no-op; opening a second server session would
    // double-count the same minutes.
    if !was_idle {
        return Ok(snapshot);
    }
    let live = publish_start(snapshot.item_id.as_deref()).await;
    if let Err(error) = &live {
        if terminal_start_error(error) {
            // The server explicitly rejected this start; a local-only timer would queue a
            // worklog and captures that can never sync. Roll it back and tell the person.
            let _ = crate::db::with_store(crate::timer::cancel);
            crate::transparency::log("session.start_rejected", json!({ "error": error }));
            return Err(start_error_message(error));
        }
        tracing::warn!(%error, "live session unavailable; using the local queue");
    }
    // Only try the status change when the server session opened, so an offline start does not
    // queue two more doomed requests. It is best effort: the timer must never depend on it.
    if live.is_ok() {
        if let Some(item_id) = snapshot.item_id.as_deref() {
            if let Err(error) = mark_in_progress(item_id).await {
                crate::transparency::log(
                    "task.transition_failed",
                    json!({ "item_id": item_id, "error": error }),
                );
            }
        }
    }
    Ok(snapshot)
}

/// Move a task to `IN_PROGRESS` when its timer starts (server-side, then the cache).
/// `IN_REVIEW` and `DONE` are reopened after the user confirms in the start dialog.
async fn mark_in_progress(item_id: &str) -> Result<bool, String> {
    let client = ApiClient::from_env();
    let status = client
        .fetch_item_status(item_id)
        .await
        .map_err(|error| error.to_string())?;
    if !should_mark_in_progress(&status) {
        return Ok(false);
    }
    client
        .transition_item(item_id, "IN_PROGRESS")
        .await
        .map_err(|error| error.to_string())?;
    crate::db::with_store(|store| store.set_task_status(item_id, "IN_PROGRESS"))
        .map_err(|error| error.to_string())?;
    crate::transparency::log(
        "task.transitioned",
        json!({ "item_id": item_id, "to": "IN_PROGRESS" }),
    );
    Ok(true)
}

fn should_mark_in_progress(status: &str) -> bool {
    matches!(status, "TODO" | "IN_REVIEW" | "DONE")
}

/// Move a task without opening a timer (the stop dialog's next-status option).
pub async fn transition_task(item_id: &str, status: &str) -> Result<String, String> {
    let client = ApiClient::from_env();
    client
        .transition_item(item_id, status)
        .await
        .map_err(|error| error.to_string())?;
    crate::db::with_store(|store| store.set_task_status(item_id, status))
        .map_err(|error| error.to_string())?;
    crate::transparency::log(
        "task.transitioned",
        json!({ "item_id": item_id, "to": status, "source": "stop_dialog" }),
    );
    Ok(status.to_string())
}

async fn publish_start(item_id: Option<&str>) -> Result<(), String> {
    let client = ApiClient::from_env();
    let device = crate::device::stored_device_id()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "device is not registered".to_string())?;

    // Clear any stale server session left by a crash before opening a new one.
    let _ = client.stop_work(None, None, None, 0, None, &[]).await;
    if let Some(previous) = crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
        .ok()
        .flatten()
    {
        let _ = client.stop_monitoring(&previous).await;
    }
    let work = client
        .start_work(item_id)
        .await
        .map_err(|e| e.to_string())?;
    let monitor = client
        .start_monitoring(&work, &device)
        .await
        .map_err(|e| e.to_string())?;

    crate::db::with_store(|store| {
        store.set_sync_state(K_WORK, &work)?;
        store.set_sync_state(K_MONITOR, &monitor)?;
        store.set_sync_state(K_LAST_HEARTBEAT, "")?;
        Ok(())
    })
    .map_err(|error: DbError| error.to_string())?;

    crate::transparency::log(
        "session.start",
        json!({ "work_session": work, "monitor_session": monitor }),
    );
    let _ = ensure_capture_lease(&client).await;
    Ok(())
}

/// Fetch or renew this device's server capture lease and persist it in SQLCipher (ADR-049).
pub async fn ensure_capture_lease(client: &ApiClient) -> Result<(), String> {
    let Some(device) = crate::device::stored_device_id()
        .map_err(|error| error.to_string())?
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    let lease = client
        .issue_capture_lease(&device)
        .await
        .map_err(|error| error.to_string())?;
    crate::db::with_store(|store| crate::capture_lease::save_lease(store, &lease))
        .map_err(|error| error.to_string())?;
    Ok(())
}

pub async fn pause_timer() -> Result<TimerSnapshot, String> {
    let snapshot = crate::db::with_store(crate::timer::pause).map_err(|e| e.to_string())?;
    if has_session() {
        let _ = ApiClient::from_env().pause_work().await;
    }
    Ok(snapshot)
}

pub async fn resume_timer() -> Result<TimerSnapshot, String> {
    if !crate::device::signed_in() {
        return Err("Sign in to track work.".to_string());
    }
    let item_id = crate::db::with_store(|store| {
        crate::timer::snapshot_now(store).map(|snapshot| snapshot.item_id)
    })
    .map_err(|error| error.to_string())?;
    crate::db::with_store(|store| start_allowed(store, item_id.as_deref()))
        .map_err(|error| error.to_string())??;
    let snapshot = crate::db::with_store(crate::timer::resume).map_err(|e| e.to_string())?;
    if has_session() {
        let _ = ApiClient::from_env().resume_work().await;
    }
    Ok(snapshot)
}

fn has_session() -> bool {
    crate::db::with_store(|store| Ok(get(store, K_WORK).is_some())).unwrap_or(false)
}

/// Convert the snapshot's idle periods into the payload shape the worklog expects.
fn stop_segments(segments: &[IdleSegmentView]) -> Vec<IdleSegmentPayload> {
    segments
        .iter()
        .map(|segment| IdleSegmentPayload {
            started_at: segment.started_at.to_rfc3339(),
            ended_at: (segment.started_at + Duration::seconds(segment.idle_seconds)).to_rfc3339(),
            idle_seconds: segment.idle_seconds,
        })
        .collect()
}

/// Trim the optional stop comment and keep it inside the server's 2000-character limit.
fn stop_comment(comment: Option<&str>) -> Option<String> {
    comment
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| text.chars().take(2000).collect())
}

pub async fn stop_timer(comment: Option<&str>) -> Result<TimerSnapshot, String> {
    let comment = stop_comment(comment);
    let snapshot = crate::db::with_store(|store| crate::timer::stop(store, comment.as_deref()))
        .map_err(|e| e.to_string())?;
    if let (Some(client_id), Some(seconds)) = (snapshot.client_id.clone(), snapshot.stopped_seconds)
    {
        let segments = stop_segments(&snapshot.idle_segments);
        let client = ApiClient::from_env();
        match client
            .stop_work(
                Some(seconds),
                Some(&client_id),
                comment.as_deref(),
                snapshot.idle_logged_seconds,
                snapshot.idle_note.as_deref(),
                &segments,
            )
            .await
        {
            Ok(true) => {
                if let Some(monitor) = crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
                    .ok()
                    .flatten()
                {
                    let _ = client.stop_monitoring(&monitor).await;
                }
                let _ = crate::db::with_store(|store| {
                    store.delete_worklog(&client_id)?;
                    store.set_sync_state(K_WORK, "")?;
                    store.set_sync_state(K_MONITOR, "")?;
                    store.set_sync_state(K_PENDING_STOP, "")?;
                    Ok(())
                });
                crate::transparency::log(
                    "session.stop",
                    json!({ "seconds": seconds, "live": true }),
                );
            }
            Ok(false) => {
                // The whole run was offline, so the server never opened a session.
                // Keep the queued worklog: /work/sync will record it with this
                // client id, comment included.
                if let Some(monitor) = crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
                    .ok()
                    .flatten()
                {
                    let _ = client.stop_monitoring(&monitor).await;
                }
                let _ = crate::db::with_store(|store| {
                    store.set_sync_state(K_WORK, "")?;
                    store.set_sync_state(K_MONITOR, "")?;
                    store.set_sync_state(K_PENDING_STOP, "")?;
                    Ok(())
                });
                crate::transparency::log(
                    "session.stop",
                    json!({ "seconds": seconds, "live": false, "queued": true }),
                );
            }
            Err(error) => {
                let pending = json!({
                    "client_id": client_id,
                    "elapsed_seconds": seconds,
                    "comment": comment,
                    "idle_seconds": snapshot.idle_logged_seconds,
                    "idle_note": snapshot.idle_note,
                    "idle_segments": segments,
                })
                .to_string();
                let _ =
                    crate::db::with_store(|store| store.set_sync_state(K_PENDING_STOP, &pending));
                crate::transparency::log(
                    "session.stop",
                    json!({ "seconds": seconds, "live": false, "error": error.to_string() }),
                );
            }
        }
    }
    Ok(snapshot)
}

/// Push a stop that failed offline. If the server session is still open it is stopped and the
/// queued entry removed; if the run started offline the entry stays queued for `/work/sync`.
pub async fn retry_pending_stop(client: &ApiClient) {
    let Some(raw) = crate::db::with_store(|store| Ok(get(store, K_PENDING_STOP)))
        .ok()
        .flatten()
    else {
        return;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let client_id = value["client_id"].as_str().unwrap_or_default().to_string();
    if client_id.is_empty() {
        return;
    }
    let seconds = value["elapsed_seconds"].as_i64().unwrap_or(0);
    let comment = value["comment"].as_str().filter(|text| !text.is_empty());
    let idle_seconds = value["idle_seconds"].as_i64().unwrap_or(0);
    let idle_note = value["idle_note"].as_str().filter(|text| !text.is_empty());
    let idle_segments: Vec<IdleSegmentPayload> =
        serde_json::from_value(value["idle_segments"].clone()).unwrap_or_default();
    match client
        .stop_work(
            Some(seconds),
            Some(&client_id),
            comment,
            idle_seconds,
            idle_note,
            &idle_segments,
        )
        .await
    {
        Ok(true) => {
            if let Some(monitor) = crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
                .ok()
                .flatten()
            {
                let _ = client.stop_monitoring(&monitor).await;
            }
            let _ = crate::db::with_store(|store| {
                store.delete_worklog(&client_id)?;
                store.set_sync_state(K_PENDING_STOP, "")?;
                store.set_sync_state(K_WORK, "")?;
                store.set_sync_state(K_MONITOR, "")?;
                Ok(())
            });
        }
        Ok(false) => {
            // No server session to stop (the run started offline). Leave the
            // queued worklog for /work/sync instead of dropping the entry.
            let _ = crate::db::with_store(|store| {
                store.set_sync_state(K_PENDING_STOP, "")?;
                store.set_sync_state(K_WORK, "")?;
                store.set_sync_state(K_MONITOR, "")?;
                Ok(())
            });
        }
        Err(_) => {}
    }
}

/// The monitoring session id for the current live timer, if any.
pub fn current_monitor_session() -> Option<String> {
    crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
        .ok()
        .flatten()
}

/// Submit queued, offline-signed capture deletion intents (IMP-AGT-02).
pub async fn submit_pending_deletions(client: &ApiClient) -> usize {
    let rows =
        crate::db::with_store(|store| store.due_capture_deletions(&Utc::now().to_rfc3339(), 10))
            .unwrap_or_default();
    let mut submitted = 0;
    for row in rows {
        let intent = CaptureDeletionIntentUpload {
            lease_id: row.lease_id.clone(),
            slot_index: row.slot_index,
            client_id: row.client_id.clone(),
            slot_time: row.slot_time.clone(),
            signature: row.signature.clone(),
        };
        match client.submit_capture_deletion(&intent).await {
            Ok(()) => {
                let _ =
                    crate::db::with_store(|store| store.delete_capture_deletion(&row.client_id));
                crate::transparency::log(
                    "capture.deletion",
                    json!({ "id": row.client_id, "slot_index": row.slot_index }),
                );
                submitted += 1;
            }
            Err(error) => {
                let message = error.to_string();
                let code = message.split(':').next().unwrap_or("").trim();
                let terminal = matches!(
                    code,
                    "window_closed"
                        | "capture_lease_not_found"
                        | "capture_slot_invalid"
                        | "capture_deletion_invalid"
                        | "device_inactive"
                        | "permission_denied"
                );
                if terminal {
                    let _ = crate::db::with_store(|store| {
                        store.delete_capture_deletion(&row.client_id)
                    });
                    crate::transparency::log(
                        "capture.deletion_dropped",
                        json!({ "id": row.client_id, "error": message }),
                    );
                } else {
                    let next = Utc::now() + crate::sync::backoff(row.attempts + 1);
                    let _ = crate::db::with_store(|store| {
                        store.mark_capture_deletion_attempt(
                            &row.client_id,
                            row.attempts + 1,
                            Some(&next.to_rfc3339()),
                            Some(&message),
                        )
                    });
                }
            }
        }
    }
    submitted
}

/// Upload encrypted captures for their own (possibly stopped) monitoring session.
pub async fn upload_pending(client: &ApiClient) -> usize {
    let Some(device) = crate::device::stored_device_id().ok().flatten() else {
        return 0;
    };

    let rows = crate::db::with_store(|store| store.due_screenshots(&Utc::now().to_rfc3339(), 10))
        .unwrap_or_default();

    let mut uploaded = 0;
    for row in rows {
        let mark = |error: &str| {
            if row.attempts == 0 {
                crate::transparency::log(
                    "capture.upload_error",
                    json!({ "id": row.id, "error": error }),
                );
            }
            let next = Utc::now() + crate::sync::backoff(row.attempts + 1);
            let _ = crate::db::with_store(|store| {
                store.mark_screenshot_attempt(
                    &row.id,
                    row.attempts + 1,
                    Some(&next.to_rfc3339()),
                    Some(error),
                )
            });
        };
        // Captures taken before v2 rows may not carry a session; fall back to the
        // active one while the timer still runs.
        let Some(monitor) = row.session_id.clone().or_else(current_monitor_session) else {
            mark("no monitoring session is open for this capture");
            continue;
        };

        let blob = match std::fs::read(&row.blob_path) {
            Ok(blob) => blob,
            Err(error) => {
                mark(&error.to_string());
                continue;
            }
        };
        let png = match crate::capture::decrypt_frame(&blob) {
            Ok(png) => png,
            Err(error) => {
                mark(&error.to_string());
                continue;
            }
        };
        let (width, height) = image::load_from_memory(&png)
            .map(|image| (image.width().max(1), image.height().max(1)))
            .unwrap_or((1, 1));

        let receipt = match (
            row.lease_id.as_ref(),
            row.slot_index,
            row.prev_hash.as_ref(),
            row.receipt_signature.as_ref(),
        ) {
            (Some(lease_id), Some(slot_index), Some(prev_hash), Some(signature)) => {
                Some(CaptureReceiptUpload {
                    lease_id: lease_id.clone(),
                    slot_index,
                    client_capture_id: row.id.clone(),
                    ciphertext_sha256: crate::device::hex_sha256(&png),
                    prev_hash: prev_hash.clone(),
                    receipt_signature: signature.clone(),
                })
            }
            _ => None,
        };

        match client
            .upload_screenshot(
                &monitor,
                &device,
                &row.captured_at,
                width,
                height,
                png,
                receipt.as_ref(),
            )
            .await
        {
            Ok(()) => {
                let _ = std::fs::remove_file(&row.blob_path);
                let _ = crate::db::with_store(|store| store.delete_screenshot_row(&row.id));
                crate::transparency::log("capture.uploaded", json!({ "id": row.id }));
                uploaded += 1;
            }
            Err(error) => mark(&error.to_string()),
        }
    }
    uploaded
}

/// Activity heartbeat for the monitoring session, at most once a minute.
pub async fn maybe_heartbeat(client: &ApiClient) {
    let running = crate::db::with_store(|store| {
        Ok(crate::timer::state(store)? == crate::timer::TimerState::Running)
    })
    .unwrap_or(false);
    if !running {
        return;
    }
    let Some(monitor) = crate::db::with_store(|store| Ok(get(store, K_MONITOR)))
        .ok()
        .flatten()
    else {
        return;
    };
    let last = crate::db::with_store(|store| Ok(get(store, K_LAST_HEARTBEAT)))
        .ok()
        .flatten()
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(&value).ok())
        .map(|value| value.with_timezone(&Utc));
    let due = last
        .map(|last| (Utc::now() - last).num_seconds() >= 60)
        .unwrap_or(true);
    if !due {
        return;
    }
    if client
        .heartbeat_monitor(&monitor, 60, crate::idle::idle_seconds() as i64)
        .await
        .is_ok()
    {
        let _ = crate::db::with_store(|store| {
            store.set_sync_state(K_LAST_HEARTBEAT, &Utc::now().to_rfc3339())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{should_mark_in_progress, start_error_message, terminal_start_error};

    #[test]
    fn terminal_start_errors_roll_back_the_local_timer() {
        assert!(terminal_start_error(
            "the server rejected the request: sprint_required: Choose a sprint to log time."
        ));
        assert!(terminal_start_error(
            "the server rejected the request: agent_upgrade_required: Update the agent."
        ));
        assert!(terminal_start_error(
            "the server rejected the request: managed_device_required: Ask an admin."
        ));
        assert!(!terminal_start_error("network error: connection refused"));
    }

    #[test]
    fn sprint_policy_blocks_starting_without_a_task_or_sprint() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = crate::db::LocalStore::open_with(dir.path(), &[19u8; 32]).expect("store");
        store
            .set_sync_state(crate::db::KEY_ALLOW_WITHOUT_SPRINT, "false")
            .expect("policy");
        assert!(super::start_allowed(&store, None).expect("store").is_err());
        let task = |sprint_id: Option<&str>| crate::db::CachedTask {
            id: "task-1".to_string(),
            project_id: "project-1".to_string(),
            sprint_id: sprint_id.map(str::to_string),
            key: "AUTH-1".to_string(),
            title: "One".to_string(),
            status: "TODO".to_string(),
            updated_at: "2026-12-18T09:00:00Z".to_string(),
        };
        store.upsert_task(&task(None)).expect("task");
        assert!(super::start_allowed(&store, Some("task-1"))
            .expect("store")
            .is_err());
        store.upsert_task(&task(Some("sprint-1"))).expect("task");
        assert!(super::start_allowed(&store, Some("task-1"))
            .expect("store")
            .is_ok());
        store
            .set_sync_state(crate::db::KEY_ALLOW_WITHOUT_SPRINT, "true")
            .expect("policy");
        assert!(super::start_allowed(&store, None).expect("store").is_ok());
    }

    #[test]
    fn sprint_required_error_tells_the_person_what_to_do() {
        let message = start_error_message(
            "the server rejected the request: sprint_required: Choose a sprint to log time.",
        );
        assert!(message.contains("Choose a task in a sprint"));
    }

    #[test]
    fn starting_reopens_review_and_done_tasks_as_in_progress() {
        for status in ["TODO", "IN_REVIEW", "DONE"] {
            assert!(
                should_mark_in_progress(status),
                "{status} should move to IN_PROGRESS when its timer starts"
            );
        }
        for status in ["IN_PROGRESS", "BLOCKED", ""] {
            assert!(
                !should_mark_in_progress(status),
                "{status} must not be moved by starting a timer"
            );
        }
    }
}
