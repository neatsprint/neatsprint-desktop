//! Remote device control (M3-T31).
//!
//! Monitoring queues signed SUSPEND / REVOKE / WIPE commands. The agent polls, applies
//! them locally and acknowledges. Revoke and wipe destroy the device identity so the
//! machine cannot keep using the old registration.
//!
//! `STOP_TIMER` (P2-T11) comes from the phone: it stops the live timer exactly like the Stop
//! button, so the time entry keeps its idle segments and client id, then acknowledges.

use std::fs;

use serde::Serialize;

use crate::api::ApiClient;
use crate::db::{DbError, LocalStore};
use crate::device;

const KEY_STATE: &str = "device.state";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeviceState {
    #[default]
    Active,
    Suspended,
    Revoked,
}

impl DeviceState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "suspended" => Self::Suspended,
            "revoked" => Self::Revoked,
            _ => Self::Active,
        }
    }
}

pub fn state(store: &LocalStore) -> Result<DeviceState, DbError> {
    Ok(store
        .sync_state(KEY_STATE)?
        .map(|value| DeviceState::parse(&value))
        .unwrap_or_default())
}

pub fn set_state(store: &LocalStore, state: DeviceState) -> Result<(), DbError> {
    store.set_sync_state(KEY_STATE, state.as_str())
}

/// Remove captures, queue rows, cached tasks and the transparency log.
pub fn wipe_local(store: &LocalStore) -> Result<(), crate::capture::CaptureError> {
    let captures = crate::capture::captures_dir(store);
    if captures.exists() {
        let _ = fs::remove_dir_all(&captures);
    }
    store.clear_local_data()?;
    let log = store.directory().join("transparency.log");
    let _ = fs::remove_file(&log);
    let _ = fs::remove_file(log.with_extension("log.1"));
    Ok(())
}

/// Apply a command locally. Token/keychain clearing happens for revoke and wipe.
pub fn apply(store: &LocalStore, kind: &str) -> Result<DeviceState, crate::capture::CaptureError> {
    match kind {
        "SUSPEND" => {
            let _ = crate::timer::pause(store);
            set_state(store, DeviceState::Suspended)?;
        }
        "RESUME" => {
            set_state(store, DeviceState::Active)?;
        }
        "REVOKE" => {
            let _ = crate::timer::pause(store);
            let _ = device::clear_identity();
            let _ = store.set_sync_state(crate::db::ACCOUNT_EMAIL, "");
            let _ = crate::capture_lease::clear_lease_state(store);
            set_state(store, DeviceState::Revoked)?;
        }
        "WIPE" => {
            let _ = crate::timer::pause(store);
            wipe_local(store)?;
            let _ = device::clear_identity();
            set_state(store, DeviceState::Revoked)?;
        }
        _ => {}
    }
    Ok(state(store)?)
}

/// Poll pending commands, apply and acknowledge them.
pub async fn poll(client: &ApiClient) -> Result<usize, String> {
    let Some(device_id) = device::stored_device_id().map_err(|error| error.to_string())? else {
        return Ok(0);
    };
    let commands = client
        .fetch_commands(&device_id)
        .await
        .map_err(|error| error.to_string())?;
    let mut applied = 0;
    for command in &commands {
        if command.kind == "STOP_TIMER" {
            // The phone asked for a stop: run the same path as the Stop button so the entry
            // keeps its idle segments and client id, then acknowledge. A failed stop stays
            // pending and is retried on the next poll (20 s).
            match crate::live::stop_timer(None).await {
                Ok(snapshot) => {
                    crate::transparency::log(
                        "device.command",
                        serde_json::json!({
                            "type": command.kind,
                            "seconds": snapshot.stopped_seconds,
                        }),
                    );
                    let _ = client.ack_command(&device_id, &command.id).await;
                    applied += 1;
                }
                Err(error) => {
                    tracing::warn!(%error, kind = command.kind, "remote stop failed");
                }
            }
            continue;
        }
        match crate::db::with_store(|store| {
            apply(store, &command.kind).map_err(|error| DbError::Key(error.to_string()))
        }) {
            Ok(state) => {
                crate::transparency::log(
                    "device.command",
                    serde_json::json!({ "type": command.kind, "state": state.as_str() }),
                );
                let _ = client.ack_command(&device_id, &command.id).await;
                applied += 1;
            }
            Err(error) => {
                tracing::warn!(%error, kind = command.kind, "remote command failed");
            }
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{apply, state, wipe_local, DeviceState};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [31u8; 32];

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        (dir, store)
    }

    #[test]
    fn suspend_and_wipe_change_state_and_destroy_data() {
        let (_dir, store) = store();
        store
            .enqueue_worklog(
                "c1",
                None,
                None,
                "2026-11-29T09:00:00Z",
                "2026-11-29T09:01:00Z",
                60,
                None,
            )
            .expect("queue");
        store
            .upsert_task(&crate::db::CachedTask {
                id: "t1".to_string(),
                project_id: "p1".to_string(),
                sprint_id: None,
                key: "AUTH-1".to_string(),
                title: "One".to_string(),
                status: "TODO".to_string(),
                updated_at: "2026-11-29T00:00:00Z".to_string(),
            })
            .expect("task");

        apply(&store, "SUSPEND").expect("suspend");
        assert_eq!(state(&store).expect("state"), DeviceState::Suspended);
        assert_eq!(store.pending_worklogs().expect("queue"), 1);

        apply(&store, "RESUME").expect("resume");
        assert_eq!(state(&store).expect("state"), DeviceState::Active);

        apply(&store, "SUSPEND").expect("suspend again");
        wipe_local(&store).expect("wipe");
        assert_eq!(store.pending_worklogs().expect("queue"), 0);
        assert_eq!(store.tasks().expect("tasks").len(), 0);
        assert!(!fs::exists(crate::capture::captures_dir(&store)).unwrap_or(false));
    }
}
