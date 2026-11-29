//! Signed auto-updater (M3-T32).
//!
//! Tauri's updater verifies the Ed25519 (minisign) signature over the release artefact
//! before installing. The agent only offers a newer version, honours a local phased
//! rollout percentage, and refuses prereleases unless explicitly allowed.

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri_plugin_updater::UpdaterExt;

use crate::db::{DbError, LocalStore};

const KEY_ROLLOUT: &str = "update.rollout_percent";
const KEY_ALLOW_PRERELEASE: &str = "update.allow_prerelease";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub available: bool,
    pub current: String,
    pub latest: Option<String>,
    pub notes: Option<String>,
    pub reason: Option<String>,
}

fn rollout_percent(store: &LocalStore) -> Result<u32, DbError> {
    Ok(store
        .sync_state(KEY_ROLLOUT)?
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(100)
        .min(100))
}

fn allow_prerelease(store: &LocalStore) -> Result<bool, DbError> {
    Ok(store
        .sync_state(KEY_ALLOW_PRERELEASE)?
        .map(|value| value == "true")
        .unwrap_or(false))
}

/// Stable bucket in 0..100 derived from the device id.
pub fn rollout_bucket(device_id: &str) -> u32 {
    let digest = Sha256::digest(device_id.as_bytes());
    u32::from(digest[0]) % 100
}

/// True when this device should see the update.
pub fn in_rollout(device_id: &str, percent: u32) -> bool {
    percent >= 100 || rollout_bucket(device_id) < percent
}

pub async fn check(app: &tauri::AppHandle) -> Result<UpdateInfo, String> {
    let current = app.package_info().version.to_string();
    let settings =
        crate::db::with_store(|store| Ok((rollout_percent(store)?, allow_prerelease(store)?)))
            .map_err(|error| error.to_string())?;
    let (percent, allow_pre) = settings;

    let updater = app.updater().map_err(|error| error.to_string())?;
    let update = updater.check().await.map_err(|error| error.to_string())?;
    let Some(update) = update else {
        return Ok(UpdateInfo {
            available: false,
            current,
            latest: None,
            notes: None,
            reason: Some("no newer signed release".to_string()),
        });
    };

    if !allow_pre && update.version.contains('-') {
        return Ok(UpdateInfo {
            available: false,
            current,
            latest: Some(update.version.clone()),
            notes: None,
            reason: Some("prerelease skipped".to_string()),
        });
    }

    let device_id = crate::device::stored_device_id()
        .ok()
        .flatten()
        .unwrap_or_default();
    if !in_rollout(&device_id, percent) {
        return Ok(UpdateInfo {
            available: false,
            current,
            latest: Some(update.version.clone()),
            notes: None,
            reason: Some(format!("phased rollout: {}% of devices", percent)),
        });
    }

    Ok(UpdateInfo {
        available: true,
        current,
        latest: Some(update.version.clone()),
        notes: update.body.clone(),
        reason: None,
    })
}

/// Download, verify and install the pending update (restarts the app).
pub async fn install(app: &tauri::AppHandle) -> Result<(), String> {
    let updater = app.updater().map_err(|error| error.to_string())?;
    let update = updater.check().await.map_err(|error| error.to_string())?;
    let Some(update) = update else {
        return Err("no update available".to_string());
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{in_rollout, rollout_bucket};

    #[test]
    fn rollout_buckets_are_deterministic_and_bounded() {
        let bucket = rollout_bucket("01a222b0-8fcc-723e-9607-bf593a48168a");
        assert!(bucket < 100);
        assert_eq!(
            bucket,
            rollout_bucket("01a222b0-8fcc-723e-9607-bf593a48168a")
        );
        assert!(in_rollout("device", 100));
        assert!(!in_rollout("device", 0));
    }
}
