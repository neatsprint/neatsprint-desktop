//! Review tray (M3-T28).
//!
//! Pending captures are listed with a countdown to the moment they would become visible
//! to managers. Previews are decrypted in memory, downscaled and sent to the webview as
//! a data URL; plaintext never touches disk. Delete removes the blob and the row at once.

use std::fs;
use std::io::Cursor;

use base64::Engine;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::capture::{decrypt_frame, CaptureError};
use crate::capture_lease::CaptureLease;
use crate::db::LocalStore;
use crate::device::DeviceIdentity;

const KEY_WINDOW_HOURS: &str = "review.window_hours";
pub const DEFAULT_WINDOW_HOURS: u64 = 24;
const PREVIEW_MAX_EDGE: u32 = 480;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureItem {
    pub id: String,
    pub captured_at: String,
    pub bytes: u64,
    pub remaining_seconds: i64,
    pub expired: bool,
    pub state: String,
}

pub fn window_hours(store: &LocalStore) -> Result<u64, CaptureError> {
    Ok(store
        .sync_state(KEY_WINDOW_HOURS)?
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(DEFAULT_WINDOW_HOURS))
}

pub fn set_window_hours(store: &LocalStore, hours: u64) -> Result<(), CaptureError> {
    store.set_sync_state(KEY_WINDOW_HOURS, &hours.max(1).to_string())?;
    Ok(())
}

pub fn list(store: &LocalStore, now: DateTime<Utc>) -> Result<Vec<CaptureItem>, CaptureError> {
    let window = window_hours(store)? as i64 * 3600;
    let mut items = Vec::new();
    for (id, captured_at, path, state) in store.screenshot_items()? {
        let captured = DateTime::parse_from_rfc3339(&captured_at)
            .map(|value| value.with_timezone(&Utc))
            .unwrap_or(now);
        let remaining = window - (now - captured).num_seconds();
        items.push(CaptureItem {
            id,
            captured_at,
            bytes: fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0),
            remaining_seconds: remaining.max(0),
            expired: remaining <= 0,
            state,
        });
    }
    Ok(items)
}

/// Decrypt in memory, downscale and return `data:image/png;base64,...`.
pub fn preview(store: &LocalStore, id: &str) -> Result<String, CaptureError> {
    let path = store
        .screenshot_items()?
        .into_iter()
        .find(|(row_id, _, _, _)| row_id == id)
        .map(|(_, _, path, _)| path)
        .ok_or_else(|| CaptureError::Source("capture not found".to_string()))?;

    let blob = fs::read(path)?;
    let plain = decrypt_frame(&blob)?;
    let image = image::load_from_memory(&plain)
        .map_err(|error| CaptureError::Source(format!("decode failed: {error}")))?;
    let thumbnail = image.thumbnail(PREVIEW_MAX_EDGE, PREVIEW_MAX_EDGE);
    let mut png = Vec::new();
    thumbnail
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|error| CaptureError::Source(format!("encode failed: {error}")))?;

    let encoded = base64::engine::general_purpose::STANDARD.encode(png);
    Ok(format!("data:image/png;base64,{encoded}"))
}

/// Destroy a capture now: blob and row. Leased captures also queue a signed deletion intent
/// (IMP-AGT-02) so the server records a tombstone even if the blob was never uploaded.
pub fn delete(store: &LocalStore, id: &str) -> Result<usize, CaptureError> {
    let leased = store.leased_screenshot_meta(id)?.is_some();
    let identity =
        if leased {
            Some(DeviceIdentity::load_or_create().map_err(|error| {
                CaptureError::Key(format!("device identity unavailable: {error}"))
            })?)
        } else {
            None
        };
    delete_with_identity(store, id, identity.as_ref())
}

pub fn delete_with_identity(
    store: &LocalStore,
    id: &str,
    identity: Option<&DeviceIdentity>,
) -> Result<usize, CaptureError> {
    if let Some(meta) = store.leased_screenshot_meta(id)? {
        let lease: CaptureLease = serde_json::from_str(&meta.lease_json)
            .map_err(|error| CaptureError::Key(format!("lease snapshot is malformed: {error}")))?;
        let identity = identity.ok_or_else(|| {
            CaptureError::Key("device identity is required for a leased deletion".to_string())
        })?;
        let client_id = uuid::Uuid::now_v7().to_string();
        let slot_index = u32::try_from(meta.slot_index)
            .map_err(|_| CaptureError::Key("capture slot index is out of range".to_string()))?;
        let signature =
            identity.sign_capture_deletion(&lease, slot_index, &client_id, &meta.slot_time);
        store.enqueue_capture_deletion(
            &client_id,
            &lease.id,
            meta.slot_index,
            &meta.slot_time,
            &lease.tenant_id,
            &lease.user_id,
            &lease.device_id,
            &signature,
        )?;
    }
    let path = store
        .screenshot_items()?
        .into_iter()
        .find(|(row_id, _, _, _)| row_id == id)
        .map(|(_, _, path, _)| path);

    if let Some(path) = path {
        if !path.is_empty() {
            let _ = fs::remove_file(path);
        }
    }
    store.delete_screenshot_row(id)?;
    crate::transparency::log("capture.deleted", serde_json::json!({ "id": id }));
    Ok(store.screenshot_items()?.len())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chrono::{Duration, TimeZone, Utc};

    use super::{delete, list, preview, set_window_hours, window_hours, DEFAULT_WINDOW_HOURS};
    use crate::capture::{captures_dir, encrypt_frame};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [13u8; 32];
    const KEY: [u8; 32] = [14u8; 32];

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        (dir, store)
    }

    fn insert_frame(store: &LocalStore, captured_at: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        std::env::set_var("NEATSPRINT_CAPTURE_KEY_B64", STANDARD.encode(KEY));

        let image = image::RgbaImage::from_pixel(8, 8, image::Rgba([10, 20, 30, 255]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .expect("png");
        let blob = encrypt_frame(&png).expect("encrypt");
        let dir = captures_dir(store);
        fs::create_dir_all(&dir).expect("captures dir");
        let id = uuid::Uuid::new_v4().to_string();
        let path = dir.join(format!("{id}.bin"));
        fs::write(&path, &blob).expect("write blob");
        store
            .insert_screenshot(
                &id,
                captured_at,
                &path.display().to_string(),
                "ENCRYPTED",
                None,
            )
            .expect("row");
        id
    }

    #[test]
    fn window_defaults_and_persists() {
        let (_dir, store) = store();
        assert_eq!(window_hours(&store).expect("window"), DEFAULT_WINDOW_HOURS);
        set_window_hours(&store, 72).expect("set");
        assert_eq!(window_hours(&store).expect("window"), 72);
    }

    #[test]
    fn list_counts_down_and_marks_expired() {
        let (_dir, store) = store();
        let now = Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap();
        let fresh = (now - Duration::hours(1)).to_rfc3339();
        let old = (now - Duration::hours(30)).to_rfc3339();
        insert_frame(&store, &fresh);
        insert_frame(&store, &old);

        let items = list(&store, now).expect("list");
        assert_eq!(items.len(), 2);
        assert!(items
            .iter()
            .any(|item| !item.expired && item.remaining_seconds > 0));
        assert!(items
            .iter()
            .any(|item| item.expired && item.remaining_seconds == 0));
    }

    #[test]
    fn preview_is_a_small_png_and_delete_removes_everything() {
        let (_dir, store) = store();
        let id = insert_frame(&store, &Utc::now().to_rfc3339());
        let data = preview(&store, &id).expect("preview");
        assert!(data.starts_with("data:image/png;base64,"));
        let encoded = data.trim_start_matches("data:image/png;base64,");
        use base64::{engine::general_purpose::STANDARD, Engine};
        let png = STANDARD.decode(encoded).expect("base64");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G']));
        assert_eq!(store.screenshot_items().expect("rows").len(), 1);

        let path = store
            .screenshot_items()
            .expect("rows")
            .first()
            .map(|(_, _, path, _)| path.clone())
            .unwrap();
        assert_eq!(delete(&store, &id).expect("delete"), 0);
        assert!(!std::path::Path::new(&path).exists());
        assert_eq!(store.screenshot_items().expect("rows").len(), 0);
    }

    #[test]
    fn deleting_leased_capture_queues_signed_deletion_intent() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::SigningKey;

        use super::delete_with_identity;
        use crate::capture::captures_dir;
        use crate::capture_lease::CaptureLease;
        use crate::device::DeviceIdentity;

        std::env::set_var("NEATSPRINT_CAPTURE_KEY_B64", STANDARD.encode(KEY));
        let (_dir, store) = store();
        let image = image::RgbaImage::from_pixel(8, 8, image::Rgba([10, 20, 30, 255]));
        let mut png = Vec::new();
        image
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .expect("png");
        let blob = encrypt_frame(&png).expect("encrypt");
        let dir = captures_dir(&store);
        fs::create_dir_all(&dir).expect("captures dir");
        let id = uuid::Uuid::now_v7().to_string();
        let path = dir.join(format!("{id}.bin"));
        fs::write(&path, &blob).expect("write blob");

        let now = Utc::now();
        let lease = CaptureLease {
            id: "11111111-1111-7111-8111-111111111111".to_string(),
            tenant_id: "22222222-2222-7222-8222-222222222222".to_string(),
            user_id: "33333333-3333-7333-8333-333333333333".to_string(),
            device_id: "44444444-4444-7444-8444-444444444444".to_string(),
            seed: "0123456789abcdef".repeat(4),
            issued_at: now,
            expires_at: now + Duration::hours(1),
            min_interval_seconds: 180,
            max_interval_seconds: 420,
            max_slots: 20,
            status: "ACTIVE".to_string(),
        };
        let slot_time = crate::capture_lease::canonical_captured_at(
            crate::capture_lease::slot_time(&lease, 0).unwrap(),
        );
        let lease_json = serde_json::to_string(&lease).expect("lease json");
        store
            .insert_leased_screenshot(
                &id,
                &slot_time,
                &path.display().to_string(),
                None,
                &lease.id,
                0,
                crate::capture_lease::GENESIS_HASH,
                "receipt-sig",
                &lease_json,
                &slot_time,
            )
            .expect("leased row");
        let identity =
            DeviceIdentity::for_test(SigningKey::from_bytes(&[5u8; 32]), &lease.device_id);
        assert_eq!(
            delete_with_identity(&store, &id, Some(&identity)).expect("delete"),
            0
        );
        let pending = store
            .due_capture_deletions("9999-12-31T23:59:59Z", 10)
            .expect("pending deletions");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].lease_id, lease.id);
        assert_eq!(pending[0].slot_index, 0);
        assert_eq!(pending[0].slot_time, slot_time);
        assert_eq!(pending[0].device_id, lease.device_id);
        assert!(!pending[0].signature.is_empty());
        assert!(store.leased_screenshot_meta(&id).expect("meta").is_none());
    }
}
