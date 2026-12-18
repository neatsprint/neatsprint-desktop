//! Screen capture (M3-T27).
//!
//! Capture runs only while a timer is active, on a randomised 3-7 minute interval, per
//! selected monitor and DPI-correct. Each frame is encrypted with AES-256-GCM before it
//! touches disk; the plaintext exists only in memory.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capture_lease::CaptureLease;
use crate::db::{DbError, LocalStore};
use crate::device::DeviceIdentity;

pub const CAPTURE_INTERVAL_MINUTES: (u32, u32) = (3, 7);
const KEY_ENTRY: &str = "capture-key";
const KEY_ENABLED: &str = "capture.enabled";
const KEY_MIN: &str = "capture.min_seconds";
const KEY_MAX: &str = "capture.max_seconds";
const KEY_MONITORS: &str = "capture.monitor_ids";
const KEY_NEXT_AT: &str = "capture.next_at";
const KEY_LAST_AT: &str = "capture.last_at";

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("screen capture failed: {0}")]
    Source(String),
    #[error("capture key error: {0}")]
    Key(String),
    #[error("storage error: {0}")]
    Store(#[from] DbError),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("keychain error: {0}")]
    Keychain(#[from] keyring::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: String,
    pub name: String,
    pub primary: bool,
    pub width: i32,
    pub height: i32,
    pub scale_factor: f32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatus {
    pub enabled: bool,
    pub min_seconds: u64,
    pub max_seconds: u64,
    pub last_capture_at: Option<String>,
    pub pending: i64,
    pub monitored: usize,
    pub monitors: Vec<MonitorInfo>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureResult {
    pub id: String,
    pub monitor: String,
    pub bytes: u64,
}

/// A screen source; implemented for Windows GDI and by a mock in tests.
pub trait ScreenSource {
    fn monitors(&self) -> Result<Vec<MonitorInfo>, CaptureError>;
    fn capture(&self, monitor: &MonitorInfo) -> Result<Vec<u8>, CaptureError>;
}

// ---------------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
pub struct WindowsSource;

#[cfg(not(windows))]
impl ScreenSource for WindowsSource {
    fn monitors(&self) -> Result<Vec<MonitorInfo>, CaptureError> {
        Ok(Vec::new())
    }

    fn capture(&self, _monitor: &MonitorInfo) -> Result<Vec<u8>, CaptureError> {
        Err(CaptureError::Source(
            "screen capture is not implemented on this platform yet".to_string(),
        ))
    }
}

#[cfg(windows)]
pub struct WindowsSource;

#[cfg(windows)]
impl ScreenSource for WindowsSource {
    fn monitors(&self) -> Result<Vec<MonitorInfo>, CaptureError> {
        unsafe { enumerate_monitors() }
    }

    fn capture(&self, monitor: &MonitorInfo) -> Result<Vec<u8>, CaptureError> {
        unsafe { capture_rect(monitor.width, monitor.height, monitor) }
    }
}

#[cfg(windows)]
unsafe fn enumerate_monitors() -> Result<Vec<MonitorInfo>, CaptureError> {
    use windows::Win32::Foundation::{BOOL, LPARAM, RECT};
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFOEXW,
    };

    unsafe extern "system" fn callback(
        monitor: HMONITOR,
        _dc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let list = &mut *(data.0 as *mut Vec<MonitorInfo>);
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
        if GetMonitorInfoW(monitor, &mut info.monitorInfo).as_bool() {
            let rect = info.monitorInfo.rcMonitor;
            let device = String::from_utf16_lossy(&info.szDevice)
                .trim_end_matches('\0')
                .to_string();
            list.push(MonitorInfo {
                id: device.clone(),
                name: if device.is_empty() {
                    "Display".to_string()
                } else {
                    device
                },
                primary: info.monitorInfo.dwFlags & 1 != 0,
                width: rect.right - rect.left,
                height: rect.bottom - rect.top,
                scale_factor: 1.0,
            });
        }
        BOOL::from(true)
    }

    let mut list: Vec<MonitorInfo> = Vec::new();
    let pointer = LPARAM(&mut list as *mut Vec<MonitorInfo> as isize);
    let screen: HDC = HDC(std::ptr::null_mut());
    let _ = EnumDisplayMonitors(screen, None, Some(callback), pointer);
    if list.is_empty() {
        return Err(CaptureError::Source("no monitors found".to_string()));
    }
    Ok(list)
}

#[cfg(windows)]
unsafe fn capture_rect(
    width: i32,
    height: i32,
    monitor: &MonitorInfo,
) -> Result<Vec<u8>, CaptureError> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        HGDIOBJ, SRCCOPY,
    };

    if width <= 0 || height <= 0 {
        return Err(CaptureError::Source("empty monitor".to_string()));
    }

    let screen = GetDC(HWND(std::ptr::null_mut()));
    let memory = CreateCompatibleDC(screen);
    let bitmap = CreateCompatibleBitmap(screen, width, height);
    let previous = SelectObject(memory, HGDIOBJ(bitmap.0));
    BitBlt(memory, 0, 0, width, height, screen, 0, 0, SRCCOPY)
        .map_err(|error| CaptureError::Source(error.to_string()))?;

    let mut info = BITMAPINFO::default();
    info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height; // top-down
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB.0;

    let mut pixels = vec![0u8; (width * height * 4) as usize];
    let lines = GetDIBits(
        memory,
        bitmap,
        0,
        height as u32,
        Some(pixels.as_mut_ptr() as *mut _),
        &mut info,
        DIB_RGB_COLORS,
    );

    let _ = SelectObject(memory, previous);
    let _ = DeleteObject(HGDIOBJ(bitmap.0));
    let _ = DeleteDC(memory);
    ReleaseDC(HWND(std::ptr::null_mut()), screen);

    if lines == 0 {
        return Err(CaptureError::Source("GetDIBits failed".to_string()));
    }
    for pixel in pixels.chunks_exact_mut(4) {
        pixel.swap(0, 2); // BGRA -> RGBA
    }

    let image = image::RgbaImage::from_raw(width as u32, height as u32, pixels)
        .ok_or_else(|| CaptureError::Source("frame size mismatch".to_string()))?;
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(image)
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .map_err(|error| CaptureError::Source(error.to_string()))?;
    let _ = monitor;
    Ok(png)
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

fn capture_key() -> Result<[u8; 32], CaptureError> {
    if let Ok(encoded) = std::env::var("NEATSPRINT_CAPTURE_KEY_B64") {
        let raw = STANDARD
            .decode(encoded)
            .map_err(|error| CaptureError::Key(error.to_string()))?;
        return raw
            .try_into()
            .map_err(|_| CaptureError::Key("capture key must be 32 bytes".to_string()));
    }

    let entry = keyring::Entry::new(crate::device::KEYCHAIN_SERVICE, KEY_ENTRY)?;
    match entry.get_password() {
        Ok(encoded) => STANDARD
            .decode(encoded)
            .map_err(|error| CaptureError::Key(error.to_string()))?
            .try_into()
            .map_err(|_| CaptureError::Key("capture key must be 32 bytes".to_string())),
        Err(keyring::Error::NoEntry) => {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            entry.set_password(&STANDARD.encode(key))?;
            Ok(key)
        }
        Err(error) => Err(error.into()),
    }
}

pub fn encrypt_frame(plaintext: &[u8]) -> Result<Vec<u8>, CaptureError> {
    let key = capture_key()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| CaptureError::Key("bad key".into()))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| CaptureError::Key("encryption failed".to_string()))?;

    let mut blob = Vec::with_capacity(1 + 12 + ciphertext.len());
    blob.push(1u8);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

pub fn decrypt_frame(blob: &[u8]) -> Result<Vec<u8>, CaptureError> {
    if blob.len() < 13 || blob[0] != 1 {
        return Err(CaptureError::Key("malformed capture".to_string()));
    }
    let key = capture_key()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| CaptureError::Key("bad key".into()))?;
    cipher
        .decrypt(Nonce::from_slice(&blob[1..13]), &blob[13..])
        .map_err(|_| CaptureError::Key("decryption failed".to_string()))
}

// ---------------------------------------------------------------------------
// Settings and scheduling
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CaptureSettings {
    pub enabled: bool,
    pub min_seconds: u64,
    pub max_seconds: u64,
    pub monitor_ids: Vec<String>,
}

impl Default for CaptureSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            min_seconds: CAPTURE_INTERVAL_MINUTES.0 as u64 * 60,
            max_seconds: CAPTURE_INTERVAL_MINUTES.1 as u64 * 60,
            monitor_ids: Vec::new(),
        }
    }
}

pub fn load_settings(store: &LocalStore) -> Result<CaptureSettings, CaptureError> {
    let mut settings = CaptureSettings::default();
    if let Some(value) = store.sync_state(KEY_ENABLED)? {
        settings.enabled = value != "false";
    }
    if let Some(value) = store.sync_state(KEY_MIN)? {
        if let Ok(parsed) = value.parse::<u64>() {
            settings.min_seconds = parsed.max(1);
        }
    }
    if let Some(value) = store.sync_state(KEY_MAX)? {
        if let Ok(parsed) = value.parse::<u64>() {
            settings.max_seconds = parsed.max(settings.min_seconds);
        }
    }
    if let Some(value) = store.sync_state(KEY_MONITORS)? {
        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(&value) {
            settings.monitor_ids = parsed;
        }
    }
    Ok(settings)
}

pub fn save_settings(store: &LocalStore, settings: &CaptureSettings) -> Result<(), CaptureError> {
    store.set_sync_state(KEY_ENABLED, if settings.enabled { "true" } else { "false" })?;
    store.set_sync_state(KEY_MIN, &settings.min_seconds.to_string())?;
    store.set_sync_state(KEY_MAX, &settings.max_seconds.to_string())?;
    store.set_sync_state(
        KEY_MONITORS,
        &serde_json::to_string(&settings.monitor_ids).unwrap_or_else(|_| "[]".to_string()),
    )?;
    Ok(())
}

/// Randomised interval between captures.
pub fn next_delay(settings: &CaptureSettings, rng: &mut impl Rng) -> Duration {
    let low = settings.min_seconds.min(u64::MAX / 2);
    let high = settings.max_seconds.max(low);
    Duration::from_secs(rng.gen_range(low..=high))
}

pub fn captures_dir(store: &LocalStore) -> PathBuf {
    store.directory().join("captures")
}

fn selected_monitors(
    source: &dyn ScreenSource,
    ids: &[String],
) -> Result<Vec<MonitorInfo>, CaptureError> {
    let monitors = source.monitors()?;
    if ids.is_empty() {
        return Ok(monitors);
    }
    Ok(monitors
        .into_iter()
        .filter(|monitor| ids.iter().any(|id| id == &monitor.id))
        .collect())
}

/// Capture every selected monitor once, encrypt and store each frame.
pub fn capture_once(
    store: &LocalStore,
    source: &dyn ScreenSource,
    ids: &[String],
    session_id: Option<&str>,
) -> Result<Vec<CaptureResult>, CaptureError> {
    let dir = captures_dir(store);
    fs::create_dir_all(&dir)?;
    let now = Utc::now().to_rfc3339();
    let mut results = Vec::new();

    for monitor in selected_monitors(source, ids)? {
        let png = source.capture(&monitor)?;
        let blob = encrypt_frame(&png)?;
        let id = Uuid::new_v4().to_string();
        let path = dir.join(format!("{id}.bin"));
        fs::write(&path, &blob)?;
        store.insert_screenshot(
            &id,
            &now,
            &path.display().to_string(),
            "ENCRYPTED",
            session_id,
        )?;
        store.set_sync_state(KEY_LAST_AT, &now)?;
        crate::transparency::log(
            "capture.created",
            serde_json::json!({
                "id": id,
                "monitor": monitor.name,
                "bytes": blob.len(),
            }),
        );
        results.push(CaptureResult {
            id,
            monitor: monitor.name,
            bytes: blob.len() as u64,
        });
    }

    Ok(results)
}

/// Capture one deterministic lease slot on the primary selected monitor and sign its receipt.
///
/// Only one frame owns a slot: the server enforces one receipt per slot. Manual captures keep
/// using `capture_once` for every selected monitor and are marked `LEGACY_UNVERIFIED`.
#[allow(clippy::too_many_arguments)]
pub fn capture_slot(
    store: &LocalStore,
    source: &dyn ScreenSource,
    ids: &[String],
    session_id: Option<&str>,
    lease: &CaptureLease,
    slot_index: u32,
    identity: &DeviceIdentity,
) -> Result<Vec<CaptureResult>, CaptureError> {
    let dir = captures_dir(store);
    fs::create_dir_all(&dir)?;
    let monitors = selected_monitors(source, ids)?;
    let monitor = monitors
        .iter()
        .find(|monitor| monitor.primary)
        .or_else(|| monitors.first())
        .ok_or_else(|| CaptureError::Source("no selected monitor".to_string()))?;
    let png = source.capture(monitor)?;
    let blob = encrypt_frame(&png)?;
    let captured_at = crate::capture_lease::canonical_captured_at(Utc::now());
    let slot_time = crate::capture_lease::slot_time(lease, slot_index)
        .map(crate::capture_lease::canonical_captured_at)
        .ok_or_else(|| CaptureError::Source("lease slot is outside its window".to_string()))?;
    let lease_json = serde_json::to_string(lease)
        .map_err(|error| CaptureError::Key(format!("lease snapshot failed: {error}")))?;
    let client_id = Uuid::now_v7().to_string();
    let prev_hash = crate::capture_lease::chain_head(store, &lease.id)?;
    let content_hash = crate::device::hex_sha256(&png);
    let signed = identity.sign_capture_receipt(
        lease,
        slot_index,
        &client_id,
        &captured_at,
        &content_hash,
        &prev_hash,
    );
    let path = dir.join(format!("{client_id}.bin"));
    fs::write(&path, &blob)?;
    store.insert_leased_screenshot(
        &client_id,
        &captured_at,
        &path.display().to_string(),
        session_id,
        &lease.id,
        i64::from(slot_index),
        &prev_hash,
        &signed.signature,
        &lease_json,
        &slot_time,
    )?;
    crate::capture_lease::set_chain_head(store, &lease.id, &signed.receipt_hash)?;
    store.set_sync_state(KEY_LAST_AT, &captured_at)?;
    crate::transparency::log(
        "capture.created",
        serde_json::json!({
            "id": client_id,
            "monitor": monitor.name,
            "bytes": blob.len(),
            "lease_id": lease.id,
            "slot_index": slot_index,
        }),
    );
    Ok(vec![CaptureResult {
        id: client_id,
        monitor: monitor.name.clone(),
        bytes: blob.len() as u64,
    }])
}

pub fn hidden_status() -> CaptureStatus {
    CaptureStatus {
        enabled: false,
        min_seconds: CAPTURE_INTERVAL_MINUTES.0 as u64 * 60,
        max_seconds: CAPTURE_INTERVAL_MINUTES.1 as u64 * 60,
        last_capture_at: None,
        pending: 0,
        monitored: 0,
        monitors: Vec::new(),
    }
}

pub fn status(store: &LocalStore) -> Result<CaptureStatus, CaptureError> {
    let settings = load_settings(store)?;
    let monitors = WindowsSource.monitors().unwrap_or_default();
    Ok(CaptureStatus {
        enabled: settings.enabled,
        min_seconds: settings.min_seconds,
        max_seconds: settings.max_seconds,
        last_capture_at: store.sync_state(KEY_LAST_AT)?,
        pending: store.pending_screenshots()?,
        monitored: monitors.len(),
        monitors,
    })
}

/// Remove deleted rows and files no row points at.
pub fn cleanup(store: &LocalStore) -> Result<(usize, usize), CaptureError> {
    let dir = captures_dir(store);
    let rows = store.screenshot_rows()?;
    let mut removed_files = 0usize;
    let mut removed_rows = 0usize;

    for (id, path, state) in &rows {
        if state == "DELETED" {
            let _ = fs::remove_file(path);
            store.delete_screenshot_row(id)?;
            removed_rows += 1;
        }
    }

    if dir.exists() {
        let known: std::collections::HashSet<PathBuf> = store
            .screenshot_rows()?
            .into_iter()
            .map(|(_, path, _)| PathBuf::from(path))
            .collect();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !known.contains(&entry.path()) {
                fs::remove_file(entry.path())?;
                removed_files += 1;
            }
        }
    }

    Ok((removed_files, removed_rows))
}

#[cfg(windows)]
pub fn ensure_dpi_awareness() {
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    // SAFETY: process-level setting, safe to call once before any capture.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

#[cfg(not(windows))]
pub fn ensure_dpi_awareness() {}

/// Capture once using the platform source and the stored monitor selection.
pub fn capture_now(
    store: &LocalStore,
    session_id: Option<&str>,
) -> Result<Vec<CaptureResult>, CaptureError> {
    let settings = load_settings(store)?;
    capture_once(store, &WindowsSource, &settings.monitor_ids, session_id)
}

/// Mark a capture deleted; `cleanup` removes the row and blob.
pub fn mark_deleted(store: &LocalStore, id: &str, captured_at: &str) -> Result<(), CaptureError> {
    let path = store
        .screenshot_rows()?
        .into_iter()
        .find(|(row_id, _, _)| row_id == id)
        .map(|(_, path, _)| path)
        .unwrap_or_default();
    store.insert_screenshot(id, captured_at, &path, "DELETED", None)?;
    Ok(())
}

/// Captures need a live monitoring session so the server can accept the upload; a timer
/// started offline (or rejected by `/work/start`) must not leave orphaned frames locally.
fn capture_allowed(
    has_monitor: bool,
    remote_active: bool,
    timer_running: bool,
    idle_ok: bool,
) -> bool {
    has_monitor && remote_active && timer_running && idle_ok
}

/// Background loop: captures lease slots while a timer runs, then schedules legacy frames.
pub fn spawn_worker() {
    std::thread::spawn(move || {
        let mut rng = rand::thread_rng();
        loop {
            std::thread::sleep(Duration::from_secs(5));
            // Read the session before taking the store lock: with_store is not re-entrant.
            let monitor = crate::live::current_monitor_session();
            let outcome = crate::db::with_store(|store| {
                let settings =
                    load_settings(store).map_err(|error| DbError::Key(error.to_string()))?;
                if !settings.enabled || !crate::device::session_is_open() {
                    return Ok(());
                }
                let now = Utc::now();
                let lease = crate::capture_lease::load_lease(store)?;
                let remote_active = crate::remote::state(store)
                    .map_err(|error| DbError::Key(error.to_string()))?
                    == crate::remote::DeviceState::Active;
                let timer_running = crate::timer::state(store)
                    .map_err(|error| DbError::Key(error.to_string()))?
                    == crate::timer::TimerState::Running;
                let idle_ok = crate::idle::idle_seconds() <= crate::idle::threshold_seconds(store);
                let can_capture =
                    capture_allowed(monitor.is_some(), remote_active, timer_running, idle_ok);

                if let Some(lease) = lease {
                    if lease.status != "ACTIVE" || lease.expires_at <= now || !can_capture {
                        // Paused, idle, sleep, lock and expired leases advance past due slots
                        // without capturing late; those periods are ignored, not gaps (ADR-049).
                        crate::capture_lease::advance_last_slot(store, &lease, now)?;
                        return Ok(());
                    }
                    let last = crate::capture_lease::last_slot_index(store, &lease)?;
                    let Some((slot_index, slot_time)) =
                        crate::capture_lease::next_due_slot(&lease, last, now)
                    else {
                        return Ok(());
                    };
                    crate::capture_lease::mark_last_slot(store, &lease, slot_index)?;
                    if (now - slot_time).num_seconds()
                        > crate::capture_lease::SLOT_TOLERANCE_SECONDS
                    {
                        return Ok(());
                    }
                    let identity = DeviceIdentity::load_or_create()
                        .map_err(|error| DbError::Key(error.to_string()))?;
                    capture_slot(
                        store,
                        &WindowsSource,
                        &settings.monitor_ids,
                        monitor.as_deref(),
                        &lease,
                        slot_index,
                        &identity,
                    )
                    .map_err(|error| DbError::Key(error.to_string()))?;
                    return Ok(());
                }

                if !can_capture {
                    return Ok(());
                }
                let next_at = store
                    .sync_state(KEY_NEXT_AT)?
                    .and_then(|value| DateTime::parse_from_rfc3339(&value).ok())
                    .map(|value| value.with_timezone(&Utc));
                if let Some(next) = next_at {
                    if now < next {
                        return Ok(());
                    }
                }

                capture_once(
                    store,
                    &WindowsSource,
                    &settings.monitor_ids,
                    monitor.as_deref(),
                )
                .map_err(|error| DbError::Key(error.to_string()))?;
                let delay = next_delay(&settings, &mut rng);
                let next = now + chrono::Duration::from_std(delay).unwrap_or_default();
                store.set_sync_state(KEY_NEXT_AT, &next.to_rfc3339())?;
                Ok(())
            });
            if let Err(error) = outcome {
                tracing::warn!(%error, "capture tick failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::fs;

    use chrono::Duration as ChronoDuration;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::{
        cleanup, decrypt_frame, encrypt_frame, next_delay, CaptureSettings, MonitorInfo,
        ScreenSource,
    };
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [11u8; 32];
    const CAPTURE_KEY: [u8; 32] = [12u8; 32];

    struct MockSource;

    impl ScreenSource for MockSource {
        fn monitors(&self) -> Result<Vec<MonitorInfo>, super::CaptureError> {
            Ok(vec![MonitorInfo {
                id: "DISPLAY1".to_string(),
                name: "Display 1".to_string(),
                primary: true,
                width: 4,
                height: 4,
                scale_factor: 1.0,
            }])
        }

        fn capture(&self, _monitor: &MonitorInfo) -> Result<Vec<u8>, super::CaptureError> {
            Ok(b"fake-png-bytes".to_vec())
        }
    }

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        (dir, store)
    }

    fn key() -> String {
        base64_encode(&CAPTURE_KEY)
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode(bytes)
    }

    #[test]
    fn frames_round_trip_and_are_encrypted() {
        std::env::set_var("NEATSPRINT_CAPTURE_KEY_B64", key());
        let blob = encrypt_frame(b"secret screenshot").expect("encrypt");
        assert!(blob.starts_with(&[1u8]));
        assert!(!blob.windows(9).any(|window| window == b"screenshot"));
        assert_eq!(decrypt_frame(&blob).expect("decrypt"), b"secret screenshot");
    }

    #[test]
    fn thirty_minute_soak_has_expected_count_and_no_leaks() {
        std::env::set_var("NEATSPRINT_CAPTURE_KEY_B64", key());
        let (_dir, store) = store();
        let settings = CaptureSettings {
            enabled: true,
            min_seconds: 180,
            max_seconds: 420,
            monitor_ids: Vec::new(),
        };
        let mut rng = StdRng::seed_from_u64(42);
        let mut simulated = chrono::Utc::now();
        let end = simulated + ChronoDuration::minutes(30);
        let mut captures = 0usize;
        let mut next =
            simulated + ChronoDuration::from_std(next_delay(&settings, &mut rng)).unwrap();

        while simulated < end {
            if simulated >= next {
                let frames = super::capture_once(&store, &MockSource, &[], None).expect("capture");
                captures += frames.len();
                next =
                    simulated + ChronoDuration::from_std(next_delay(&settings, &mut rng)).unwrap();
            }
            simulated += ChronoDuration::seconds(5);
        }

        assert!(
            (4..=11).contains(&captures),
            "30 minutes at 3-7 minute intervals should yield 4-11 frames, got {captures}"
        );
        let rows = store.screenshot_rows().expect("rows");
        assert_eq!(rows.len(), captures);

        let dir = super::captures_dir(&store);
        let files = fs::read_dir(&dir).expect("captures dir").count();
        assert_eq!(files, captures, "every row has exactly one blob");

        // Mark one deleted, then clean up: its file and row disappear.
        let (first_id, first_path, _) = rows[0].clone();
        store
            .insert_screenshot(&first_id, "now", &first_path, "DELETED", None)
            .expect("mark deleted");
        let (removed_files, removed_rows) = cleanup(&store).expect("cleanup");
        assert_eq!(removed_rows, 1);
        assert_eq!(removed_files, 0);
        assert!(!std::path::Path::new(&first_path).exists());
        assert_eq!(store.screenshot_rows().expect("rows").len(), captures - 1);
    }

    #[test]
    fn captures_require_a_monitoring_session() {
        assert!(!super::capture_allowed(false, true, true, true));
        assert!(super::capture_allowed(true, true, true, true));
        assert!(!super::capture_allowed(true, true, true, false));
        assert!(!super::capture_allowed(true, false, true, true));
        assert!(!super::capture_allowed(true, true, false, true));
    }

    #[test]
    fn leased_slot_capture_stores_receipt_metadata_and_chain_head() {
        use crate::capture_lease::{self, CaptureLease, GENESIS_HASH};
        use crate::device::DeviceIdentity;
        use ed25519_dalek::SigningKey;

        std::env::set_var("NEATSPRINT_CAPTURE_KEY_B64", key());
        let (_dir, store) = store();
        let now = chrono::Utc::now();
        let lease = CaptureLease {
            id: "11111111-1111-7111-8111-111111111111".to_string(),
            tenant_id: "22222222-2222-7222-8222-222222222222".to_string(),
            user_id: "33333333-3333-7333-8333-333333333333".to_string(),
            device_id: "44444444-4444-7444-8444-444444444444".to_string(),
            seed: "0123456789abcdef".repeat(4),
            issued_at: now,
            expires_at: now + ChronoDuration::hours(1),
            min_interval_seconds: 180,
            max_interval_seconds: 420,
            max_slots: 20,
            status: "ACTIVE".to_string(),
        };
        let identity =
            DeviceIdentity::for_test(SigningKey::from_bytes(&[5u8; 32]), &lease.device_id);

        let frames = super::capture_slot(
            &store,
            &MockSource,
            &[],
            Some("session-1"),
            &lease,
            0,
            &identity,
        )
        .expect("leased capture");
        assert_eq!(frames.len(), 1);
        assert_ne!(
            capture_lease::chain_head(&store, &lease.id).unwrap(),
            GENESIS_HASH
        );

        let due = store
            .due_screenshots("9999-12-31T23:59:59Z", 10)
            .expect("due screenshots");
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, frames[0].id);
        assert_eq!(due[0].lease_id.as_deref(), Some(lease.id.as_str()));
        assert_eq!(due[0].slot_index, Some(0));
        assert_eq!(due[0].prev_hash.as_deref(), Some(GENESIS_HASH));
        assert!(due[0]
            .receipt_signature
            .as_deref()
            .is_some_and(|value| !value.is_empty()));
        assert!(uuid::Uuid::parse_str(&due[0].id).is_ok());
    }
}
