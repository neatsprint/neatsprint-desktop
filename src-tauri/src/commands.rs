//! IPC commands exposed to the UI.

use serde::Serialize;

use crate::api::ApiClient;
use crate::db;
use crate::device::{self, DeviceError, DeviceIdentity, DeviceStatus};
use crate::timer::{self, TimerSnapshot};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub version: String,
    pub api_base: String,
    pub signed_in: bool,
    pub timer_state: String,
}

fn message(error: DeviceError) -> String {
    error.to_string()
}

/// Snapshot of the agent for the status screen.
#[tauri::command]
pub fn agent_status(app: tauri::AppHandle) -> AgentStatus {
    let api_base = std::env::var("NEATSPRINT_API_BASE")
        .unwrap_or_else(|_| "http://localhost:8000/api/v1".to_string());

    AgentStatus {
        version: app.package_info().version.to_string(),
        api_base,
        signed_in: device::signed_in(),
        timer_state: db::with_store(timer::state)
            .unwrap_or_default()
            .as_str()
            .to_string(),
    }
}

#[tauri::command]
pub fn timer_status() -> Result<TimerSnapshot, String> {
    db::with_store(timer::snapshot_now).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn timer_start(item_id: Option<String>) -> Result<TimerSnapshot, String> {
    db::with_store(|store| timer::start(store, item_id.as_deref()))
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn timer_pause() -> Result<TimerSnapshot, String> {
    db::with_store(timer::pause).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn timer_resume() -> Result<TimerSnapshot, String> {
    db::with_store(timer::resume).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn timer_stop() -> Result<TimerSnapshot, String> {
    db::with_store(timer::stop).map_err(|error| error.to_string())
}

/// Device identity: created on first run, public half only ever leaves the machine.
#[tauri::command]
pub fn device_status() -> Result<DeviceStatus, String> {
    let identity = DeviceIdentity::load_or_create().map_err(message)?;
    Ok(DeviceStatus {
        device_id: identity.device_id.clone().unwrap_or_default(),
        public_key: identity.public_key_b64(),
        signed_in: device::signed_in(),
    })
}

/// Sign in, register this device and swap the session for a device-bound one.
#[tauri::command]
pub async fn connect(email: String, password: String) -> Result<DeviceStatus, String> {
    let client = ApiClient::from_env();
    let mut identity = DeviceIdentity::load_or_create().map_err(message)?;
    let device_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Desktop agent".to_string());

    let unbound = client.login(&email, &password).await.map_err(message)?;
    let record = client
        .register_device(
            &unbound.access_token,
            &device_name,
            &identity.public_key_b64(),
        )
        .await
        .map_err(message)?;
    identity.set_server_device_id(&record.id).map_err(message)?;
    let bound = client
        .bind_session(&unbound.access_token, &identity)
        .await
        .map_err(message)?;
    device::store_tokens(&bound).map_err(message)?;

    Ok(DeviceStatus {
        device_id: record.id,
        public_key: identity.public_key_b64(),
        signed_in: true,
    })
}

/// Prove signed requests work: fetches the device list through the gateway.
#[tauri::command]
pub async fn signed_probe() -> Result<usize, String> {
    let client = ApiClient::from_env();
    let value = client
        .signed_get("/monitor/devices")
        .await
        .map_err(message)?;
    Ok(value.as_array().map(Vec::len).unwrap_or(0))
}

/// Pull the signed-in user's tasks and cache them in SQLCipher.
#[tauri::command]
pub async fn sync_tasks() -> Result<usize, String> {
    let client = ApiClient::from_env();
    let tasks = client.fetch_my_tasks().await.map_err(message)?;
    let count = tasks.len();
    db::with_store(|store| {
        for task in &tasks {
            store.upsert_task(task)?;
        }
        Ok(())
    })
    .map_err(|error| error.to_string())?;
    Ok(count)
}

/// Cached tasks for the quick switch, ordered by status.
#[tauri::command]
pub fn cached_tasks() -> Result<Vec<crate::db::CachedTask>, String> {
    db::with_store(|store| store.tasks()).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_status() -> Result<crate::capture::CaptureStatus, String> {
    db::with_store(|store| {
        crate::capture::status(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_now() -> Result<Vec<crate::capture::CaptureResult>, String> {
    db::with_store(|store| {
        crate::capture::capture_now(store)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_cleanup() -> Result<(usize, usize), String> {
    db::with_store(|store| {
        crate::capture::cleanup(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_set_enabled(enabled: bool) -> Result<crate::capture::CaptureStatus, String> {
    db::with_store(|store| {
        let mut settings = crate::capture::load_settings(store)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))?;
        settings.enabled = enabled;
        crate::capture::save_settings(store, &settings)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))?;
        crate::capture::status(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn captures_list() -> Result<Vec<crate::review::CaptureItem>, String> {
    db::with_store(|store| {
        crate::review::list(store, chrono::Utc::now())
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_preview(id: String) -> Result<String, String> {
    db::with_store(|store| {
        crate::review::preview(store, &id)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_delete(id: String) -> Result<usize, String> {
    db::with_store(|store| {
        crate::review::delete(store, &id)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

/// Pull the server privacy window so the countdown matches.
#[tauri::command]
pub async fn sync_policy() -> Result<u64, String> {
    let client = ApiClient::from_env();
    let hours = client.fetch_privacy_window().await.map_err(message)?;
    db::with_store(|store| {
        crate::review::set_window_hours(store, hours)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())?;
    Ok(hours)
}

#[tauri::command]
pub fn sync_status() -> Result<crate::sync::SyncStatus, String> {
    db::with_store(crate::sync::status).map_err(|error| error.to_string())
}

/// Every event sent to the server, read straight from the local file.
#[tauri::command]
pub fn transparency_tail(limit: Option<usize>) -> Vec<String> {
    crate::transparency::tail(limit.unwrap_or(20))
}

#[tauri::command]
pub fn transparency_path() -> String {
    crate::transparency::log_path().display().to_string()
}

#[tauri::command]
pub fn device_state() -> Result<crate::remote::DeviceState, String> {
    db::with_store(crate::remote::state).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn update_check(app: tauri::AppHandle) -> Result<crate::update::UpdateInfo, String> {
    crate::update::check(&app).await
}

#[tauri::command]
pub async fn update_install(app: tauri::AppHandle) -> Result<(), String> {
    crate::update::install(&app).await
}

#[tauri::command]
pub fn telemetry_status() -> crate::crash::TelemetryStatus {
    crate::crash::status()
}

#[tauri::command]
pub fn set_crash_opt_in(enabled: bool) -> Result<(), String> {
    let mut config = crate::crash::load_config();
    config.opt_in = enabled;
    crate::crash::save_config(&config).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn set_sentry_dsn(dsn: Option<String>) -> Result<(), String> {
    let mut config = crate::crash::load_config();
    config.dsn = dsn.filter(|value| !value.trim().is_empty());
    crate::crash::save_config(&config).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn send_test_crash_report() -> Result<crate::crash::CrashReport, String> {
    crate::crash::write_test_report()
}

#[tauri::command]
pub fn diagnostics() -> Result<crate::diagnostics::Diagnostics, String> {
    db::with_store(crate::diagnostics::collect).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn diagnostics_text() -> Result<String, String> {
    let diagnostics =
        db::with_store(crate::diagnostics::collect).map_err(|error| error.to_string())?;
    Ok(crate::diagnostics::render(&diagnostics))
}

/// Poll and apply remote commands immediately.
#[tauri::command]
pub async fn poll_commands() -> Result<usize, String> {
    let client = ApiClient::from_env();
    crate::remote::poll(&client).await
}

/// Push queued worklogs and refresh tasks now.
#[tauri::command]
pub async fn sync_now() -> Result<crate::sync::SyncReport, String> {
    let client = ApiClient::from_env();
    Ok(crate::sync::run_once(&client).await)
}

/// Encrypted local store: path, schema version, counts and encryption check.
#[tauri::command]
pub fn db_status() -> Result<crate::db::StoreStatus, String> {
    crate::db::LocalStore::open()
        .and_then(|store| store.status())
        .map_err(|error| error.to_string())
}

/// Forget the local tokens (the device key pair stays in the keychain).
#[tauri::command]
pub fn sign_out() -> Result<(), String> {
    device::clear_tokens().map_err(message)
}
