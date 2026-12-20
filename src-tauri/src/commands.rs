//! IPC commands exposed to the UI.

use serde::Serialize;

use crate::api::{ApiClient, LoginOutcome};
use crate::db;
use crate::device::{self, DeviceError, DeviceIdentity, DeviceStatus};
use crate::device_link::FinishedSignIn;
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

fn require_signed_in() -> Result<(), String> {
    if device::signed_in() {
        Ok(())
    } else {
        Err("Sign in to use this feature.".to_string())
    }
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
        timer_state: if device::signed_in() {
            db::with_store(timer::state)
                .unwrap_or_default()
                .as_str()
                .to_string()
        } else {
            "idle".to_string()
        },
    }
}

#[tauri::command]
pub fn timer_status() -> Result<TimerSnapshot, String> {
    if !device::signed_in() {
        return Ok(crate::timer::hidden());
    }
    db::with_store(crate::timer::snapshot_now).map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn timer_start(item_id: Option<String>) -> Result<TimerSnapshot, String> {
    crate::live::start_timer(item_id.as_deref()).await
}

#[tauri::command]
pub async fn timer_pause() -> Result<TimerSnapshot, String> {
    require_signed_in()?;
    crate::live::pause_timer().await
}

#[tauri::command]
pub async fn timer_resume() -> Result<TimerSnapshot, String> {
    require_signed_in()?;
    crate::live::resume_timer().await
}

#[tauri::command]
pub async fn timer_stop(comment: Option<String>) -> Result<TimerSnapshot, String> {
    require_signed_in()?;
    crate::live::stop_timer(comment.as_deref()).await
}

/// Move a task to another status (used by the stop dialog's next-status option).
#[tauri::command]
pub async fn task_transition(item_id: String, status: String) -> Result<String, String> {
    require_signed_in()?;
    crate::live::transition_task(&item_id, &status).await
}

/// Device identity: created on first run, public half only ever leaves the machine.
#[tauri::command]
pub fn device_status() -> Result<DeviceStatus, String> {
    let identity = DeviceIdentity::load_or_create().map_err(message)?;
    let email = db::with_store(|store| store.sync_state(db::ACCOUNT_EMAIL))
        .ok()
        .flatten()
        .filter(|value| !value.is_empty());
    Ok(DeviceStatus {
        device_id: identity.device_id.clone().unwrap_or_default(),
        public_key: identity.public_key_b64(),
        signed_in: device::signed_in(),
        email,
    })
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectResult {
    pub status: String,
    pub device: Option<DeviceStatus>,
    pub mfa_token: Option<String>,
}

fn status_from(finished: FinishedSignIn, identity: &DeviceIdentity) -> DeviceStatus {
    DeviceStatus {
        device_id: finished.device_id,
        public_key: identity.public_key_b64(),
        signed_in: true,
        email: Some(finished.email),
    }
}

/// Sign in, register this device and swap the session for a device-bound one.
///
/// Returns `MFA_REQUIRED` with the short-lived challenge token when the account has TOTP
/// enabled; the caller then invokes `connect_mfa` with the code.
#[tauri::command]
pub async fn connect(email: String, password: String) -> Result<ConnectResult, String> {
    let client = ApiClient::from_env();
    let mut identity = DeviceIdentity::load_or_create().map_err(message)?;
    match client.login(&email, &password).await.map_err(message)? {
        LoginOutcome::Tokens(unbound) => {
            let finished = crate::device_link::finish_sign_in(unbound, &mut identity)
                .await
                .map_err(message)?;
            Ok(ConnectResult {
                status: "SIGNED_IN".to_string(),
                device: Some(status_from(finished, &identity)),
                mfa_token: None,
            })
        }
        LoginOutcome::MfaRequired { mfa_token } => Ok(ConnectResult {
            status: "MFA_REQUIRED".to_string(),
            device: None,
            mfa_token: Some(mfa_token),
        }),
    }
}

/// Complete a password sign-in challenge with a TOTP or recovery code.
#[tauri::command]
pub async fn connect_mfa(
    mfa_token: String,
    code: Option<String>,
    recovery_code: Option<String>,
) -> Result<DeviceStatus, String> {
    let code = code
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let recovery_code = recovery_code
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if code.is_none() && recovery_code.is_none() {
        return Err("Enter an authentication code or a recovery code.".to_string());
    }

    let client = ApiClient::from_env();
    let mut identity = DeviceIdentity::load_or_create().map_err(message)?;
    let unbound = client
        .complete_mfa(&mfa_token, code, recovery_code)
        .await
        .map_err(message)?;
    let finished = crate::device_link::finish_sign_in(unbound, &mut identity)
        .await
        .map_err(message)?;
    Ok(status_from(finished, &identity))
}

/// Prove signed requests work: fetches the device list through the gateway.
#[tauri::command]
pub async fn signed_probe() -> Result<usize, String> {
    require_signed_in()?;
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
    require_signed_in()?;
    let client = ApiClient::from_env();
    let tasks = client.fetch_my_tasks().await.map_err(message)?;
    let count = tasks.len();
    db::with_store(|store| store.replace_tasks(&tasks)).map_err(|error| error.to_string())?;
    Ok(count)
}

/// Cached tasks for the quick switch, ordered by status.
#[tauri::command]
pub fn cached_tasks() -> Result<Vec<crate::db::CachedTask>, String> {
    if !device::signed_in() {
        return Ok(Vec::new());
    }
    db::with_store(|store| store.tasks()).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_status() -> Result<crate::capture::CaptureStatus, String> {
    if !device::signed_in() {
        return Ok(crate::capture::hidden_status());
    }
    db::with_store(|store| {
        crate::capture::status(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_now() -> Result<Vec<crate::capture::CaptureResult>, String> {
    require_signed_in()?;
    let monitor = crate::live::current_monitor_session();
    if monitor.is_none() {
        return Err("Start a timer to capture screenshots.".to_string());
    }
    db::with_store(|store| {
        crate::capture::capture_now(store, monitor.as_deref())
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_cleanup() -> Result<(usize, usize), String> {
    require_signed_in()?;
    db::with_store(|store| {
        crate::capture::cleanup(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_set_enabled(enabled: bool) -> Result<crate::capture::CaptureStatus, String> {
    require_signed_in()?;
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
    if !device::signed_in() {
        return Ok(Vec::new());
    }
    db::with_store(|store| {
        crate::review::list(store, chrono::Utc::now())
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_preview(id: String) -> Result<String, String> {
    require_signed_in()?;
    db::with_store(|store| {
        crate::review::preview(store, &id)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn capture_delete(id: String) -> Result<usize, String> {
    require_signed_in()?;
    db::with_store(|store| {
        crate::review::delete(store, &id)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())
}

/// Pull the server privacy window and time policy so the agent matches the tenant.
#[tauri::command]
pub async fn sync_policy() -> Result<u64, String> {
    require_signed_in()?;
    let client = ApiClient::from_env();
    let hours = client.fetch_privacy_window().await.map_err(message)?;
    if let Ok(policy) = client.fetch_time_policy().await {
        db::with_store(|store| {
            store.set_sync_state(
                crate::idle::KEY_THRESHOLD,
                &policy.idle_threshold_minutes.to_string(),
            )?;
            store.set_sync_state(
                crate::db::KEY_ALLOW_WITHOUT_SPRINT,
                if policy.allow_time_without_sprint {
                    "true"
                } else {
                    "false"
                },
            )
        })
        .map_err(|error| error.to_string())?;
    }
    db::with_store(|store| {
        crate::review::set_window_hours(store, hours)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map_err(|error| error.to_string())?;
    Ok(hours)
}

#[tauri::command]
pub fn sync_status() -> Result<crate::sync::SyncStatus, String> {
    if !device::signed_in() {
        return Ok(crate::sync::hidden_status());
    }
    db::with_store(crate::sync::status).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn discard_pending_worklogs() -> Result<usize, String> {
    require_signed_in()?;
    db::with_store(|store| store.clear_pending_worklogs()).map_err(|error| error.to_string())
}

/// Every event sent to the server, read straight from the local file.
#[tauri::command]
pub fn transparency_tail(limit: Option<usize>) -> Vec<String> {
    if !device::signed_in() {
        return Vec::new();
    }
    crate::transparency::tail(limit.unwrap_or(20))
}

#[tauri::command]
pub fn transparency_path() -> String {
    if !device::signed_in() {
        return String::new();
    }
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
    if !device::signed_in() {
        return crate::crash::hidden_status();
    }
    crate::crash::status()
}

#[tauri::command]
pub fn set_crash_opt_in(enabled: bool) -> Result<(), String> {
    require_signed_in()?;
    let mut config = crate::crash::load_config();
    config.opt_in = enabled;
    crate::crash::save_config(&config).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn set_sentry_dsn(dsn: Option<String>) -> Result<(), String> {
    require_signed_in()?;
    let mut config = crate::crash::load_config();
    config.dsn = dsn.filter(|value| !value.trim().is_empty());
    crate::crash::save_config(&config).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn send_test_crash_report() -> Result<crate::crash::CrashReport, String> {
    require_signed_in()?;
    crate::crash::write_test_report()
}

#[tauri::command]
pub fn diagnostics() -> Result<crate::diagnostics::Diagnostics, String> {
    require_signed_in()?;
    db::with_store(crate::diagnostics::collect).map_err(|error| error.to_string())
}

#[tauri::command]
pub fn diagnostics_text() -> Result<String, String> {
    if !device::signed_in() {
        return Ok(String::new());
    }
    let diagnostics =
        db::with_store(crate::diagnostics::collect).map_err(|error| error.to_string())?;
    Ok(crate::diagnostics::render(&diagnostics))
}

#[tauri::command]
pub fn integrity_status() -> Result<crate::integrity::IntegrityReport, String> {
    require_signed_in()?;
    Ok(crate::integrity::current_report())
}

/// Poll and apply remote commands immediately.
#[tauri::command]
pub async fn poll_commands() -> Result<usize, String> {
    require_signed_in()?;
    let client = ApiClient::from_env();
    crate::remote::poll(&client).await
}

/// Push queued worklogs and refresh tasks now.
#[tauri::command]
pub async fn sync_now() -> Result<crate::sync::SyncReport, String> {
    require_signed_in()?;
    let client = ApiClient::from_env();
    Ok(crate::sync::run_once(&client).await)
}

/// Encrypted local store: path, schema version, counts and encryption check.
#[tauri::command]
pub fn db_status() -> Result<crate::db::StoreStatus, String> {
    if !device::signed_in() {
        return Ok(crate::db::LocalStore::hidden_status());
    }
    crate::db::LocalStore::open()
        .and_then(|store| store.status())
        .map_err(|error| error.to_string())
}

/// Hide the main window to the tray through the same path as the tray menu and close button.
#[tauri::command]
pub fn hide_to_tray(app: tauri::AppHandle) {
    crate::tray::hide_main(&app);
}

/// Forget the local tokens and any cached account data (the device key pair stays).
#[tauri::command]
pub fn sign_out() -> Result<(), String> {
    crate::device_link::sign_out()
}
