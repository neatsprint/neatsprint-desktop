//! IPC commands exposed to the UI.

use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    pub version: String,
    pub api_base: String,
    pub device_registered: bool,
    pub timer_state: String,
}

/// Snapshot of the agent for the status screen.
#[tauri::command]
pub fn agent_status(app: tauri::AppHandle) -> AgentStatus {
    let api_base = std::env::var("NEATSPRINT_API_BASE")
        .unwrap_or_else(|_| "http://localhost:8000/api/v1".to_string());

    AgentStatus {
        version: app.package_info().version.to_string(),
        api_base,
        device_registered: false,
        timer_state: crate::timer::TimerState::Idle.as_str().to_string(),
    }
}
