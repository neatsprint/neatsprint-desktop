//! NeatSprint desktop agent.
//!
//! Tray-first shell for the agent. Module boundaries follow the milestone tasks:
//! capture (M3-T27), local database (M3-T24), device identity (M3-T23), sync
//! (M3-T29) and the timer (M3-T25).

pub mod api;
pub mod capture;
pub mod capture_lease;
mod commands;
pub mod config;
pub mod crash;
pub mod db;
pub mod device;
pub mod device_link;
pub mod diagnostics;
mod idle;
pub mod integrity;
pub mod live;
pub mod paused_indicator;
pub mod remote;
pub mod review;
pub mod sync;
pub mod timer;
pub mod transparency;
mod tray;
pub mod update;

/// The agent's build version; reported to the server for the ADR-049 version policy.
pub fn agent_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn run() {
    crash::install_hook();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "neatsprint_agent=info".into()),
        )
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            tray::show_main(app);
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            // Every launch starts signed out (owner decision 2026-12-13): a session minted in
            // an earlier run must not track work before the person signs in again. The device
            // key pair and queued worklogs survive; tokens, cached tasks and the account email
            // do not. The single-instance plugin exits the second process before setup, so a
            // second launch of a running agent leaves its session untouched.
            if let Err(error) = device_link::sign_out() {
                tracing::warn!(%error, "startup sign-out could not fully complete");
            }
            capture::ensure_dpi_awareness();
            capture::spawn_worker();
            sync::spawn_worker();
            tray::install(app.handle())?;
            tray::hide_on_close(app.handle());
            let integrity_handle = app.handle().clone();
            integrity::run_check(&integrity_handle);
            integrity::spawn_watchdog(integrity_handle);
            paused_indicator::spawn(app.handle().clone());
            idle::spawn_watcher();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::agent_status,
            commands::device_status,
            commands::connect,
            commands::connect_mfa,
            device_link::device_link_start,
            device_link::device_link_open,
            device_link::device_link_poll,
            device_link::device_link_cancel,
            commands::signed_probe,
            commands::db_status,
            commands::sync_tasks,
            commands::cached_tasks,
            commands::capture_status,
            commands::capture_now,
            commands::capture_cleanup,
            commands::capture_set_enabled,
            commands::captures_list,
            commands::capture_preview,
            commands::capture_delete,
            commands::sync_policy,
            commands::sync_status,
            commands::sync_now,
            commands::discard_pending_worklogs,
            commands::transparency_tail,
            commands::transparency_path,
            commands::device_state,
            commands::poll_commands,
            commands::diagnostics,
            commands::diagnostics_text,
            commands::integrity_status,
            commands::telemetry_status,
            commands::set_crash_opt_in,
            commands::set_sentry_dsn,
            commands::send_test_crash_report,
            commands::update_check,
            commands::update_install,
            commands::timer_status,
            commands::timer_start,
            commands::timer_pause,
            commands::timer_resume,
            commands::timer_stop,
            commands::task_transition,
            commands::hide_to_tray,
            commands::sign_out
        ])
        .run(tauri::generate_context!())
        .expect("failed to run NeatSprint Agent");
}
