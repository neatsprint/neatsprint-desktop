//! Tray icon, menu and close-to-tray behaviour.

use std::time::Duration;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};

use crate::db::with_store;
use crate::timer::{snapshot_now, TimerState};

/// How the main window leaves the screen when hidden to the tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // both variants are matched on every platform; one is constructed per target
enum HideStrategy {
    /// Windows: minimize and remove from the taskbar. Restoring with `unminimize` is reliable
    /// where a hidden WebView2 window can fail to come back or repaint.
    MinimizeOffTaskbar,
    /// Other platforms: hide the window.
    Hide,
}

const fn hide_strategy() -> HideStrategy {
    #[cfg(target_os = "windows")]
    {
        HideStrategy::MinimizeOffTaskbar
    }
    #[cfg(not(target_os = "windows"))]
    {
        HideStrategy::Hide
    }
}

/// Keep WebView2's `IsVisible` in step with the host window. Minimising or hiding the parent
/// does not send the child webview those visibility messages; without this, WebView2 can keep
/// a stale surface and show a blank window when restored from the tray (idle or not).
#[cfg(target_os = "windows")]
fn set_webview_visible<R: tauri::Runtime>(window: &WebviewWindow<R>, visible: bool) {
    let _ = window.with_webview(move |webview| {
        let controller = webview.controller();
        // SAFETY: `controller` belongs to the live webview and this runs on the main thread.
        let result = unsafe {
            controller.SetIsVisible(visible).and_then(|()| {
                if visible {
                    controller.NotifyParentWindowPositionChanged()
                } else {
                    Ok(())
                }
            })
        };
        if let Err(error) = result {
            tracing::debug!(%error, "webview visibility sync failed");
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn set_webview_visible<R: tauri::Runtime>(_window: &WebviewWindow<R>, _visible: bool) {}

/// Bring the main window back to the foreground.
pub fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        match hide_strategy() {
            HideStrategy::MinimizeOffTaskbar => {
                let _ = window.set_skip_taskbar(false);
                let _ = window.show();
                let _ = window.unminimize();
                set_webview_visible(&window, true);
            }
            HideStrategy::Hide => {
                let _ = window.show();
                let _ = window.unminimize();
            }
        }
        let _ = window.set_focus();
    }
}

/// Hide the window to the tray; the agent keeps running in the background.
pub fn hide_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        match hide_strategy() {
            HideStrategy::MinimizeOffTaskbar => {
                set_webview_visible(&window, false);
                let _ = window.set_skip_taskbar(true);
                let _ = window.minimize();
            }
            HideStrategy::Hide => {
                let _ = window.hide();
            }
        }
    }
}

fn clock(total: i64) -> String {
    let total = total.max(0) as u64;
    format!(
        "{}:{:02}:{:02}",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

/// Menu labels are recomputed every couple of seconds so the tray stays truthful without
/// opening the window (UI_UX_DESIGN.md §8.1).
fn menu_snapshot() -> (String, String, bool, bool, String) {
    let snapshot = with_store(snapshot_now).ok();
    let (capture_on, pending) = with_store(|store| {
        crate::capture::status(store).map_err(|error| crate::db::DbError::Key(error.to_string()))
    })
    .map(|status| (status.enabled, status.pending))
    .unwrap_or((true, 0));

    let review_text = match (capture_on, pending) {
        (true, 0) => "Screenshots: on".to_string(),
        (true, count) => format!("Screenshots: on · {count} to review"),
        (false, 0) => "Screenshots: paused".to_string(),
        (false, count) => format!("Screenshots: paused · {count} to review"),
    };

    let (status_text, pause_text, pause_enabled, stop_enabled) = match snapshot {
        Some(snapshot) if snapshot.state == TimerState::Running => {
            let key = snapshot.item_id.as_deref().and_then(|id| {
                with_store(|store| store.tasks())
                    .ok()
                    .and_then(|tasks| tasks.into_iter().find(|task| task.id == id))
                    .map(|task| task.key)
            });
            let label = match key {
                Some(key) => format!("● Tracking {key} {}", clock(snapshot.elapsed_seconds)),
                None => format!("● Tracking {}", clock(snapshot.elapsed_seconds)),
            };
            (label, "Pause".to_string(), true, true)
        }
        Some(_) => (
            "❚❚ Paused — not recording".to_string(),
            "Resume".to_string(),
            true,
            true,
        ),
        None => (
            "Not tracking".to_string(),
            "Pause".to_string(),
            false,
            false,
        ),
    };

    (
        status_text,
        pause_text,
        pause_enabled,
        stop_enabled,
        review_text,
    )
}

fn spawn_updates(
    status: MenuItem<tauri::Wry>,
    pause: MenuItem<tauri::Wry>,
    stop: MenuItem<tauri::Wry>,
    review: MenuItem<tauri::Wry>,
) {
    std::thread::spawn(move || loop {
        let (status_text, pause_text, pause_enabled, stop_enabled, review_text) = menu_snapshot();
        let _ = status.set_text(status_text);
        let _ = pause.set_text(pause_text);
        let _ = pause.set_enabled(pause_enabled);
        let _ = stop.set_enabled(stop_enabled);
        let _ = review.set_text(review_text);
        std::thread::sleep(Duration::from_secs(2));
    });
}

/// Create the tray icon with the tracking line and the daily actions.
pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "Not tracking", false, None::<&str>)?;
    let pause = MenuItem::with_id(app, "pause_toggle", "Pause", false, None::<&str>)?;
    let stop = MenuItem::with_id(app, "stop", "Stop…", false, None::<&str>)?;
    let review = MenuItem::with_id(app, "review", "Screenshots: on", false, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let show = MenuItem::with_id(app, "show", "Show NeatSprint", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Hide to tray", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status, &pause, &stop, &review, &separator, &show, &hide, &quit,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("NeatSprint Agent")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main(app),
            "hide" => hide_main(app),
            "quit" => app.exit(0),
            "pause_toggle" => {
                // One item toggles both ways; read the live state at click time so the
                // label can never be one step behind.
                tauri::async_runtime::spawn(async {
                    match with_store(snapshot_now).map(|snapshot| snapshot.state) {
                        Ok(TimerState::Running) => {
                            let _ = crate::live::pause_timer().await;
                        }
                        Ok(TimerState::Paused) => {
                            let _ = crate::live::resume_timer().await;
                        }
                        _ => {}
                    }
                });
            }
            "stop" => {
                // Stopping asks what the user worked on, so it opens the window instead of
                // stopping silently from the tray.
                show_main(app);
                let _ = app.emit("tray-stop", ());
            }
            "review" => {
                show_main(app);
                let _ = app.emit("tray-review", ());
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    spawn_updates(status, pause, stop, review);
    Ok(())
}

/// Closing the window hides it; the tray keeps the agent running.
pub fn hide_on_close(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let handle = app.clone();
        window.on_window_event(move |event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                hide_main(&handle);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{hide_strategy, HideStrategy};

    #[test]
    fn hiding_to_tray_uses_the_platform_strategy() {
        #[cfg(target_os = "windows")]
        assert_eq!(hide_strategy(), HideStrategy::MinimizeOffTaskbar);
        #[cfg(not(target_os = "windows"))]
        assert_eq!(hide_strategy(), HideStrategy::Hide);
    }
}
