//! Paused-state indicator.
//!
//! The timer can be paused by the user, by a remote suspend, or by the heartbeat reconcile after
//! the workstation sleeps or locks. Because the window is often hidden to the tray, the paused
//! state must be visible outside the window: the taskbar/window icon gets a pause badge, the tray
//! icon and tooltip change, and the window title says "Paused".
//!
//! The worker also acts as the agent heartbeat: while the process is scheduled the timer keeps
//! running; after sleep the stale heartbeat reconciles to paused, and the badge appears within a
//! couple of seconds of waking up.

use std::sync::Mutex;
use std::time::Duration;

use tauri::{AppHandle, Manager};

use crate::timer::TimerState;

static LAST_STATE: Mutex<Option<TimerState>> = Mutex::new(None);

pub fn spawn(app: AppHandle) {
    std::thread::spawn(move || loop {
        let state = crate::db::with_store(crate::timer::snapshot_now)
            .map(|snapshot| snapshot.state)
            .unwrap_or(TimerState::Idle);
        let changed = LAST_STATE
            .lock()
            .map(|mut last| {
                if *last == Some(state) {
                    false
                } else {
                    *last = Some(state);
                    true
                }
            })
            .unwrap_or(false);
        if changed {
            let paused = state == TimerState::Paused;
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || apply(&handle, paused));
            crate::transparency::log(
                "timer.paused_indicator",
                serde_json::json!({ "paused": paused, "state": state.as_str() }),
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    });
}

fn apply(app: &AppHandle, paused: bool) {
    if let Some(window) = app.get_webview_window("main") {
        let title = if paused {
            "NeatSprint Agent - Paused"
        } else {
            "NeatSprint Agent"
        };
        let _ = window.set_title(title);
        #[cfg(windows)]
        windows_icon::set_paused(&window, paused);
    }

    if let Some(tray) = app.tray_by_id("main") {
        let icon = if paused { paused_icon() } else { normal_icon() };
        let _ = tray.set_icon(icon);
        let _ = tray.set_tooltip(Some(if paused {
            "NeatSprint Agent - paused"
        } else {
            "NeatSprint Agent"
        }));
    }
}

fn decode_icon(bytes: &[u8]) -> Option<tauri::image::Image<'static>> {
    let image = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (width, height) = image.dimensions();
    Some(tauri::image::Image::new_owned(
        image.into_raw(),
        width,
        height,
    ))
}

fn normal_icon() -> Option<tauri::image::Image<'static>> {
    decode_icon(include_bytes!("../icons/32x32.png"))
}

fn paused_icon() -> Option<tauri::image::Image<'static>> {
    decode_icon(include_bytes!("../icons/paused-32.png"))
}

#[cfg(windows)]
mod windows_icon {
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::OnceLock;

    use tauri::WebviewWindow;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, LoadImageW, SendMessageW, HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON,
        LR_LOADFROMFILE, SM_CXICON, SM_CXSMICON, WM_SETICON,
    };

    struct Icons {
        normal_big: isize,
        normal_small: isize,
        paused_big: isize,
        paused_small: isize,
    }

    pub fn set_paused(window: &WebviewWindow, paused: bool) {
        let Ok(raw) = window.hwnd() else {
            return;
        };
        let hwnd = HWND(raw.0);
        let icons = icons();
        // Always set an explicit icon, including when resuming: clearing the icon with a null
        // handle leaves the taskbar button showing the last (paused) bitmap on Windows.
        let (big, small) = if paused {
            (icons.paused_big, icons.paused_small)
        } else {
            (icons.normal_big, icons.normal_small)
        };
        if big != 0 {
            set(hwnd, ICON_BIG, HICON(big as *mut _));
        }
        if small != 0 {
            set(hwnd, ICON_SMALL, HICON(small as *mut _));
        }
    }

    fn set(hwnd: HWND, which: u32, icon: HICON) {
        unsafe {
            SendMessageW(
                hwnd,
                WM_SETICON,
                WPARAM(which as usize),
                LPARAM(icon.0 as isize),
            );
        }
    }

    fn icons() -> &'static Icons {
        static ICONS: OnceLock<Icons> = OnceLock::new();
        ICONS.get_or_init(|| {
            let (normal, paused) = icon_paths();
            let big = unsafe { GetSystemMetrics(SM_CXICON) };
            let small = unsafe { GetSystemMetrics(SM_CXSMICON) };
            Icons {
                normal_big: load(normal, big),
                normal_small: load(normal, small),
                paused_big: load(paused, big),
                paused_small: load(paused, small),
            }
        })
    }

    fn load(path: &Path, size: i32) -> isize {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            LoadImageW(
                HINSTANCE::default(),
                PCWSTR(wide.as_ptr()),
                IMAGE_ICON,
                size,
                size,
                LR_LOADFROMFILE,
            )
        };
        match handle {
            Ok(handle) => handle.0 as isize,
            Err(_) => 0,
        }
    }

    fn icon_paths() -> &'static (PathBuf, PathBuf) {
        static PATHS: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
        PATHS.get_or_init(|| {
            let normal = std::env::temp_dir().join("neatsprint-agent-icon.ico");
            let paused = std::env::temp_dir().join("neatsprint-agent-paused.ico");
            let _ = std::fs::write(&normal, include_bytes!("../icons/icon.ico"));
            let _ = std::fs::write(&paused, include_bytes!("../icons/paused.ico"));
            (normal, paused)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::paused_icon;

    #[test]
    fn paused_icon_decodes() {
        let icon = paused_icon().expect("paused icon");
        assert_eq!(icon.width(), 32);
        assert_eq!(icon.height(), 32);
    }
}
