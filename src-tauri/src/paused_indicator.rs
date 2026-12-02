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
        let icon = if paused {
            paused_icon()
        } else {
            app.default_window_icon().cloned()
        };
        let _ = tray.set_icon(icon);
        let _ = tray.set_tooltip(Some(if paused {
            "NeatSprint Agent - paused"
        } else {
            "NeatSprint Agent"
        }));
    }
}

fn paused_icon() -> Option<tauri::image::Image<'static>> {
    let image = image::load_from_memory(include_bytes!("../icons/paused-32.png"))
        .ok()?
        .to_rgba8();
    let (width, height) = image.dimensions();
    Some(tauri::image::Image::new_owned(
        image.into_raw(),
        width,
        height,
    ))
}

#[cfg(windows)]
mod windows_icon {
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use tauri::WebviewWindow;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        GetClassLongPtrW, GetSystemMetrics, LoadImageW, SendMessageW, GCLP_HICON, GCLP_HICONSM,
        HICON, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_LOADFROMFILE, SM_CXICON, SM_CXSMICON,
        WM_GETICON, WM_SETICON,
    };

    /// Original `ICON_BIG`/`ICON_SMALL` handles, captured before the first swap.
    static ORIGINAL: Mutex<Option<(isize, isize)>> = Mutex::new(None);

    pub fn set_paused(window: &WebviewWindow, paused: bool) {
        let Ok(raw) = window.hwnd() else {
            return;
        };
        let hwnd = HWND(raw.0);

        if paused {
            let big = load(unsafe { GetSystemMetrics(SM_CXICON) });
            let small = load(unsafe { GetSystemMetrics(SM_CXSMICON) });
            if big.0.is_null() && small.0.is_null() {
                return;
            }
            let Ok(mut original) = ORIGINAL.lock() else {
                return;
            };
            if original.is_none() {
                *original = Some((current(hwnd, ICON_BIG), current(hwnd, ICON_SMALL)));
            }
            set(hwnd, ICON_BIG, big);
            set(hwnd, ICON_SMALL, small);
        } else if let Ok(mut original) = ORIGINAL.lock() {
            if let Some((big, small)) = original.take() {
                set(hwnd, ICON_BIG, HICON(big as *mut _));
                set(hwnd, ICON_SMALL, HICON(small as *mut _));
            }
        }
    }

    fn current(hwnd: HWND, which: u32) -> isize {
        let value = unsafe { SendMessageW(hwnd, WM_GETICON, WPARAM(which as usize), LPARAM(0)) };
        if value.0 != 0 {
            return value.0;
        }
        let index = if which == ICON_BIG {
            GCLP_HICON
        } else {
            GCLP_HICONSM
        };
        unsafe { GetClassLongPtrW(hwnd, index) as isize }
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

    fn load(size: i32) -> HICON {
        let path = icon_path();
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
            Ok(handle) => HICON(handle.0),
            Err(_) => HICON(std::ptr::null_mut()),
        }
    }

    fn icon_path() -> &'static PathBuf {
        static PATH: OnceLock<PathBuf> = OnceLock::new();
        PATH.get_or_init(|| {
            let path = std::env::temp_dir().join("neatsprint-agent-paused.ico");
            let _ = std::fs::write(&path, include_bytes!("../icons/paused.ico"));
            path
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
