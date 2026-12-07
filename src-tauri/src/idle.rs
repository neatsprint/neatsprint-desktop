//! Idle detection and accounting hook (M3-T25, ADR-022).
//!
//! Windows reports the time since the last keyboard or mouse input; other platforms
//! return zero until their backend lands. Per ADR-022 a continuous idle period shorter
//! than the tenant threshold stays work; once it passes the threshold the whole period
//! counts as idle and is marked `IDLE at HH:MM`.

use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Local, Utc};

use crate::db::{with_store, DbError, LocalStore};

const KEY_OPEN: &str = "idle.open_started";
const KEY_SECONDS: &str = "idle.closed_seconds";
const KEY_MARKERS: &str = "idle.markers";
pub const KEY_THRESHOLD: &str = "policy.idle_threshold_minutes";
pub const DEFAULT_THRESHOLD_MINUTES: i64 = 5;

#[cfg(windows)]
pub fn idle_seconds() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount64;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    // SAFETY: both calls only read system counters; the struct is initialised first.
    unsafe {
        let mut info = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut info).as_bool() {
            let now = GetTickCount64() as u32;
            let idle_ms = now.wrapping_sub(info.dwTime);
            return (idle_ms / 1000) as u64;
        }
    }
    0
}

#[cfg(not(windows))]
pub fn idle_seconds() -> u64 {
    0
}

pub fn threshold_minutes(store: &LocalStore) -> i64 {
    store
        .sync_state(KEY_THRESHOLD)
        .ok()
        .flatten()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(DEFAULT_THRESHOLD_MINUTES)
        .clamp(1, 60)
}

pub fn threshold_seconds(store: &LocalStore) -> u64 {
    (threshold_minutes(store) * 60) as u64
}

fn open_started(store: &LocalStore) -> Option<DateTime<Utc>> {
    store
        .sync_state(KEY_OPEN)
        .ok()
        .flatten()
        .filter(|value| !value.is_empty())
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|value| value.with_timezone(&Utc))
}

fn closed_seconds(store: &LocalStore) -> i64 {
    store
        .sync_state(KEY_SECONDS)
        .ok()
        .flatten()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0)
        .max(0)
}

fn markers(store: &LocalStore) -> Vec<String> {
    store
        .sync_state(KEY_MARKERS)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
}

/// Idle logged for the running session: closed periods plus a qualifying open one.
pub fn logged_seconds(store: &LocalStore, now: DateTime<Utc>, idle_now: u64) -> i64 {
    let mut total = closed_seconds(store);
    if let Some(start) = open_started(store) {
        if idle_now >= threshold_seconds(store) {
            total += (now - start).num_seconds().max(0);
        }
    }
    total
}

/// One watcher tick: open a segment when inactivity crosses the threshold, close it when
/// activity resumes (or the timer is no longer running).
pub fn tick(store: &LocalStore, now: DateTime<Utc>, idle_now: u64) -> Result<(), DbError> {
    let threshold = threshold_seconds(store);
    let running = crate::timer::state(store)? == crate::timer::TimerState::Running;
    let open = open_started(store);

    if !running {
        if let Some(start) = open {
            close(store, start, now, threshold)?;
        }
        return Ok(());
    }

    if idle_now >= threshold {
        if open.is_none() {
            let start = now - Duration::seconds(idle_now as i64);
            store.set_sync_state(KEY_OPEN, &start.to_rfc3339())?;
        }
    } else if let Some(start) = open {
        close(store, start, now, threshold)?;
    }
    Ok(())
}

fn close(
    store: &LocalStore,
    start: DateTime<Utc>,
    now: DateTime<Utc>,
    threshold: u64,
) -> Result<(), DbError> {
    let seconds = (now - start).num_seconds().max(0);
    if seconds as u64 >= threshold {
        let total = closed_seconds(store) + seconds;
        store.set_sync_state(KEY_SECONDS, &total.to_string())?;
        let mut marks = markers(store);
        marks.push(start.to_rfc3339());
        store.set_sync_state(
            KEY_MARKERS,
            &serde_json::to_string(&marks).unwrap_or_default(),
        )?;
    }
    store.set_sync_state(KEY_OPEN, "")
}

/// Close any open segment because the timer stopped; return totals for the entry.
pub fn finalize_for_stop(
    store: &LocalStore,
    now: DateTime<Utc>,
) -> Result<(i64, Option<String>), DbError> {
    let threshold = threshold_seconds(store);
    if let Some(start) = open_started(store) {
        close(store, start, now, threshold)?;
    }
    let total = closed_seconds(store);
    let note = note_from(&markers(store));
    clear(store)?;
    Ok((total, note))
}

/// What the stop dialog should show while the timer is still running.
pub fn note_now(store: &LocalStore, _now: DateTime<Utc>, idle_now: u64) -> Option<String> {
    let mut marks = markers(store);
    if let Some(start) = open_started(store) {
        if idle_now >= threshold_seconds(store) {
            marks.push(start.to_rfc3339());
        }
    }
    note_from(&marks)
}

fn note_from(marks: &[String]) -> Option<String> {
    let labels: Vec<String> = marks
        .iter()
        .filter_map(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|value| format!("IDLE at {}", value.with_timezone(&Local).format("%H:%M")))
        .collect();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("; "))
    }
}

fn clear(store: &LocalStore) -> Result<(), DbError> {
    store.set_sync_state(KEY_OPEN, "")?;
    store.set_sync_state(KEY_SECONDS, "")?;
    store.set_sync_state(KEY_MARKERS, "")
}

/// Background watcher: five-second resolution is enough for minute-scale thresholds.
pub fn spawn_watcher() {
    std::thread::spawn(move || loop {
        let _ = with_store(|store| tick(store, Utc::now(), idle_seconds()));
        std::thread::sleep(StdDuration::from_secs(5));
    });
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Local, TimeZone, Utc};

    use super::{closed_seconds, finalize_for_stop, note_from, tick, KEY_THRESHOLD};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [5u8; 32];

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        store
            .set_sync_state(KEY_THRESHOLD, "1")
            .expect("threshold");
        (dir, store)
    }

    #[test]
    fn idle_over_the_threshold_is_logged_in_full() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 90).expect("open");
        tick(&store, start + Duration::seconds(120), 0).expect("close");
        assert_eq!(closed_seconds(&store), 210);
    }

    #[test]
    fn short_idle_is_not_logged() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 30).expect("below threshold");
        tick(&store, start + Duration::seconds(40), 0).expect("nothing to close");
        assert_eq!(closed_seconds(&store), 0);
    }

    #[test]
    fn finalize_returns_the_marker_and_clears_state() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 120).expect("open");
        let (total, note) =
            finalize_for_stop(&store, start + Duration::seconds(60)).expect("finalize");
        assert_eq!(total, 180);
        assert!(note.expect("note").starts_with("IDLE at"));
        assert_eq!(closed_seconds(&store), 0);
    }

    #[test]
    fn markers_render_in_local_time() {
        let start = Local.with_ymd_and_hms(2026, 12, 7, 14, 32, 0).unwrap();
        assert_eq!(
            note_from(&[start.to_rfc3339()]).as_deref(),
            Some("IDLE at 14:32")
        );
    }
}
