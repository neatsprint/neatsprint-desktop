//! Idle detection and accounting hook (M3-T25, ADR-022, ADR-025).
//!
//! Windows reports the time since the last keyboard or mouse input; other platforms
//! return zero until their backend lands. Per ADR-022 a continuous idle period shorter
//! than the tenant threshold stays work; once it passes the threshold the whole period
//! counts as idle and is marked `IDLE at HH:MM`.
//!
//! ADR-025 keeps every period as its own segment so the timesheet can show and review
//! each one separately.

use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Local, Utc};
use serde::{Deserialize, Serialize};

use crate::db::{with_store, DbError, LocalStore};

const KEY_OPEN: &str = "idle.open_started";
const KEY_SEGMENTS: &str = "idle.segments";
const KEY_LEGACY_SECONDS: &str = "idle.closed_seconds";
const KEY_LEGACY_MARKERS: &str = "idle.markers";
pub const KEY_THRESHOLD: &str = "policy.idle_threshold_minutes";
pub const DEFAULT_THRESHOLD_MINUTES: i64 = 5;

/// One closed idle period as stored locally (JSON array under `idle.segments`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdleSegment {
    pub started_at: DateTime<Utc>,
    pub seconds: i64,
}

/// What the agent UI renders per idle period: `25m idle · IDLE at 13:10`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IdleSegmentView {
    pub started_at: DateTime<Utc>,
    pub idle_seconds: i64,
}

/// A finished segment in the shape `POST /work/stop` expects.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopSegment {
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub seconds: i64,
}

/// Everything a stopped timer needs to queue and publish an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopIdle {
    pub total_seconds: i64,
    pub note: Option<String>,
    pub segments: Vec<StopSegment>,
}

impl StopIdle {
    pub fn views(&self) -> Vec<IdleSegmentView> {
        self.segments
            .iter()
            .map(|segment| IdleSegmentView {
                started_at: segment.started_at,
                idle_seconds: segment.seconds,
            })
            .collect()
    }
}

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

/// Closed idle periods, oldest first.
pub fn segments(store: &LocalStore) -> Vec<IdleSegment> {
    store
        .sync_state(KEY_SEGMENTS)
        .ok()
        .flatten()
        .filter(|value| !value.is_empty())
        .and_then(|raw| serde_json::from_str::<Vec<IdleSegment>>(&raw).ok())
        .unwrap_or_default()
}

/// Closed periods plus a qualifying open one, for the running session.
fn segments_with_open(
    store: &LocalStore,
    now: DateTime<Utc>,
    idle_now: u64,
) -> Vec<IdleSegment> {
    let mut rows = segments(store);
    if let Some(start) = open_started(store) {
        if idle_now >= threshold_seconds(store) {
            let seconds = (now - start).num_seconds().max(0);
            if seconds > 0 {
                rows.push(IdleSegment {
                    started_at: start,
                    seconds,
                });
            }
        }
    }
    rows
}

/// Idle logged for the running session: closed periods plus a qualifying open one.
pub fn logged_seconds(store: &LocalStore, now: DateTime<Utc>, idle_now: u64) -> i64 {
    segments_with_open(store, now, idle_now)
        .iter()
        .map(|segment| segment.seconds)
        .sum()
}

/// Per-segment view for the stop dialog and the agent snapshot.
pub fn segments_now(
    store: &LocalStore,
    now: DateTime<Utc>,
    idle_now: u64,
) -> Vec<IdleSegmentView> {
    segments_with_open(store, now, idle_now)
        .into_iter()
        .map(|segment| IdleSegmentView {
            started_at: segment.started_at,
            idle_seconds: segment.seconds,
        })
        .collect()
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
    if seconds as u64 >= threshold && seconds > 0 {
        let mut rows = segments(store);
        rows.push(IdleSegment {
            started_at: start,
            seconds,
        });
        store.set_sync_state(
            KEY_SEGMENTS,
            &serde_json::to_string(&rows).unwrap_or_default(),
        )?;
    }
    store.set_sync_state(KEY_OPEN, "")
}

/// Close any open segment because the timer stopped; return totals and segments.
pub fn finalize_for_stop(store: &LocalStore, now: DateTime<Utc>) -> Result<StopIdle, DbError> {
    let threshold = threshold_seconds(store);
    if let Some(start) = open_started(store) {
        close(store, start, now, threshold)?;
    }
    let rows = segments(store);
    let total_seconds = rows.iter().map(|segment| segment.seconds).sum();
    let note = note_from_segments(&rows);
    let segments = rows
        .iter()
        .map(|segment| StopSegment {
            started_at: segment.started_at,
            ended_at: segment.started_at + Duration::seconds(segment.seconds),
            seconds: segment.seconds,
        })
        .collect();
    clear(store)?;
    Ok(StopIdle {
        total_seconds,
        note,
        segments,
    })
}

/// What the stop dialog should show while the timer is still running.
pub fn note_now(store: &LocalStore, now: DateTime<Utc>, idle_now: u64) -> Option<String> {
    note_from_segments(&segments_with_open(store, now, idle_now))
}

fn note_from_segments(rows: &[IdleSegment]) -> Option<String> {
    let marks: Vec<DateTime<Utc>> = rows.iter().map(|row| row.started_at).collect();
    note_from(&marks)
}

fn note_from(marks: &[DateTime<Utc>]) -> Option<String> {
    let labels: Vec<String> = marks
        .iter()
        .map(|value| {
            format!(
                "IDLE at {}",
                value.with_timezone(&Local).format("%H:%M")
            )
        })
        .collect();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("; "))
    }
}

fn clear(store: &LocalStore) -> Result<(), DbError> {
    store.set_sync_state(KEY_OPEN, "")?;
    store.set_sync_state(KEY_SEGMENTS, "")?;
    store.set_sync_state(KEY_LEGACY_SECONDS, "")?;
    store.set_sync_state(KEY_LEGACY_MARKERS, "")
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

    use super::{finalize_for_stop, note_from, segments, tick, KEY_THRESHOLD};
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
        let rows = segments(&store);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].seconds, 210);
    }

    #[test]
    fn short_idle_is_not_logged() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 30).expect("below threshold");
        tick(&store, start + Duration::seconds(40), 0).expect("nothing to close");
        assert!(segments(&store).is_empty());
    }

    #[test]
    fn finalize_returns_the_marker_and_clears_state() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 120).expect("open");
        let stopped =
            finalize_for_stop(&store, start + Duration::seconds(60)).expect("finalize");
        assert_eq!(stopped.total_seconds, 180);
        assert_eq!(stopped.segments.len(), 1);
        assert_eq!(stopped.segments[0].seconds, 180);
        assert_eq!(
            stopped.segments[0].ended_at,
            stopped.segments[0].started_at + Duration::seconds(180)
        );
        assert!(stopped.note.expect("note").starts_with("IDLE at"));
        assert!(segments(&store).is_empty());
    }

    #[test]
    fn separate_idle_periods_stay_separate_segments() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let first = Utc.with_ymd_and_hms(2026, 12, 7, 13, 10, 0).unwrap();
        tick(&store, first, 90).expect("open first");
        tick(&store, first + Duration::minutes(25), 0).expect("close first");
        let second = first + Duration::hours(1);
        tick(&store, second, 90).expect("open second");
        tick(&store, second + Duration::minutes(11), 0).expect("close second");

        let stopped = finalize_for_stop(&store, second + Duration::minutes(12)).expect("finalize");

        assert_eq!(stopped.segments.len(), 2);
        assert_eq!(stopped.segments[0].seconds, 25 * 60 + 90);
        assert_eq!(stopped.segments[1].seconds, 11 * 60 + 90);
        assert_eq!(stopped.total_seconds, 36 * 60 + 180);
    }

    #[test]
    fn an_open_segment_is_closed_at_stop() {
        let (_dir, store) = store();
        crate::timer::start(&store, None).expect("start");
        let start = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();
        tick(&store, start, 90).expect("open");

        let stopped = finalize_for_stop(&store, start + Duration::seconds(600)).expect("finalize");

        assert_eq!(stopped.segments.len(), 1);
        assert_eq!(stopped.segments[0].seconds, 690);
        assert_eq!(stopped.segments[0].ended_at, start + Duration::seconds(600));
        assert_eq!(stopped.total_seconds, 690);
    }

    #[test]
    fn markers_render_in_local_time() {
        let start = Local.with_ymd_and_hms(2026, 12, 7, 14, 32, 0).unwrap();
        assert_eq!(
            note_from(&[start.with_timezone(&Utc)]).as_deref(),
            Some("IDLE at 14:32")
        );
    }
}
