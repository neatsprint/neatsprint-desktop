//! Timer with a monotonic-safe model (M3-T25).
//!
//! Elapsed time is persisted as wall-clock anchors plus accumulated milliseconds, so
//! a kill/restart reconciles instead of losing or inventing time: while running the
//! agent heartbeats `last_seen_at`, and a restart after the grace window pauses the
//! timer at that heartbeat rather than counting the time the app was gone.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::db::{DbError, LocalStore};
use crate::idle::IdleSegmentView;

const KEY_STATE: &str = "timer.state";
const KEY_STARTED: &str = "timer.started_at";
const KEY_LAST_SEEN: &str = "timer.last_seen_at";
const KEY_ACCUMULATED: &str = "timer.accumulated_ms";
const KEY_ITEM: &str = "timer.item_id";

/// How long after the last heartbeat a running timer is assumed dead.
const RECONCILE_GRACE_SECONDS: i64 = 10;
/// Heartbeat write interval while the timer runs (the UI polls every second).
const HEARTBEAT_SECONDS: i64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TimerState {
    #[default]
    Idle,
    Running,
    Paused,
}

impl TimerState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::Paused => "paused",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "running" => Self::Running,
            "paused" => Self::Paused,
            _ => Self::Idle,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimerSnapshot {
    pub state: TimerState,
    pub elapsed_seconds: i64,
    pub idle_seconds: u64,
    pub idle_logged_seconds: i64,
    pub idle_note: Option<String>,
    /// One row per idle period so the stop dialog can show each separately.
    pub idle_segments: Vec<IdleSegmentView>,
    pub item_id: Option<String>,
    pub queued_worklogs: i64,
    pub client_id: Option<String>,
    pub stopped_seconds: Option<i64>,
    pub allow_time_without_sprint: bool,
}

#[derive(Debug, Clone)]
struct Persisted {
    state: TimerState,
    started_at: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    accumulated_ms: i64,
    item_id: Option<String>,
}

impl Default for Persisted {
    fn default() -> Self {
        Self {
            state: TimerState::Idle,
            started_at: None,
            last_seen: None,
            accumulated_ms: 0,
            item_id: None,
        }
    }
}

fn parse_time(value: Option<String>) -> Option<DateTime<Utc>> {
    value
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|parsed| parsed.with_timezone(&Utc))
}

fn load(store: &LocalStore) -> Result<Persisted, DbError> {
    let accumulated = store
        .sync_state(KEY_ACCUMULATED)?
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    Ok(Persisted {
        state: TimerState::parse(store.sync_state(KEY_STATE)?.as_deref().unwrap_or("idle")),
        started_at: parse_time(store.sync_state(KEY_STARTED)?),
        last_seen: parse_time(store.sync_state(KEY_LAST_SEEN)?),
        accumulated_ms: accumulated.max(0),
        item_id: store
            .sync_state(KEY_ITEM)?
            .filter(|value| !value.is_empty()),
    })
}

fn save(store: &LocalStore, state: &Persisted) -> Result<(), DbError> {
    store.set_sync_state(KEY_STATE, state.state.as_str())?;
    store.set_sync_state(
        KEY_STARTED,
        &state
            .started_at
            .map(|value| value.to_rfc3339())
            .unwrap_or_default(),
    )?;
    store.set_sync_state(
        KEY_LAST_SEEN,
        &state
            .last_seen
            .map(|value| value.to_rfc3339())
            .unwrap_or_default(),
    )?;
    store.set_sync_state(KEY_ACCUMULATED, &state.accumulated_ms.to_string())?;
    store.set_sync_state(KEY_ITEM, state.item_id.as_deref().unwrap_or_default())?;
    Ok(())
}

fn elapsed_ms(state: &Persisted, now: DateTime<Utc>) -> i64 {
    match state.state {
        TimerState::Running => {
            let started = state.started_at.unwrap_or(now);
            state.accumulated_ms + (now - started).num_milliseconds().max(0)
        }
        TimerState::Paused => state.accumulated_ms,
        TimerState::Idle => 0,
    }
}

fn snapshot(state: &Persisted, store: &LocalStore, now: DateTime<Utc>) -> TimerSnapshot {
    let os_idle = crate::idle::idle_seconds();
    TimerSnapshot {
        state: state.state,
        elapsed_seconds: elapsed_ms(state, now) / 1000,
        idle_seconds: os_idle,
        idle_logged_seconds: crate::idle::logged_seconds(store, now, os_idle),
        idle_note: crate::idle::note_now(store, now, os_idle),
        idle_segments: crate::idle::segments_now(store, now, os_idle),
        item_id: state.item_id.clone(),
        queued_worklogs: store.pending_worklogs().unwrap_or(0),
        client_id: None,
        stopped_seconds: None,
        allow_time_without_sprint: store.allow_time_without_sprint(),
    }
}

/// Safe snapshot returned while signed out so no previous session's timer is exposed.
pub fn hidden() -> TimerSnapshot {
    TimerSnapshot {
        state: TimerState::Idle,
        elapsed_seconds: 0,
        idle_seconds: 0,
        idle_logged_seconds: 0,
        idle_note: None,
        idle_segments: Vec::new(),
        item_id: None,
        queued_worklogs: 0,
        client_id: None,
        stopped_seconds: None,
        allow_time_without_sprint: false,
    }
}

/// Stop a ghost run: if the heartbeat is older than the grace window, fold the
/// elapsed time into the accumulator and mark the timer paused.
fn reconcile(store: &LocalStore, now: DateTime<Utc>) -> Result<Persisted, DbError> {
    let mut state = load(store)?;
    if state.state == TimerState::Running {
        let started = state.started_at.unwrap_or(now);
        let last = state.last_seen.unwrap_or(started);
        if (now - last).num_seconds() > RECONCILE_GRACE_SECONDS {
            state.accumulated_ms += (last - started).num_milliseconds().max(0);
            state.state = TimerState::Paused;
            state.started_at = None;
            save(store, &state)?;
        }
    }
    Ok(state)
}

pub fn state(store: &LocalStore) -> Result<TimerState, DbError> {
    Ok(reconcile(store, Utc::now())?.state)
}

pub fn snapshot_now(store: &LocalStore) -> Result<TimerSnapshot, DbError> {
    snapshot_at(store, Utc::now())
}

fn snapshot_at(store: &LocalStore, now: DateTime<Utc>) -> Result<TimerSnapshot, DbError> {
    let mut state = reconcile(store, now)?;
    if state.state == TimerState::Running {
        let last = state.last_seen.unwrap_or(now);
        if (now - last).num_seconds() >= HEARTBEAT_SECONDS {
            state.last_seen = Some(now);
            save(store, &state)?;
        }
    }
    Ok(snapshot(&state, store, now))
}

pub fn start(store: &LocalStore, item_id: Option<&str>) -> Result<TimerSnapshot, DbError> {
    start_at(store, item_id, Utc::now())
}

/// True when the timer is idle, i.e. `start` would open a new session.
pub fn is_idle(store: &LocalStore) -> Result<bool, DbError> {
    Ok(load(store)?.state == TimerState::Idle)
}

fn start_at(
    store: &LocalStore,
    item_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<TimerSnapshot, DbError> {
    let mut state = load(store)?;
    if state.state == TimerState::Paused {
        return resume_at(store, now);
    }
    if state.state == TimerState::Idle {
        state = Persisted {
            state: TimerState::Running,
            started_at: Some(now),
            last_seen: Some(now),
            accumulated_ms: 0,
            item_id: item_id.map(str::to_string),
        };
        save(store, &state)?;
    }
    Ok(snapshot(&state, store, now))
}

pub fn pause(store: &LocalStore) -> Result<TimerSnapshot, DbError> {
    pause_at(store, Utc::now())
}

fn pause_at(store: &LocalStore, now: DateTime<Utc>) -> Result<TimerSnapshot, DbError> {
    let mut state = load(store)?;
    if state.state == TimerState::Running {
        state.accumulated_ms = elapsed_ms(&state, now);
        state.state = TimerState::Paused;
        state.started_at = None;
        state.last_seen = Some(now);
        save(store, &state)?;
    }
    Ok(snapshot(&state, store, now))
}

pub fn resume(store: &LocalStore) -> Result<TimerSnapshot, DbError> {
    resume_at(store, Utc::now())
}

fn resume_at(store: &LocalStore, now: DateTime<Utc>) -> Result<TimerSnapshot, DbError> {
    let mut state = load(store)?;
    if state.state == TimerState::Paused {
        state.state = TimerState::Running;
        state.started_at = Some(now);
        state.last_seen = Some(now);
        save(store, &state)?;
    }
    Ok(snapshot(&state, store, now))
}

/// Abandon a just-started timer without queueing a worklog.
pub fn cancel(store: &LocalStore) -> Result<TimerSnapshot, DbError> {
    let now = Utc::now();
    let mut state = load(store)?;
    if state.state != TimerState::Idle {
        state = Persisted::default();
        save(store, &state)?;
        crate::idle::clear(store)?;
    }
    Ok(snapshot(&state, store, now))
}

pub fn stop(store: &LocalStore, comment: Option<&str>) -> Result<TimerSnapshot, DbError> {
    stop_at(store, Utc::now(), comment)
}

fn stop_at(
    store: &LocalStore,
    now: DateTime<Utc>,
    comment: Option<&str>,
) -> Result<TimerSnapshot, DbError> {
    let mut state = load(store)?;
    if state.state != TimerState::Idle {
        let elapsed = elapsed_ms(&state, now);
        let seconds = (elapsed / 1000).max(1);
        let started = now - Duration::milliseconds(elapsed.max(1000));
        let client_id = Uuid::new_v4().to_string();
        let idle = crate::idle::finalize_for_stop(store, now)?;
        let segments_json = if idle.segments.is_empty() {
            None
        } else {
            serde_json::to_string(&idle.segments).ok()
        };
        store.enqueue_worklog_with_idle(
            &client_id,
            state.item_id.as_deref(),
            None,
            &started.to_rfc3339(),
            &now.to_rfc3339(),
            seconds,
            comment,
            idle.total_seconds.min(seconds),
            idle.note.as_deref(),
            segments_json.as_deref(),
        )?;
        state = Persisted::default();
        save(store, &state)?;
        let mut stopped = snapshot(&state, store, now);
        stopped.client_id = Some(client_id);
        stopped.stopped_seconds = Some(seconds);
        stopped.idle_logged_seconds = idle.total_seconds.min(seconds);
        stopped.idle_segments = idle.views();
        stopped.idle_note = idle.note;
        return Ok(stopped);
    }
    Ok(snapshot(&state, store, now))
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::{cancel, is_idle, pause_at, resume_at, snapshot_at, start_at, stop_at, TimerState};
    use crate::db::LocalStore;

    const SECRET: [u8; 32] = [9u8; 32];

    fn store() -> (tempfile::TempDir, LocalStore) {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &SECRET).expect("open store");
        (dir, store)
    }

    fn at(hour: u32, minute: u32, second: u32) -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 28, hour, minute, second)
            .unwrap()
    }

    #[test]
    fn idle_flag_guards_a_second_start() {
        let (_dir, store) = store();
        assert!(is_idle(&store).expect("idle"));
        start_at(&store, Some("item-1"), at(9, 0, 0)).expect("start");
        assert!(!is_idle(&store).expect("running"));
        pause_at(&store, at(9, 0, 30)).expect("pause");
        assert!(!is_idle(&store).expect("paused"));
        stop_at(&store, at(9, 1, 0), None).expect("stop");
        assert!(is_idle(&store).expect("idle again"));
    }

    #[test]
    fn start_pause_resume_stop_queues_the_entry() {
        let (_dir, store) = store();
        let start = at(9, 0, 0);

        let running = start_at(&store, Some("item-1"), start).expect("start");
        assert_eq!(running.state, TimerState::Running);
        assert_eq!(running.elapsed_seconds, 0);

        let paused = pause_at(&store, start + Duration::seconds(30)).expect("pause");
        assert_eq!(paused.state, TimerState::Paused);
        assert_eq!(paused.elapsed_seconds, 30);

        resume_at(&store, start + Duration::seconds(60)).expect("resume");
        let stopped = stop_at(&store, start + Duration::seconds(70), None).expect("stop");

        assert_eq!(stopped.state, TimerState::Idle);
        assert_eq!(stopped.elapsed_seconds, 0);
        assert_eq!(stopped.queued_worklogs, 1);
    }

    #[test]
    fn stop_records_the_comment_on_the_queued_entry() {
        let (_dir, store) = store();
        let start = at(9, 0, 0);
        start_at(&store, Some("item-1"), start).expect("start");

        stop_at(
            &store,
            start + Duration::seconds(90),
            Some("Fixed the login redirect"),
        )
        .expect("stop");

        let rows = store
            .due_worklogs(&(start + Duration::seconds(120)).to_rfc3339(), 10)
            .expect("due worklogs");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].comment.as_deref(), Some("Fixed the login redirect"));
    }

    #[test]
    fn restart_after_a_crash_pauses_at_the_last_heartbeat() {
        let (_dir, store) = store();
        let start = at(10, 0, 0);

        start_at(&store, None, start).expect("start");
        // The UI polls while alive; heartbeats land at 5 s intervals.
        for step in 1..=9 {
            snapshot_at(&store, start + Duration::seconds(step * 5)).expect("heartbeat");
        }
        // The process dies; the next status arrives 10 minutes later.
        let recovered = snapshot_at(&store, start + Duration::seconds(600)).expect("recover");

        assert_eq!(recovered.state, TimerState::Paused);
        assert_eq!(recovered.elapsed_seconds, 45, "must not credit dead time");

        // Resuming continues from the accumulated time.
        let resumed = resume_at(&store, start + Duration::seconds(660)).expect("resume");
        assert_eq!(resumed.state, TimerState::Running);
        assert_eq!(resumed.elapsed_seconds, 45);
    }

    #[test]
    fn rapid_status_calls_keep_the_timer_running() {
        let (_dir, store) = store();
        let start = at(11, 0, 0);
        start_at(&store, None, start).expect("start");

        let tick = snapshot_at(&store, start + Duration::seconds(6)).expect("tick");
        assert_eq!(tick.state, TimerState::Running);
        assert_eq!(tick.elapsed_seconds, 6);
    }

    #[test]
    fn stopping_an_idle_timer_queues_nothing() {
        let (_dir, store) = store();
        let stopped = stop_at(&store, at(12, 0, 0), None).expect("stop");
        assert_eq!(stopped.state, TimerState::Idle);
        assert_eq!(stopped.queued_worklogs, 0);
    }

    #[test]
    fn cancelling_a_rejected_start_queues_nothing() {
        let (_dir, store) = store();
        start_at(&store, None, at(12, 0, 0)).expect("start");
        let cancelled = cancel(&store).expect("cancel");
        assert_eq!(cancelled.state, TimerState::Idle);
        assert_eq!(cancelled.queued_worklogs, 0);
        assert!(is_idle(&store).expect("idle"));
    }
}
