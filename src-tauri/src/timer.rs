//! Timer state machine (M3-T25).
//!
//! Durations are derived from a monotonic clock and reconciled with the server on
//! reconnect (ADR-017). This module only holds the state shape for now.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerState {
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
}

#[cfg(test)]
mod tests {
    use super::TimerState;

    #[test]
    fn states_have_stable_labels() {
        assert_eq!(TimerState::Idle.as_str(), "idle");
        assert_eq!(TimerState::Running.as_str(), "running");
        assert_eq!(TimerState::Paused.as_str(), "paused");
    }
}
