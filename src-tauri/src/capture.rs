//! Screen capture (M3-T27).
//!
//! Capture runs only while a timer is active, on a randomised interval, across the
//! selected monitors with DPI-correct output, and encrypts at capture before the
//! image ever touches disk.

/// Default capture interval bounds, in minutes.
pub const CAPTURE_INTERVAL_MINUTES: (u32, u32) = (3, 7);
