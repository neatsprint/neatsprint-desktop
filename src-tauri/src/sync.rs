//! Offline sync worker (M3-T29).
//!
//! The queue retries with exponential backoff, batches requests, honours UUIDv7
//! idempotency keys and pulls newly assigned tasks from the server.

pub const SYNC_BATCH_SIZE: usize = 50;
