//! Local encrypted store (M3-T24).
//!
//! SQLCipher (AES-256) with an Argon2id-derived key wrapped by the OS keychain.
//! Tables: local_tasks, pending_worklogs, pending_screenshots, sync_state.

pub const LOCAL_DB_FILE: &str = "neatsprint.db";
