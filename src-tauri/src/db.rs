//! Encrypted local store (M3-T24).
//!
//! SQLCipher (AES-256) holds the offline queue. The database key is random and never
//! touches disk unwrapped: it is sealed with AES-256-GCM under a key derived with
//! Argon2id from a secret kept in the OS keychain. The sealed envelope lives beside
//! the database.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use crate::device::KEYCHAIN_SERVICE;

// v2 added pending_screenshots.session_id; v3 added the idle columns on
// pending_worklogs (ADR-022); v4 stores the per-segment idle list (ADR-025);
// v5 adds capture-lease receipt metadata on pending_screenshots (ADR-049);
// v6 adds the lease snapshot/slot time and the offline deletion-intent queue (IMP-AGT-02).
// Existing stores only migrate when this is bumped.
pub const SCHEMA_VERSION: i64 = 6;

/// Sync-state key holding the signed-in account's email, shown in the agent UI.
pub const ACCOUNT_EMAIL: &str = "account.email";
/// Sync-state key holding the signed-in account's user id.
pub const ACCOUNT_ID: &str = "account.user_id";
/// Last account that used this device; survives sign-out so the same person keeps their queue
/// while a different sign-in wipes the previous person's local data.
pub const OWNER_ID: &str = "local.owner_id";
pub const OWNER_EMAIL: &str = "local.owner_email";
/// Cached tenant time policy: whether a timer may start without a task/sprint.
pub const KEY_ALLOW_WITHOUT_SPRINT: &str = "policy.allow_time_without_sprint";

/// One queued capture with its optional capture-lease receipt metadata.
#[derive(Debug, Clone)]
pub struct DueScreenshot {
    pub id: String,
    pub captured_at: String,
    pub blob_path: String,
    pub attempts: i64,
    pub session_id: Option<String>,
    pub lease_id: Option<String>,
    pub slot_index: Option<i64>,
    pub prev_hash: Option<String>,
    pub receipt_signature: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LeasedScreenshotMeta {
    pub lease_json: String,
    pub slot_time: String,
    pub slot_index: i64,
}

#[derive(Debug, Clone)]
pub struct PendingCaptureDeletion {
    pub client_id: String,
    pub lease_id: String,
    pub slot_index: i64,
    pub slot_time: String,
    pub tenant_id: String,
    pub user_id: String,
    pub device_id: String,
    pub signature: String,
    pub attempts: i64,
}
const WRAP_SECRET_ENTRY: &str = "db-wrap-secret";
const DB_FILE: &str = "agent.db";
const KEY_FILE: &str = "db.key";
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_LANES: u32 = 4;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("local database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("key management error: {0}")]
    Key(String),
    #[error("keychain error: {0}")]
    Keychain(#[from] keyring::Error),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreStatus {
    pub path: String,
    pub schema_version: i64,
    pub tasks: i64,
    pub pending_worklogs: i64,
    pub pending_worklog_seconds: i64,
    pub pending_screenshots: i64,
    pub bytes: u64,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedTask {
    pub id: String,
    pub project_id: String,
    pub sprint_id: Option<String>,
    pub key: String,
    pub title: String,
    pub status: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingWorklog {
    pub client_id: String,
    pub item_id: Option<String>,
    pub sprint_id: Option<String>,
    pub started_at: String,
    pub ended_at: String,
    pub duration_seconds: i64,
    pub idle_seconds: i64,
    pub idle_note: Option<String>,
    /// JSON array of `{started_at, seconds}` for this entry; NULL on legacy rows.
    pub segments: Option<String>,
    pub comment: Option<String>,
    pub attempts: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct KeyEnvelope {
    version: u8,
    salt: String,
    nonce: String,
    wrapped: String,
}

pub struct LocalStore {
    path: PathBuf,
    conn: Connection,
}

fn data_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("NEATSPRINT_DATA_DIR") {
        return PathBuf::from(custom);
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("NeatSprint")
}

/// Directory holding the database, key envelope and capture blobs.
pub fn data_directory() -> PathBuf {
    data_dir()
}

fn derive_kek(secret: &[u8], salt: &[u8]) -> Result<[u8; 32], DbError> {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_ITERATIONS, ARGON_LANES, Some(32))
        .map_err(|error| DbError::Key(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon
        .hash_password_into(secret, salt, &mut kek)
        .map_err(|error| DbError::Key(error.to_string()))?;
    Ok(kek)
}

/// The secret that seals the database key: from the OS keychain, or an explicit
/// override used by tests.
fn wrap_secret() -> Result<Vec<u8>, DbError> {
    if let Ok(encoded) = std::env::var("NEATSPRINT_DB_SECRET_B64") {
        return STANDARD
            .decode(encoded)
            .map_err(|error| DbError::Key(error.to_string()));
    }

    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, WRAP_SECRET_ENTRY)?;
    match entry.get_password() {
        Ok(encoded) => STANDARD
            .decode(encoded)
            .map_err(|error| DbError::Key(error.to_string())),
        Err(keyring::Error::NoEntry) => {
            let mut secret = vec![0u8; 32];
            OsRng.fill_bytes(&mut secret);
            entry.set_password(&STANDARD.encode(&secret))?;
            Ok(secret)
        }
        Err(error) => Err(error.into()),
    }
}

fn load_or_create_key(dir: &Path, secret: &[u8]) -> Result<[u8; 32], DbError> {
    let key_path = dir.join(KEY_FILE);

    if key_path.exists() {
        let envelope: KeyEnvelope = serde_json::from_slice(&fs::read(&key_path)?)
            .map_err(|error| DbError::Key(error.to_string()))?;
        if envelope.version != 1 {
            return Err(DbError::Key("unsupported key envelope".to_string()));
        }
        let salt = STANDARD
            .decode(envelope.salt)
            .map_err(|error| DbError::Key(error.to_string()))?;
        let nonce = STANDARD
            .decode(envelope.nonce)
            .map_err(|error| DbError::Key(error.to_string()))?;
        let wrapped = STANDARD
            .decode(envelope.wrapped)
            .map_err(|error| DbError::Key(error.to_string()))?;
        let kek = derive_kek(secret, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&kek).map_err(|_| DbError::Key("bad key".into()))?;
        let plain = cipher
            .decrypt(Nonce::from_slice(&nonce), wrapped.as_ref())
            .map_err(|_| DbError::Key("the local key could not be unsealed".to_string()))?;
        let key: [u8; 32] = plain
            .try_into()
            .map_err(|_| DbError::Key("bad key length".to_string()))?;
        return Ok(key);
    }

    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let kek = derive_kek(secret, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&kek).map_err(|_| DbError::Key("bad key".into()))?;
    let wrapped = cipher
        .encrypt(Nonce::from_slice(&nonce), key.as_slice())
        .map_err(|_| DbError::Key("the local key could not be sealed".to_string()))?;

    let envelope = KeyEnvelope {
        version: 1,
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        wrapped: STANDARD.encode(wrapped),
    };
    fs::write(
        &key_path,
        serde_json::to_vec(&envelope).map_err(|error| DbError::Key(error.to_string()))?,
    )?;
    Ok(key)
}

fn apply_schema(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS local_tasks (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            sprint_id TEXT,
            key TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pending_worklogs (
            client_id TEXT PRIMARY KEY,
            item_id TEXT,
            sprint_id TEXT,
            started_at TEXT NOT NULL,
            ended_at TEXT NOT NULL,
            duration_seconds INTEGER NOT NULL,
            idle_seconds INTEGER NOT NULL DEFAULT 0,
            idle_note TEXT,
            segments TEXT,
            comment TEXT,
            created_at TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT,
            last_error TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_pending_worklogs_due
            ON pending_worklogs (next_attempt_at, created_at);

        CREATE TABLE IF NOT EXISTS pending_screenshots (
            id TEXT PRIMARY KEY,
            captured_at TEXT NOT NULL,
            blob_path TEXT,
            state TEXT NOT NULL,
            session_id TEXT,
            lease_id TEXT,
            slot_index INTEGER,
            prev_hash TEXT,
            receipt_signature TEXT,
            lease_json TEXT,
            slot_time TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT,
            last_error TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_pending_screenshots_due
            ON pending_screenshots (next_attempt_at, captured_at);

        CREATE TABLE IF NOT EXISTS pending_capture_deletions (
            client_id TEXT PRIMARY KEY,
            lease_id TEXT NOT NULL,
            slot_index INTEGER NOT NULL,
            slot_time TEXT NOT NULL,
            tenant_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            signature TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT,
            last_error TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_pending_capture_deletions_due
            ON pending_capture_deletions (next_attempt_at, created_at);

        CREATE TABLE IF NOT EXISTS sync_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        "#,
    )?;
    // v2: captures remember their monitoring session so offline uploads can use it
    // after the timer stopped and the active-session key was cleared.
    let columns: Vec<String> = {
        let mut statement = conn.prepare("PRAGMA table_info(pending_screenshots)")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
        rows.filter_map(Result::ok).collect()
    };
    if !columns.iter().any(|name| name == "session_id") {
        conn.execute(
            "ALTER TABLE pending_screenshots ADD COLUMN session_id TEXT",
            [],
        )?;
    }
    // v5: captures carry lease-receipt metadata; legacy rows stay NULL (LEGACY_UNVERIFIED).
    for (column, kind) in [
        ("lease_id", "TEXT"),
        ("slot_index", "INTEGER"),
        ("prev_hash", "TEXT"),
        ("receipt_signature", "TEXT"),
        ("lease_json", "TEXT"),
        ("slot_time", "TEXT"),
    ] {
        if !columns.iter().any(|name| name == column) {
            conn.execute(
                &format!("ALTER TABLE pending_screenshots ADD COLUMN {column} {kind}"),
                [],
            )?;
        }
    }
    // v3: queued entries remember their idle totals (ADR-022).
    let worklog_columns: Vec<String> = {
        let mut statement = conn.prepare("PRAGMA table_info(pending_worklogs)")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
        rows.filter_map(Result::ok).collect()
    };
    if !worklog_columns.iter().any(|name| name == "idle_seconds") {
        conn.execute(
            "ALTER TABLE pending_worklogs ADD COLUMN idle_seconds INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    if !worklog_columns.iter().any(|name| name == "idle_note") {
        conn.execute("ALTER TABLE pending_worklogs ADD COLUMN idle_note TEXT", [])?;
    }
    // v4: per-segment idle so each period can be reviewed on its own (ADR-025).
    if !worklog_columns.iter().any(|name| name == "segments") {
        conn.execute("ALTER TABLE pending_worklogs ADD COLUMN segments TEXT", [])?;
    }
    Ok(())
}

impl LocalStore {
    pub fn open() -> Result<Self, DbError> {
        let dir = data_dir();
        let secret = wrap_secret()?;
        Self::open_with(&dir, &secret)
    }

    /// Explicit directory and wrapping secret, used by tests and future headless runs.
    pub fn open_with(dir: &Path, secret: &[u8]) -> Result<Self, DbError> {
        fs::create_dir_all(dir)?;
        let path = dir.join(DB_FILE);
        let key = load_or_create_key(dir, secret)?;

        let conn = Connection::open(&path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "key", format!("x'{}'", hex_bytes(&key)))?;
        conn.pragma_update(None, "cipher_memory_security", "ON")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        // Fail fast when the key is wrong or the file is corrupt.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })?;

        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version < SCHEMA_VERSION {
            apply_schema(&conn)?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }

        Ok(Self { path, conn })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Directory holding the database and its sidecar files.
    pub fn directory(&self) -> PathBuf {
        self.path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn set_sync_state(&self, key: &str, value: &str) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO sync_state (key, value, updated_at) VALUES (?1, ?2, datetime('now'))
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, value),
        )?;
        Ok(())
    }

    pub fn sync_state(&self, key: &str) -> Result<Option<String>, DbError> {
        let mut statement = self
            .conn
            .prepare("SELECT value FROM sync_state WHERE key = ?1")?;
        let mut rows = statement.query([key])?;
        Ok(rows
            .next()?
            .map(|row| row.get::<_, String>(0))
            .transpose()?)
    }

    /// Whether the tenant allows logging time without a task/sprint (Core default: true).
    pub fn allow_time_without_sprint(&self) -> bool {
        self.sync_state(KEY_ALLOW_WITHOUT_SPRINT)
            .ok()
            .flatten()
            .map(|value| value != "false")
            .unwrap_or(true)
    }

    /// Queue a stopped timer as a pending worklog for the sync worker.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_worklog(
        &self,
        client_id: &str,
        item_id: Option<&str>,
        sprint_id: Option<&str>,
        started_at: &str,
        ended_at: &str,
        duration_seconds: i64,
        comment: Option<&str>,
    ) -> Result<(), DbError> {
        self.enqueue_worklog_with_idle(
            client_id,
            item_id,
            sprint_id,
            started_at,
            ended_at,
            duration_seconds,
            comment,
            0,
            None,
            None,
        )
    }

    /// Queue a stopped timer including the idle total, the `IDLE at` marker and the
    /// per-segment list (JSON) used by ADR-025 review.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_worklog_with_idle(
        &self,
        client_id: &str,
        item_id: Option<&str>,
        sprint_id: Option<&str>,
        started_at: &str,
        ended_at: &str,
        duration_seconds: i64,
        comment: Option<&str>,
        idle_seconds: i64,
        idle_note: Option<&str>,
        segments: Option<&str>,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pending_worklogs
                (client_id, item_id, sprint_id, started_at, ended_at, duration_seconds,
                 idle_seconds, idle_note, segments, comment, created_at, attempts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, datetime('now'), 0)",
            (
                client_id,
                item_id,
                sprint_id,
                started_at,
                ended_at,
                duration_seconds,
                idle_seconds,
                idle_note,
                segments,
                comment,
            ),
        )?;
        Ok(())
    }

    /// Worklog rows whose retry time has arrived.
    pub fn due_worklogs(&self, now: &str, limit: usize) -> Result<Vec<PendingWorklog>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT client_id, item_id, sprint_id, started_at, ended_at,
                    duration_seconds, idle_seconds, idle_note, segments, comment, attempts
             FROM pending_worklogs
             WHERE next_attempt_at IS NULL OR next_attempt_at <= ?1
             ORDER BY created_at
             LIMIT ?2",
        )?;
        let rows = statement.query_map((now, limit as i64), |row| {
            Ok(PendingWorklog {
                client_id: row.get(0)?,
                item_id: row.get(1)?,
                sprint_id: row.get(2)?,
                started_at: row.get(3)?,
                ended_at: row.get(4)?,
                duration_seconds: row.get(5)?,
                idle_seconds: row.get(6)?,
                idle_note: row.get(7)?,
                segments: row.get(8)?,
                comment: row.get(9)?,
                attempts: row.get(10)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn mark_worklog_attempt(
        &self,
        client_id: &str,
        attempts: i64,
        next_attempt_at: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE pending_worklogs
             SET attempts = ?2, next_attempt_at = ?3, last_error = ?4
             WHERE client_id = ?1",
            (client_id, attempts, next_attempt_at, error),
        )?;
        Ok(())
    }

    pub fn delete_worklog(&self, client_id: &str) -> Result<(), DbError> {
        self.conn.execute(
            "DELETE FROM pending_worklogs WHERE client_id = ?1",
            [client_id],
        )?;
        Ok(())
    }

    /// Permanently discard every queued worklog (used when an entry cannot be synced and the
    /// person chooses to clear it).
    pub fn clear_pending_worklogs(&self) -> Result<usize, DbError> {
        Ok(self.conn.execute("DELETE FROM pending_worklogs", [])?)
    }

    pub fn pending_worklogs(&self) -> Result<i64, DbError> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM pending_worklogs", [], |row| {
                row.get(0)
            })?)
    }

    pub fn pending_screenshots(&self) -> Result<i64, DbError> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM pending_screenshots", [], |row| {
                row.get(0)
            })?)
    }

    /// Record a captured frame (or update its state).
    pub fn insert_screenshot(
        &self,
        id: &str,
        captured_at: &str,
        blob_path: &str,
        state: &str,
        session_id: Option<&str>,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO pending_screenshots (id, captured_at, blob_path, state, session_id, attempts)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state, blob_path = excluded.blob_path,
                                           session_id = excluded.session_id",
            (id, captured_at, blob_path, state, session_id),
        )?;
        Ok(())
    }

    /// Record a capture that belongs to a server-issued lease slot and carries a signed receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_leased_screenshot(
        &self,
        id: &str,
        captured_at: &str,
        blob_path: &str,
        session_id: Option<&str>,
        lease_id: &str,
        slot_index: i64,
        prev_hash: &str,
        receipt_signature: &str,
        lease_json: &str,
        slot_time: &str,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO pending_screenshots
                (id, captured_at, blob_path, state, session_id, lease_id, slot_index,
                 prev_hash, receipt_signature, lease_json, slot_time, attempts)
             VALUES (?1, ?2, ?3, 'ENCRYPTED', ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)
             ON CONFLICT(id) DO UPDATE SET state = excluded.state,
                 blob_path = excluded.blob_path, session_id = excluded.session_id,
                 lease_id = excluded.lease_id, slot_index = excluded.slot_index,
                 prev_hash = excluded.prev_hash, receipt_signature = excluded.receipt_signature,
                 lease_json = excluded.lease_json, slot_time = excluded.slot_time",
            (
                id,
                captured_at,
                blob_path,
                session_id,
                lease_id,
                slot_index,
                prev_hash,
                receipt_signature,
                lease_json,
                slot_time,
            ),
        )?;
        Ok(())
    }

    /// Lease snapshot and scheduled slot time for one queued capture, when it is leased.
    pub fn leased_screenshot_meta(
        &self,
        id: &str,
    ) -> Result<Option<LeasedScreenshotMeta>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT lease_json, COALESCE(slot_time, ''), COALESCE(slot_index, 0)
             FROM pending_screenshots
             WHERE id = ?1 AND lease_id IS NOT NULL AND lease_json IS NOT NULL",
        )?;
        let mut rows = statement.query([id])?;
        if let Some(row) = rows.next()? {
            return Ok(Some(LeasedScreenshotMeta {
                lease_json: row.get(0)?,
                slot_time: row.get(1)?,
                slot_index: row.get(2)?,
            }));
        }
        Ok(None)
    }

    /// Queue an offline-signed capture deletion intent (IMP-AGT-02).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_capture_deletion(
        &self,
        client_id: &str,
        lease_id: &str,
        slot_index: i64,
        slot_time: &str,
        tenant_id: &str,
        user_id: &str,
        device_id: &str,
        signature: &str,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO pending_capture_deletions
                (client_id, lease_id, slot_index, slot_time, tenant_id, user_id, device_id,
                 signature, attempts, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, datetime('now'))
             ON CONFLICT(client_id) DO NOTHING",
            (
                client_id, lease_id, slot_index, slot_time, tenant_id, user_id, device_id,
                signature,
            ),
        )?;
        Ok(())
    }

    pub fn due_capture_deletions(
        &self,
        now: &str,
        limit: usize,
    ) -> Result<Vec<PendingCaptureDeletion>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT client_id, lease_id, slot_index, slot_time, tenant_id, user_id,
                    device_id, signature, attempts
             FROM pending_capture_deletions
             WHERE next_attempt_at IS NULL OR next_attempt_at <= ?1
             ORDER BY created_at
             LIMIT ?2",
        )?;
        let rows = statement.query_map((now, limit as i64), |row| {
            Ok(PendingCaptureDeletion {
                client_id: row.get(0)?,
                lease_id: row.get(1)?,
                slot_index: row.get(2)?,
                slot_time: row.get(3)?,
                tenant_id: row.get(4)?,
                user_id: row.get(5)?,
                device_id: row.get(6)?,
                signature: row.get(7)?,
                attempts: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn mark_capture_deletion_attempt(
        &self,
        client_id: &str,
        attempts: i64,
        next_attempt_at: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE pending_capture_deletions
             SET attempts = ?2, next_attempt_at = ?3, last_error = ?4
             WHERE client_id = ?1",
            (client_id, attempts, next_attempt_at, error),
        )?;
        Ok(())
    }

    pub fn delete_capture_deletion(&self, client_id: &str) -> Result<(), DbError> {
        self.conn.execute(
            "DELETE FROM pending_capture_deletions WHERE client_id = ?1",
            [client_id],
        )?;
        Ok(())
    }

    pub fn pending_capture_deletions(&self) -> Result<i64, DbError> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM pending_capture_deletions",
            [],
            |row| row.get(0),
        )?)
    }

    /// (id, blob_path, state) for every capture row.
    pub fn screenshot_rows(&self) -> Result<Vec<(String, String, String)>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT id, COALESCE(blob_path, ''), state FROM pending_screenshots ORDER BY captured_at",
        )?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// (id, captured_at, blob_path, state) for the review tray.
    pub fn screenshot_items(&self) -> Result<Vec<(String, String, String, String)>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT id, captured_at, COALESCE(blob_path, ''), state
             FROM pending_screenshots ORDER BY captured_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn delete_screenshot_row(&self, id: &str) -> Result<(), DbError> {
        self.conn
            .execute("DELETE FROM pending_screenshots WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Encrypted frames whose retry time has arrived, including receipt metadata.
    pub fn due_screenshots(&self, now: &str, limit: usize) -> Result<Vec<DueScreenshot>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT id, captured_at, COALESCE(blob_path, ''), attempts, session_id,
                    lease_id, slot_index, prev_hash, receipt_signature
             FROM pending_screenshots
             WHERE state = 'ENCRYPTED'
               AND (next_attempt_at IS NULL OR next_attempt_at <= ?1)
             ORDER BY captured_at
             LIMIT ?2",
        )?;
        let rows = statement.query_map((now, limit as i64), |row| {
            Ok(DueScreenshot {
                id: row.get(0)?,
                captured_at: row.get(1)?,
                blob_path: row.get(2)?,
                attempts: row.get(3)?,
                session_id: row.get(4)?,
                lease_id: row.get(5)?,
                slot_index: row.get(6)?,
                prev_hash: row.get(7)?,
                receipt_signature: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn mark_screenshot_attempt(
        &self,
        id: &str,
        attempts: i64,
        next_attempt_at: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE pending_screenshots
             SET attempts = ?2, next_attempt_at = ?3, last_error = ?4
             WHERE id = ?1",
            (id, attempts, next_attempt_at, error),
        )?;
        Ok(())
    }

    /// Insert or refresh a task pulled from the server.
    pub fn upsert_task(&self, task: &CachedTask) -> Result<(), DbError> {
        Self::insert_task(&self.conn, task)
    }

    fn insert_task(conn: &rusqlite::Connection, task: &CachedTask) -> Result<(), DbError> {
        conn.execute(
            "INSERT INTO local_tasks (id, project_id, sprint_id, key, title, status, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                project_id = excluded.project_id,
                sprint_id = excluded.sprint_id,
                key = excluded.key,
                title = excluded.title,
                status = excluded.status,
                updated_at = excluded.updated_at",
            rusqlite::params![
                task.id,
                task.project_id,
                task.sprint_id,
                task.key,
                task.title,
                task.status,
                task.updated_at
            ],
        )?;
        Ok(())
    }

    /// Replace the cached task list with the server's current "my tasks" set.
    ///
    /// The agent holds one account at a time, so a pull or a sign-in must not leave another
    /// user's assignments behind (see the account-switch report for Olivia/Laksiri).
    pub fn replace_tasks(&self, tasks: &[CachedTask]) -> Result<(), DbError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM local_tasks", [])?;
        for task in tasks {
            Self::insert_task(&tx, task)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reflect a status the agent changed on the server so the task list updates immediately.
    pub fn set_task_status(&self, id: &str, status: &str) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE local_tasks SET status = ?2 WHERE id = ?1",
            rusqlite::params![id, status],
        )?;
        Ok(())
    }

    /// Cached tasks ordered for quick switching: active work first, Done last.
    pub fn tasks(&self) -> Result<Vec<CachedTask>, DbError> {
        let mut statement = self.conn.prepare(
            "SELECT id, project_id, sprint_id, key, title, status, updated_at
             FROM local_tasks
             ORDER BY CASE status
                 WHEN 'IN_PROGRESS' THEN 0
                 WHEN 'TODO' THEN 1
                 WHEN 'IN_REVIEW' THEN 2
                 WHEN 'BLOCKED' THEN 3
                 WHEN 'DONE' THEN 4
                 ELSE 5 END,
             key",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(CachedTask {
                id: row.get(0)?,
                project_id: row.get(1)?,
                sprint_id: row.get(2)?,
                key: row.get(3)?,
                title: row.get(4)?,
                status: row.get(5)?,
                updated_at: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Destroy every locally stored queue row and cached task (remote wipe).
    pub fn clear_local_data(&self) -> Result<(), DbError> {
        self.conn.execute_batch(
            "DELETE FROM pending_worklogs;
             DELETE FROM pending_screenshots;
             DELETE FROM pending_capture_deletions;
             DELETE FROM local_tasks;
             DELETE FROM sync_state;",
        )?;
        Ok(())
    }

    pub fn hidden_status() -> StoreStatus {
        StoreStatus {
            path: String::new(),
            schema_version: SCHEMA_VERSION,
            tasks: 0,
            pending_worklogs: 0,
            pending_worklog_seconds: 0,
            pending_screenshots: 0,
            bytes: 0,
            encrypted: true,
        }
    }

    pub fn status(&self) -> Result<StoreStatus, DbError> {
        let count = |table: &str| -> Result<i64, DbError> {
            Ok(self
                .conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })?)
        };
        let schema_version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))?;
        let bytes = fs::metadata(&self.path).map(|meta| meta.len()).unwrap_or(0);
        let pending_worklog_seconds: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(duration_seconds), 0) FROM pending_worklogs",
            [],
            |row| row.get(0),
        )?;

        Ok(StoreStatus {
            path: self.path.display().to_string(),
            schema_version,
            tasks: count("local_tasks")?,
            pending_worklogs: count("pending_worklogs")?,
            pending_worklog_seconds,
            pending_screenshots: count("pending_screenshots")?,
            bytes,
            encrypted: plain_open_fails(&self.path),
        })
    }
}

/// True when a plain SQLite connection cannot read the file, i.e. SQLCipher is active.
pub fn plain_open_fails(path: &Path) -> bool {
    match Connection::open(path) {
        Ok(conn) => conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_err(),
        Err(_) => true,
    }
}

/// One process-wide store, so Argon2id runs once rather than on every timer tick.
pub fn with_store<T>(action: impl FnOnce(&LocalStore) -> Result<T, DbError>) -> Result<T, DbError> {
    static SHARED: OnceLock<Mutex<Option<LocalStore>>> = OnceLock::new();
    let slot = SHARED.get_or_init(|| Mutex::new(None));
    let mut guard = slot
        .lock()
        .map_err(|_| DbError::Key("local store lock is poisoned".to_string()))?;
    if guard.is_none() {
        *guard = Some(LocalStore::open()?);
    }
    match guard.as_ref() {
        Some(store) => action(store),
        None => Err(DbError::Key("local store is unavailable".to_string())),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::{plain_open_fails, LocalStore};
    use std::fs;

    #[test]
    fn encrypted_store_round_trip() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = [7u8; 32];

        let store = LocalStore::open_with(dir.path(), &secret).expect("open store");
        store.set_sync_state("cursor", "42").expect("write state");
        let status = store.status().expect("status");
        assert_eq!(status.schema_version, super::SCHEMA_VERSION);
        assert!(status.encrypted, "plain SQLite must not read the file");
        drop(store);

        let reopened = LocalStore::open_with(dir.path(), &secret).expect("reopen store");
        assert_eq!(
            reopened
                .sync_state("cursor")
                .expect("read state")
                .as_deref(),
            Some("42")
        );

        for (id, key, status) in [
            ("t1", "AUTH-1", "TODO"),
            ("t2", "AUTH-2", "IN_PROGRESS"),
            ("t3", "AUTH-3", "DONE"),
        ] {
            reopened
                .upsert_task(&super::CachedTask {
                    id: id.to_string(),
                    project_id: "project".to_string(),
                    sprint_id: None,
                    key: key.to_string(),
                    title: format!("Task {key}"),
                    status: status.to_string(),
                    updated_at: "2026-11-28T00:00:00Z".to_string(),
                })
                .expect("upsert task");
        }
        let ordered = reopened.tasks().expect("list tasks");
        assert_eq!(
            ordered
                .iter()
                .map(|task| task.key.as_str())
                .collect::<Vec<_>>(),
            ["AUTH-2", "AUTH-1", "AUTH-3"],
            "in progress, to do, then done"
        );

        // Upserting the same id updates status instead of duplicating.
        reopened
            .upsert_task(&super::CachedTask {
                id: "t1".to_string(),
                project_id: "project".to_string(),
                sprint_id: None,
                key: "AUTH-1".to_string(),
                title: "Task AUTH-1".to_string(),
                status: "DONE".to_string(),
                updated_at: "2026-11-29T00:00:00Z".to_string(),
            })
            .expect("update task");
        assert_eq!(reopened.tasks().expect("list tasks").len(), 3);
        drop(reopened);

        let db_path = dir.path().join("agent.db");
        let bytes = fs::read(&db_path).expect("read db");
        assert!(
            !bytes
                .windows(b"local_tasks".len())
                .any(|w| w == b"local_tasks"),
            "schema names must not appear in the raw file"
        );

        let key = super::load_or_create_key(dir.path(), &secret).expect("load key");
        let hex = key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let envelope = fs::read(dir.path().join("db.key")).expect("read envelope");
        assert!(
            !envelope.windows(hex.len()).any(|w| w == hex.as_bytes()),
            "the database key must never be stored unwrapped"
        );

        assert!(plain_open_fails(&db_path));
    }

    #[test]
    fn replacing_tasks_drops_the_previous_account() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &[9u8; 32]).expect("open store");
        let task = |id: &str, key: &str| super::CachedTask {
            id: id.to_string(),
            project_id: "project".to_string(),
            sprint_id: None,
            key: key.to_string(),
            title: format!("Task {key}"),
            status: "TODO".to_string(),
            updated_at: "2026-11-28T00:00:00Z".to_string(),
        };

        store
            .replace_tasks(&[task("a", "AUTH-1"), task("b", "FLOWX-1")])
            .expect("seed tasks");
        assert_eq!(store.tasks().expect("list tasks").len(), 2);

        // A pull for another account returns a different set; the old rows must disappear.
        store
            .replace_tasks(&[task("b", "FLOWX-1"), task("c", "PLANX-1")])
            .expect("replace tasks");
        let keys = store
            .tasks()
            .expect("list tasks")
            .into_iter()
            .map(|task| task.key)
            .collect::<Vec<_>>();
        assert_eq!(keys, ["FLOWX-1", "PLANX-1"]);

        // Signing out clears the cache without touching the device identity.
        store.replace_tasks(&[]).expect("clear tasks");
        assert!(store.tasks().expect("list tasks").is_empty());
    }

    #[test]
    fn setting_a_status_updates_only_the_target_task() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &[11u8; 32]).expect("open store");
        let task = |id: &str, key: &str, status: &str| super::CachedTask {
            id: id.to_string(),
            project_id: "project".to_string(),
            sprint_id: None,
            key: key.to_string(),
            title: format!("Task {key}"),
            status: status.to_string(),
            updated_at: "2026-11-28T00:00:00Z".to_string(),
        };
        store
            .replace_tasks(&[task("a", "AUTH-1", "TODO"), task("b", "AUTH-2", "TODO")])
            .expect("seed tasks");

        store
            .set_task_status("a", "IN_PROGRESS")
            .expect("set status");
        let rows = store.tasks().expect("list tasks");
        assert_eq!(rows[0].id, "a");
        assert_eq!(rows[0].status, "IN_PROGRESS");
        assert_eq!(rows[1].status, "TODO", "other tasks stay untouched");
    }

    #[test]
    fn upgrading_a_v2_store_adds_the_idle_columns() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = [13u8; 32];

        // Simulate a store created before the idle columns existed.
        let legacy = LocalStore::open_with(dir.path(), &secret).expect("open store");
        legacy
            .conn
            .execute("ALTER TABLE pending_worklogs DROP COLUMN idle_seconds", [])
            .expect("drop idle_seconds");
        legacy
            .conn
            .execute("ALTER TABLE pending_worklogs DROP COLUMN idle_note", [])
            .expect("drop idle_note");
        legacy
            .conn
            .pragma_update(None, "user_version", 2i64)
            .expect("mark v2");
        drop(legacy);

        let upgraded = LocalStore::open_with(dir.path(), &secret).expect("reopen and migrate");
        let version: i64 = upgraded
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("schema version");
        assert_eq!(version, super::SCHEMA_VERSION);

        upgraded
            .enqueue_worklog_with_idle(
                "client-1",
                None,
                None,
                "2026-12-07T10:00:00Z",
                "2026-12-07T10:10:00Z",
                600,
                None,
                300,
                Some("IDLE at 10:02"),
                None,
            )
            .expect("queue idle entry");
        let due = upgraded
            .due_worklogs("2026-12-08T00:00:00Z", 10)
            .expect("due worklogs");
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].idle_seconds, 300);
        assert_eq!(due[0].idle_note.as_deref(), Some("IDLE at 10:02"));
    }

    #[test]
    fn upgrading_a_v4_store_keeps_legacy_captures_without_receipt_metadata() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = [19u8; 32];
        let legacy = LocalStore::open_with(dir.path(), &secret).expect("open store");
        for column in [
            "lease_id",
            "slot_index",
            "prev_hash",
            "receipt_signature",
            "lease_json",
            "slot_time",
        ] {
            legacy
                .conn
                .execute(
                    &format!("ALTER TABLE pending_screenshots DROP COLUMN {column}"),
                    [],
                )
                .expect("drop capture receipt column");
        }
        legacy
            .conn
            .execute_batch("DROP TABLE pending_capture_deletions;")
            .expect("drop deletion queue");
        legacy
            .conn
            .execute(
                "INSERT INTO pending_screenshots
                    (id, captured_at, blob_path, state, session_id, attempts)
                 VALUES ('legacy-shot', '2026-12-07T09:00:00Z', '/tmp/x.bin', 'ENCRYPTED',
                         'session-1', 0)",
                [],
            )
            .expect("seed legacy screenshot");
        legacy
            .conn
            .pragma_update(None, "user_version", 4i64)
            .expect("mark v4");
        drop(legacy);

        let upgraded = LocalStore::open_with(dir.path(), &secret).expect("reopen and migrate");
        let version: i64 = upgraded
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("schema version");
        assert_eq!(version, super::SCHEMA_VERSION);
        let due = upgraded
            .due_screenshots("2026-12-08T00:00:00Z", 10)
            .expect("due screenshots");
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, "legacy-shot");
        assert!(due[0].lease_id.is_none());
        assert!(due[0].receipt_signature.is_none());

        upgraded
            .insert_leased_screenshot(
                "leased-shot",
                "2026-12-07T09:05:00.000Z",
                "/tmp/y.bin",
                Some("session-1"),
                "lease-1",
                2,
                crate::capture_lease::GENESIS_HASH,
                "sig",
                r#"{"id":"lease-1"}"#,
                "2026-12-07T09:20:00.000Z",
            )
            .expect("leased screenshot");
        let meta = upgraded
            .leased_screenshot_meta("leased-shot")
            .expect("meta")
            .expect("leased meta");
        assert_eq!(meta.slot_time, "2026-12-07T09:20:00.000Z");
        assert!(meta.lease_json.contains("lease-1"));
        upgraded
            .enqueue_capture_deletion(
                "deletion-1",
                "lease-1",
                2,
                "2026-12-07T09:20:00.000Z",
                "tenant-1",
                "user-1",
                "device-1",
                "signed-intent",
            )
            .expect("queue deletion");
        let pending = upgraded
            .due_capture_deletions("2026-12-08T00:00:00Z", 10)
            .expect("due deletions");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].client_id, "deletion-1");
        assert_eq!(pending[0].signature, "signed-intent");
        upgraded
            .delete_capture_deletion("deletion-1")
            .expect("delete deletion row");
        assert_eq!(upgraded.pending_capture_deletions().expect("count"), 0);
        let due = upgraded
            .due_screenshots("2026-12-08T00:00:00Z", 10)
            .expect("due screenshots");
        assert_eq!(due.len(), 2);
        let leased = due.iter().find(|row| row.id == "leased-shot").unwrap();
        assert_eq!(leased.lease_id.as_deref(), Some("lease-1"));
        assert_eq!(leased.slot_index, Some(2));
        assert_eq!(leased.receipt_signature.as_deref(), Some("sig"));
    }

    #[test]
    fn upgrading_a_v3_store_keeps_legacy_rows_and_adds_segments() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret = [17u8; 32];

        // Simulate a v3 store: queued rows carry totals only, no segments column.
        let legacy = LocalStore::open_with(dir.path(), &secret).expect("open store");
        legacy
            .conn
            .execute("ALTER TABLE pending_worklogs DROP COLUMN segments", [])
            .expect("drop segments");
        legacy
            .conn
            .execute(
                "INSERT INTO pending_worklogs
                    (client_id, started_at, ended_at, duration_seconds, idle_seconds,
                     idle_note, created_at, attempts)
                 VALUES ('legacy-1', '2026-12-07T09:00:00Z', '2026-12-07T09:10:00Z',
                         600, 240, 'IDLE at 09:02', datetime('now'), 0)",
                [],
            )
            .expect("seed legacy row");
        legacy
            .conn
            .pragma_update(None, "user_version", 3i64)
            .expect("mark v3");
        drop(legacy);

        let upgraded = LocalStore::open_with(dir.path(), &secret).expect("reopen and migrate");
        let version: i64 = upgraded
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("schema version");
        assert_eq!(version, super::SCHEMA_VERSION);
        assert_eq!(version, 6);

        let due = upgraded
            .due_worklogs("2026-12-08T00:00:00Z", 10)
            .expect("due worklogs");
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].idle_seconds, 240);
        assert!(due[0].segments.is_none(), "legacy rows keep totals only");

        upgraded
            .enqueue_worklog_with_idle(
                "client-2",
                None,
                None,
                "2026-12-07T10:00:00Z",
                "2026-12-07T10:10:00Z",
                600,
                None,
                300,
                Some("IDLE at 10:02"),
                Some(r#"[{"started_at":"2026-12-07T10:02:00Z","seconds":300}]"#),
            )
            .expect("queue segmented entry");
        let due = upgraded
            .due_worklogs("2026-12-08T00:00:00Z", 10)
            .expect("due worklogs");
        let seeded = due
            .iter()
            .find(|row| row.client_id == "client-2")
            .expect("new row");
        assert_eq!(
            seeded.segments.as_deref(),
            Some(r#"[{"started_at":"2026-12-07T10:02:00Z","seconds":300}]"#)
        );
    }
}
