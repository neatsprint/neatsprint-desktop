//! Server-issued capture leases, deterministic slots and signed receipts (ADR-049).
//!
//! Slot times are derived from the lease seed with the same SHA-256 schedule the server uses,
//! so the agent cannot silently choose a longer interval. Receipts are Ed25519 signatures over
//! canonical JSON; the previous receipt hash chains captures within one lease.

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::{DbError, LocalStore};

pub const SLOT_DOMAIN: &[u8] = b"neatsprint-capture-slot-v1";
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const SLOT_TOLERANCE_SECONDS: i64 = 120;

const KEY_LEASE: &str = "capture.lease";
const KEY_LAST_SLOT_LEASE: &str = "capture.last_slot_lease";
const KEY_LAST_SLOT_INDEX: &str = "capture.last_slot_index";
const KEY_CHAIN_LEASE: &str = "capture.chain_lease";
const KEY_CHAIN_HEAD: &str = "capture.chain_head";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureLease {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub device_id: String,
    pub seed: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub min_interval_seconds: u64,
    pub max_interval_seconds: u64,
    pub max_slots: u32,
    #[serde(default = "active_status")]
    pub status: String,
}

fn active_status() -> String {
    "ACTIVE".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedReceipt {
    pub signature: String,
    pub receipt_hash: String,
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Delay before `slot_index`; mirrors `capture_lease.slot_delay_seconds` on the server.
pub fn slot_delay_seconds(
    seed_hex: &str,
    slot_index: u32,
    min_interval_seconds: u64,
    max_interval_seconds: u64,
) -> Option<u64> {
    let seed = decode_hex(seed_hex)?;
    if seed.len() != 32 {
        return None;
    }
    let low = min_interval_seconds.max(1);
    let high = max_interval_seconds.max(low);
    let mut hasher = Sha256::new();
    hasher.update(SLOT_DOMAIN);
    hasher.update(&seed);
    hasher.update((u64::from(slot_index)).to_be_bytes());
    let digest = hasher.finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    let span = high - low + 1;
    Some(low + (u64::from_be_bytes(head) % span))
}

/// Time of one slot index, or `None` when it falls outside the lease window.
pub fn slot_time(lease: &CaptureLease, slot_index: u32) -> Option<DateTime<Utc>> {
    if slot_index >= lease.max_slots {
        return None;
    }
    let mut cursor = lease.issued_at;
    for index in 0..=slot_index {
        let delay = slot_delay_seconds(
            &lease.seed,
            index,
            lease.min_interval_seconds,
            lease.max_interval_seconds,
        )?;
        cursor += Duration::seconds(delay.min(i64::MAX as u64) as i64);
        if cursor > lease.expires_at {
            return None;
        }
    }
    Some(cursor)
}

/// Latest slot due at or before `now` and after the last processed slot index.
///
/// Slots are ordered, so this also advances past stale slots in one pass; callers persist the
/// returned index even when the slot is too late to capture.
pub fn next_due_slot(
    lease: &CaptureLease,
    last_index: Option<u32>,
    now: DateTime<Utc>,
) -> Option<(u32, DateTime<Utc>)> {
    let mut cursor = lease.issued_at;
    let mut due: Option<(u32, DateTime<Utc>)> = None;
    for index in 0..lease.max_slots {
        let delay = slot_delay_seconds(
            &lease.seed,
            index,
            lease.min_interval_seconds,
            lease.max_interval_seconds,
        )?;
        cursor += Duration::seconds(delay.min(i64::MAX as u64) as i64);
        if cursor > lease.expires_at {
            break;
        }
        if last_index.is_some_and(|last| index <= last) {
            continue;
        }
        if cursor <= now {
            due = Some((index, cursor));
        } else {
            break;
        }
    }
    due
}

/// Advance the local slot marker to every slot due by `now`, used when paused/sleeping.
pub fn advance_last_slot(
    store: &LocalStore,
    lease: &CaptureLease,
    now: DateTime<Utc>,
) -> Result<Option<u32>, DbError> {
    let last_index = last_slot_index(store, lease)?;
    let Some((index, _)) = next_due_slot(lease, last_index, now) else {
        return Ok(last_index);
    };
    mark_last_slot(store, lease, index)?;
    Ok(Some(index))
}

pub fn load_lease(store: &LocalStore) -> Result<Option<CaptureLease>, DbError> {
    match store.sync_state(KEY_LEASE)? {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(&raw)
            .map(Some)
            .map_err(|error| DbError::Key(format!("capture lease is malformed: {error}"))),
        _ => Ok(None),
    }
}

/// Persist a server lease. A new lease id starts a fresh slot cursor and receipt chain.
pub fn save_lease(store: &LocalStore, lease: &CaptureLease) -> Result<bool, DbError> {
    let previous_id = load_lease(store)?.map(|current| current.id);
    let raw = serde_json::to_string(lease)
        .map_err(|error| DbError::Key(format!("capture lease could not be stored: {error}")))?;
    store.set_sync_state(KEY_LEASE, &raw)?;
    let changed = previous_id.as_deref() != Some(lease.id.as_str());
    if changed {
        store.set_sync_state(KEY_LAST_SLOT_LEASE, &lease.id)?;
        store.set_sync_state(KEY_LAST_SLOT_INDEX, "")?;
        store.set_sync_state(KEY_CHAIN_LEASE, &lease.id)?;
        store.set_sync_state(KEY_CHAIN_HEAD, GENESIS_HASH)?;
    }
    Ok(changed)
}

pub fn clear_lease_state(store: &LocalStore) -> Result<(), DbError> {
    for key in [
        KEY_LEASE,
        KEY_LAST_SLOT_LEASE,
        KEY_LAST_SLOT_INDEX,
        KEY_CHAIN_LEASE,
        KEY_CHAIN_HEAD,
    ] {
        store.set_sync_state(key, "")?;
    }
    Ok(())
}

pub fn last_slot_index(store: &LocalStore, lease: &CaptureLease) -> Result<Option<u32>, DbError> {
    let lease_id = store.sync_state(KEY_LAST_SLOT_LEASE)?;
    if lease_id.as_deref() != Some(lease.id.as_str()) {
        return Ok(None);
    }
    Ok(store
        .sync_state(KEY_LAST_SLOT_INDEX)?
        .and_then(|value| value.parse::<u32>().ok()))
}

pub fn mark_last_slot(store: &LocalStore, lease: &CaptureLease, index: u32) -> Result<(), DbError> {
    store.set_sync_state(KEY_LAST_SLOT_LEASE, &lease.id)?;
    store.set_sync_state(KEY_LAST_SLOT_INDEX, &index.to_string())
}

/// Chain head for this lease; a different/new lease starts from 64 zeroes.
pub fn chain_head(store: &LocalStore, lease_id: &str) -> Result<String, DbError> {
    let chain_lease = store.sync_state(KEY_CHAIN_LEASE)?;
    let head = store.sync_state(KEY_CHAIN_HEAD)?;
    if chain_lease.as_deref() == Some(lease_id) {
        if let Some(value) = head.filter(|value| value.len() == 64) {
            return Ok(value);
        }
    }
    Ok(GENESIS_HASH.to_string())
}

pub fn set_chain_head(store: &LocalStore, lease_id: &str, head: &str) -> Result<(), DbError> {
    store.set_sync_state(KEY_CHAIN_LEASE, lease_id)?;
    store.set_sync_state(KEY_CHAIN_HEAD, head)
}

pub fn canonical_captured_at(moment: DateTime<Utc>) -> String {
    moment.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Canonical receipt JSON: sorted keys, compact separators, ASCII (matches the server).
#[allow(clippy::too_many_arguments)]
pub fn canonical_receipt_bytes(
    tenant_id: &str,
    device_id: &str,
    user_id: &str,
    lease_id: &str,
    slot_index: u32,
    client_id: &str,
    captured_at: &str,
    ciphertext_sha256: &str,
    prev_hash: &str,
) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"captured_at":"{}","ciphertext_sha256":"{}","client_id":"{}","device_id":"{}","#,
            r#""lease_id":"{}","prev_hash":"{}","slot_index":{},"tenant_id":"{}","user_id":"{}"}}"#
        ),
        captured_at,
        ciphertext_sha256,
        client_id,
        device_id,
        lease_id,
        prev_hash,
        slot_index,
        tenant_id,
        user_id
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_receipt_with_key(
    signing: &SigningKey,
    tenant_id: &str,
    device_id: &str,
    user_id: &str,
    lease_id: &str,
    slot_index: u32,
    client_id: &str,
    captured_at: &str,
    ciphertext_sha256: &str,
    prev_hash: &str,
) -> SignedReceipt {
    let canonical = canonical_receipt_bytes(
        tenant_id,
        device_id,
        user_id,
        lease_id,
        slot_index,
        client_id,
        captured_at,
        ciphertext_sha256,
        prev_hash,
    );
    let signature = signing.sign(&canonical);
    SignedReceipt {
        signature: STANDARD.encode(signature.to_bytes()),
        receipt_hash: hex(&Sha256::digest(&canonical)),
    }
}

/// Canonical signed `DELETE_CAPTURE` intent for one lease slot (matches the server).
#[allow(clippy::too_many_arguments)]
pub fn deletion_canonical_bytes(
    tenant_id: &str,
    device_id: &str,
    user_id: &str,
    lease_id: &str,
    slot_index: u32,
    client_id: &str,
    slot_time: &str,
) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"action":"DELETE_CAPTURE","client_id":"{}","device_id":"{}","lease_id":"{}","#,
            r#""slot_index":{},"slot_time":"{}","tenant_id":"{}","user_id":"{}"}}"#
        ),
        client_id, device_id, lease_id, slot_index, slot_time, tenant_id, user_id
    )
    .into_bytes()
}

pub fn sign_deletion_with_key(
    signing: &SigningKey,
    lease: &CaptureLease,
    slot_index: u32,
    client_id: &str,
    slot_time: &str,
) -> String {
    let canonical = deletion_canonical_bytes(
        &lease.tenant_id,
        &lease.device_id,
        &lease.user_id,
        &lease.id,
        slot_index,
        client_id,
        slot_time,
    );
    STANDARD.encode(signing.sign(&canonical).to_bytes())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    const SEED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TENANT: &str = "22222222-2222-7222-8222-222222222222";
    const USER: &str = "33333333-3333-7333-8333-333333333333";
    const DEVICE: &str = "44444444-4444-7444-8444-444444444444";
    const LEASE: &str = "11111111-1111-7111-8111-111111111111";
    const CLIENT: &str = "0193a1b2-c3d4-7e5f-8a90-123456789abc";
    const CANONICAL: &str = r#"{"captured_at":"2026-12-17T09:04:30.123Z","ciphertext_sha256":"abababababababababababababababababababababababababababababababab","client_id":"0193a1b2-c3d4-7e5f-8a90-123456789abc","device_id":"44444444-4444-7444-8444-444444444444","lease_id":"11111111-1111-7111-8111-111111111111","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","slot_index":0,"tenant_id":"22222222-2222-7222-8222-222222222222","user_id":"33333333-3333-7333-8333-333333333333"}"#;
    const CANONICAL_HASH: &str = "157b141d5d787900f63e3964d942c3be8fd974c0790be9a23519ff9f88d88ecf";
    const CANONICAL_SIGNATURE: &str =
        "uhOAgCfTuEeBKW6aVmRXrfAGMkhDtzS71jRpNWd22Opgy0S6H3+vU2XjCc0PjLoNw4TalBBkUV9WXndNIeATDQ==";
    const DELETION_CANONICAL: &str = r#"{"action":"DELETE_CAPTURE","client_id":"0193a1b2-c3d4-7e5f-8a90-123456789abc","device_id":"44444444-4444-7444-8444-444444444444","lease_id":"11111111-1111-7111-8111-111111111111","slot_index":0,"slot_time":"2026-12-17T09:06:32.000Z","tenant_id":"22222222-2222-7222-8222-222222222222","user_id":"33333333-3333-7333-8333-333333333333"}"#;
    const DELETION_SIGNATURE: &str =
        "U8OfHpbynYzmYtQevlpEQ6pfKMCflvxtNGt76b0g2BO1crhyJFGEsaXzEA//cZizdpfSzc2v4AnAeyykSFheDA==";

    fn lease() -> CaptureLease {
        CaptureLease {
            id: LEASE.to_string(),
            tenant_id: TENANT.to_string(),
            user_id: USER.to_string(),
            device_id: DEVICE.to_string(),
            seed: SEED.to_string(),
            issued_at: Utc.with_ymd_and_hms(2026, 12, 17, 9, 0, 0).unwrap(),
            expires_at: Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap(),
            min_interval_seconds: 180,
            max_interval_seconds: 420,
            max_slots: 20,
            status: "ACTIVE".to_string(),
        }
    }

    #[test]
    fn slots_match_the_server_vector() {
        let lease = lease();
        let delays: Vec<u64> = (0..6)
            .map(|index| slot_delay_seconds(SEED, index, 180, 420).unwrap())
            .collect();
        assert_eq!(delays, [392, 218, 258, 360, 190, 338]);
        assert_eq!(
            slot_time(&lease, 0).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 17, 9, 6, 32).unwrap()
        );
        assert_eq!(
            slot_time(&lease, 1).unwrap(),
            Utc.with_ymd_and_hms(2026, 12, 17, 9, 10, 10).unwrap()
        );
        assert!(slot_time(&lease, 20).is_none());
        assert!(slot_time(&lease, u32::MAX).is_none());
    }

    #[test]
    fn canonical_receipt_matches_server_and_signs_deterministically() {
        let captured = canonical_captured_at(
            Utc.with_ymd_and_hms(2026, 12, 17, 9, 4, 30).unwrap() + Duration::milliseconds(123),
        );
        let canonical = canonical_receipt_bytes(
            TENANT,
            DEVICE,
            USER,
            LEASE,
            0,
            CLIENT,
            &captured,
            &"ab".repeat(32),
            GENESIS_HASH,
        );
        assert_eq!(String::from_utf8(canonical.clone()).unwrap(), CANONICAL);
        assert_eq!(hex(&Sha256::digest(&canonical)), CANONICAL_HASH);
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let signed = sign_receipt_with_key(
            &signing,
            TENANT,
            DEVICE,
            USER,
            LEASE,
            0,
            CLIENT,
            &captured,
            &"ab".repeat(32),
            GENESIS_HASH,
        );
        assert_eq!(signed.receipt_hash, CANONICAL_HASH);
        assert_eq!(signed.signature, CANONICAL_SIGNATURE);
    }

    #[test]
    fn deletion_intent_matches_server_vector_and_signature() {
        let lease = lease();
        let slot = canonical_captured_at(slot_time(&lease, 0).unwrap());
        let canonical = deletion_canonical_bytes(TENANT, DEVICE, USER, LEASE, 0, CLIENT, &slot);
        assert_eq!(String::from_utf8(canonical).unwrap(), DELETION_CANONICAL);
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        assert_eq!(
            sign_deletion_with_key(&signing, &lease, 0, CLIENT, &slot),
            DELETION_SIGNATURE
        );
    }

    #[test]
    fn next_due_slot_advances_past_stale_and_skipped_slots() {
        let lease = lease();
        let first = slot_time(&lease, 0).unwrap();
        let second = slot_time(&lease, 1).unwrap();
        assert_eq!(
            next_due_slot(&lease, None, first + Duration::seconds(5)),
            Some((0, first))
        );
        assert_eq!(
            next_due_slot(&lease, Some(0), second + Duration::seconds(5)),
            Some((1, second))
        );
        assert_eq!(
            next_due_slot(&lease, Some(0), first + Duration::seconds(5)),
            None
        );
        // A long sleep jumps to the latest due slot so earlier ones are not captured late.
        assert_eq!(
            next_due_slot(&lease, None, second + Duration::seconds(5)),
            Some((1, second))
        );
    }
}
