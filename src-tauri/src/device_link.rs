//! Browser-mediated desktop sign-in (ADR-021).
//!
//! The agent shows a short code, opens the web app in the system browser, and long-polls the
//! approved link with a PKCE verifier plus an Ed25519 proof from the keychain-backed identity.
//! Tokens are never passed to the webview: the Rust side registers and binds the device.

use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::api::ApiClient;
use crate::device::{self, DeviceError, DeviceIdentity, TokenPair};

struct PendingLink {
    link_id: String,
    verifier: String,
}

static PENDING: Mutex<Option<PendingLink>> = Mutex::new(None);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkSession {
    pub link_id: String,
    pub user_code: String,
    pub verification_url: String,
    pub verification_url_complete: String,
    pub public_key_fingerprint: String,
    pub expires_in: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceLinkStatus {
    pub status: String,
    pub device_id: Option<String>,
    pub email: Option<String>,
}

pub struct FinishedSignIn {
    pub device_id: String,
    pub email: String,
}

pub fn device_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Desktop agent".to_string())
}

pub fn platform() -> &'static str {
    if cfg!(target_os = "windows") {
        "WINDOWS"
    } else if cfg!(target_os = "macos") {
        "MACOS"
    } else {
        "LINUX"
    }
}

fn new_verifier() -> String {
    let mut bytes = [0u8; 48];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn web_base() -> Option<String> {
    std::env::var("NEATSPRINT_WEB_BASE")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn loopback_url(lower: &str) -> bool {
    for prefix in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.is_empty()
                || rest.starts_with(':')
                || rest.starts_with('/')
                || rest.starts_with('?')
            {
                return true;
            }
        }
    }
    false
}

/// Only HTTPS, or plain HTTP on the loopback interface, may be opened in the browser.
pub fn validate_verification_url(raw: &str, expected_base: Option<&str>) -> Result<(), String> {
    let lower = raw.trim().to_ascii_lowercase();
    if !lower.starts_with("https://") && !loopback_url(&lower) {
        return Err("The sign-in link is not a trusted address.".to_string());
    }
    if let Some(base) = expected_base {
        let base = base.trim_end_matches('/').to_ascii_lowercase();
        if lower != base && !lower.starts_with(&format!("{base}/")) {
            return Err("The sign-in link does not match this agent's web address.".to_string());
        }
    }
    Ok(())
}

/// Register + bind the freshly issued tokens. Shared with the password sign-in so both
/// flows end in exactly the same local state.
pub async fn finish_sign_in(
    tokens: TokenPair,
    identity: &mut DeviceIdentity,
) -> Result<FinishedSignIn, DeviceError> {
    let client = ApiClient::from_env();
    let record = client
        .register_device(
            &tokens.access_token,
            &device_name(),
            platform(),
            &identity.public_key_b64(),
        )
        .await?;
    identity.set_server_device_id(&record.id)?;
    let bound = client.bind_session(&tokens.access_token, identity).await?;
    device::store_tokens(&bound)?;

    // Account switch: never expose or sync the previous person's local queue/captures when
    // another account signs in. The same account keeps its queued worklogs and screenshots.
    let me = client.fetch_me().await?;
    crate::db::with_store(|store| apply_account(store, &me))
        .map_err(|error| DeviceError::Api(error.to_string()))?;
    if let Ok(tasks) = client.fetch_my_tasks().await {
        let _ = crate::db::with_store(|store| store.replace_tasks(&tasks));
    }
    Ok(FinishedSignIn {
        device_id: record.id,
        email: me.email,
    })
}

/// Record the signed-in account. Wipes prior local user data when a different account signs in.
fn apply_account(
    store: &crate::db::LocalStore,
    me: &crate::api::Me,
) -> Result<(), crate::db::DbError> {
    let owner_id = store.sync_state(crate::db::OWNER_ID)?;
    let owner_email = store.sync_state(crate::db::OWNER_EMAIL)?;
    let had_owner = owner_id.is_some() || owner_email.is_some();
    let same_owner = if let Some(owner_id) = owner_id.as_deref() {
        owner_id == me.id
    } else {
        owner_email.as_deref() == Some(me.email.as_str())
    };
    if had_owner && !same_owner {
        crate::remote::wipe_local(store)
            .map_err(|error| crate::db::DbError::Key(error.to_string()))?;
    }
    store.set_sync_state(crate::db::OWNER_ID, &me.id)?;
    store.set_sync_state(crate::db::OWNER_EMAIL, &me.email)?;
    store.set_sync_state(crate::db::ACCOUNT_ID, &me.id)?;
    store.set_sync_state(crate::db::ACCOUNT_EMAIL, &me.email)?;
    crate::capture_lease::clear_lease_state(store)
}

fn clear_pending() {
    if let Ok(mut guard) = PENDING.lock() {
        *guard = None;
    }
}

fn pending() -> Option<(String, String)> {
    PENDING.lock().ok().and_then(|guard| {
        guard
            .as_ref()
            .map(|link| (link.link_id.clone(), link.verifier.clone()))
    })
}

#[tauri::command]
pub async fn device_link_start() -> Result<DeviceLinkSession, String> {
    let identity = DeviceIdentity::load_or_create().map_err(|error| error.to_string())?;
    let verifier = new_verifier();
    let challenge = code_challenge(&verifier);
    let client = ApiClient::from_env();
    let started = client
        .device_link_start(
            &device_name(),
            platform(),
            &identity.public_key_b64(),
            &challenge,
            env!("CARGO_PKG_VERSION"),
        )
        .await
        .map_err(|error| error.to_string())?;
    validate_verification_url(&started.verification_url, web_base().as_deref())?;

    *PENDING
        .lock()
        .map_err(|_| "The device-link state is unavailable.".to_string())? = Some(PendingLink {
        link_id: started.link_id.clone(),
        verifier,
    });

    Ok(DeviceLinkSession {
        link_id: started.link_id,
        user_code: started.user_code,
        verification_url: started.verification_url,
        verification_url_complete: started.verification_url_complete,
        public_key_fingerprint: started.public_key_fingerprint,
        expires_in: started.expires_in,
    })
}

#[tauri::command]
pub fn device_link_open(app: tauri::AppHandle, url: String) -> Result<(), String> {
    validate_verification_url(&url, web_base().as_deref())?;
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn device_link_cancel() {
    clear_pending();
}

#[tauri::command]
pub async fn device_link_poll() -> Result<DeviceLinkStatus, String> {
    let Some((link_id, verifier)) = pending() else {
        return Err("Start a browser sign-in first.".to_string());
    };
    let mut identity = DeviceIdentity::load_or_create().map_err(|error| error.to_string())?;
    let client = ApiClient::from_env();

    match client
        .device_link_poll(&link_id, &verifier, &identity)
        .await
    {
        Ok(None) => Ok(DeviceLinkStatus {
            status: "PENDING".to_string(),
            device_id: None,
            email: None,
        }),
        Ok(Some(tokens)) => match finish_sign_in(tokens, &mut identity).await {
            Ok(finished) => {
                clear_pending();
                Ok(DeviceLinkStatus {
                    status: "SIGNED_IN".to_string(),
                    device_id: Some(finished.device_id),
                    email: Some(finished.email),
                })
            }
            Err(error) => {
                clear_pending();
                Err(error.to_string())
            }
        },
        Err(DeviceError::Api(code)) if code == "device_link_denied" => {
            clear_pending();
            Ok(DeviceLinkStatus {
                status: "DENIED".to_string(),
                device_id: None,
                email: None,
            })
        }
        Err(DeviceError::Api(code)) if code == "device_link_expired" => {
            clear_pending();
            Ok(DeviceLinkStatus {
                status: "EXPIRED".to_string(),
                device_id: None,
                email: None,
            })
        }
        Err(error) => Err(error.to_string()),
    }
}

pub fn sign_out() -> Result<(), String> {
    clear_pending();
    device::clear_tokens().map_err(|error| error.to_string())?;
    crate::db::with_store(|store| {
        // Remember the last owner across sign-out so the same account keeps its hidden queue
        // while a different account triggers a wipe at sign-in.
        if store
            .sync_state(crate::db::OWNER_EMAIL)?
            .filter(|value| !value.is_empty())
            .is_none()
        {
            if let Some(email) = store
                .sync_state(crate::db::ACCOUNT_EMAIL)?
                .filter(|value| !value.is_empty())
            {
                store.set_sync_state(crate::db::OWNER_EMAIL, &email)?;
            }
        }
        if store
            .sync_state(crate::db::OWNER_ID)?
            .filter(|value| !value.is_empty())
            .is_none()
        {
            if let Some(id) = store
                .sync_state(crate::db::ACCOUNT_ID)?
                .filter(|value| !value.is_empty())
            {
                store.set_sync_state(crate::db::OWNER_ID, &id)?;
            }
        }
        store.replace_tasks(&[])?;
        store.set_sync_state(crate::db::ACCOUNT_EMAIL, "")?;
        store.set_sync_state(crate::db::ACCOUNT_ID, "")?;
        crate::capture_lease::clear_lease_state(store)
    })
    .map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_and_challenge_have_pkce_shapes() {
        let verifier = new_verifier();
        assert!((43..=128).contains(&verifier.len()));
        assert!(verifier
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-_".contains(character)));
        let challenge = code_challenge(&verifier);
        assert_eq!(challenge.len(), 43);
        assert!(challenge
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "-_".contains(character)));
    }

    #[test]
    fn https_links_are_accepted() {
        assert!(validate_verification_url(
            "https://app.neatsprint.com/device?code=K7NP-4Q9M",
            None
        )
        .is_ok());
    }

    #[test]
    fn plain_http_is_only_allowed_on_loopback() {
        assert!(validate_verification_url("http://localhost:3000/device?code=X", None).is_ok());
        assert!(validate_verification_url("http://127.0.0.1:3000/device", None).is_ok());
        assert!(validate_verification_url("http://evil.example/device", None).is_err());
        assert!(validate_verification_url("http://localhost.evil.example/device", None).is_err());
        assert!(validate_verification_url("javascript:alert(1)", None).is_err());
        assert!(validate_verification_url("file:///c:/secret", None).is_err());
    }

    #[test]
    fn configured_web_base_is_enforced() {
        let base = Some("https://app.neatsprint.com");
        assert!(validate_verification_url("https://app.neatsprint.com/device", base).is_ok());
        assert!(validate_verification_url("https://evil.example/device", base).is_err());
    }

    #[test]
    fn platform_is_reported() {
        assert!(["WINDOWS", "MACOS", "LINUX"].contains(&platform()));
    }

    #[test]
    fn same_account_keeps_its_hidden_queue_and_another_account_wipes_it() {
        use crate::api::Me;
        use crate::db::LocalStore;

        let dir = tempfile::tempdir().expect("temp dir");
        let store = LocalStore::open_with(dir.path(), &[41u8; 32]).expect("open store");
        store
            .enqueue_worklog(
                "c1",
                None,
                None,
                "2026-12-18T09:00:00Z",
                "2026-12-18T09:01:00Z",
                60,
                None,
            )
            .expect("queue");
        let owner = Me {
            id: "user-a".to_string(),
            email: "a@example.com".to_string(),
            full_name: "A".to_string(),
            tenant_id: "tenant".to_string(),
        };
        apply_account(&store, &owner).expect("first owner");
        assert_eq!(store.pending_worklogs().expect("queue"), 1);
        apply_account(&store, &owner).expect("same owner again");
        assert_eq!(store.pending_worklogs().expect("queue"), 1);

        let other = Me {
            id: "user-b".to_string(),
            email: "b@example.com".to_string(),
            full_name: "B".to_string(),
            tenant_id: "tenant".to_string(),
        };
        apply_account(&store, &other).expect("other account");
        assert_eq!(store.pending_worklogs().expect("queue"), 0);
        assert_eq!(
            store
                .sync_state(crate::db::OWNER_ID)
                .expect("owner id")
                .as_deref(),
            Some("user-b")
        );
    }
}
