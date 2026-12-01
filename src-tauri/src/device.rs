//! Device identity and signed requests (M3-T23).
//!
//! On first use the agent generates an Ed25519 key pair. The private key and the
//! device id live in the OS keychain (Windows Credential Manager); only the public
//! key is sent to the server. Every API call carries `X-Device-ID` plus a proof
//! signed over method, path, timestamp, nonce and the body hash, so a stolen access
//! token cannot be replayed from another machine.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const KEYCHAIN_SERVICE: &str = "com.neatsprint.agent";
const PRIVATE_KEY_ENTRY: &str = "device-private-key";
const LOCAL_ID_ENTRY: &str = "device-local-id";
const SERVER_ID_ENTRY: &str = "device-server-id";
const REFRESH_TOKEN_ENTRY: &str = "refresh-token";

/// The access token lives in memory only: Windows Credential Manager caps a blob at
/// 2560 bytes and a JWT does not fit. On restart the refresh token mints a new one.
fn access_slot() -> &'static std::sync::Mutex<Option<String>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<String>>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

pub fn set_access_token(token: Option<String>) {
    if let Ok(mut slot) = access_slot().lock() {
        *slot = token;
    }
}

pub fn access_token() -> Option<String> {
    access_slot().lock().ok().and_then(|slot| slot.clone())
}

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("the OS keychain is unavailable: {0}")]
    Keychain(#[from] keyring::Error),
    #[error("the stored device key is malformed")]
    KeyFormat,
    #[error("the server rejected the request: {0}")]
    Api(String),
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("the system clock is before the Unix epoch")]
    Clock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatus {
    pub device_id: String,
    pub public_key: String,
    pub signed_in: bool,
    pub email: Option<String>,
}

pub struct DeviceIdentity {
    pub local_id: String,
    pub device_id: Option<String>,
    signing: SigningKey,
}

fn entry(name: &str) -> Result<keyring::Entry, DeviceError> {
    Ok(keyring::Entry::new(KEYCHAIN_SERVICE, name)?)
}

fn read_secret(name: &str) -> Result<Option<String>, DeviceError> {
    match entry(name)?.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_secret(name: &str, value: &str) -> Result<(), DeviceError> {
    entry(name)?.set_password(value)?;
    Ok(())
}

impl DeviceIdentity {
    /// Load the key pair from the keychain, creating it on first run.
    pub fn load_or_create() -> Result<Self, DeviceError> {
        let mut local_id = read_secret(LOCAL_ID_ENTRY)?;
        let signing = match read_secret(PRIVATE_KEY_ENTRY)? {
            Some(secret) => {
                let raw = STANDARD
                    .decode(secret)
                    .map_err(|_| DeviceError::KeyFormat)?;
                let bytes: [u8; 32] = raw.try_into().map_err(|_| DeviceError::KeyFormat)?;
                SigningKey::from_bytes(&bytes)
            }
            None => {
                let signing = SigningKey::generate(&mut OsRng);
                write_secret(PRIVATE_KEY_ENTRY, &STANDARD.encode(signing.to_bytes()))?;
                signing
            }
        };
        if local_id.is_none() {
            local_id = Some(Uuid::new_v4().to_string());
            write_secret(LOCAL_ID_ENTRY, local_id.as_deref().unwrap_or_default())?;
        }
        Ok(Self {
            local_id: local_id.unwrap_or_default(),
            device_id: read_secret(SERVER_ID_ENTRY)?,
            signing,
        })
    }

    /// Remember the id the server assigned when the device was registered.
    pub fn set_server_device_id(&mut self, device_id: &str) -> Result<(), DeviceError> {
        write_secret(SERVER_ID_ENTRY, device_id)?;
        self.device_id = Some(device_id.to_string());
        Ok(())
    }

    pub fn require_device_id(&self) -> Result<&str, DeviceError> {
        self.device_id
            .as_deref()
            .ok_or_else(|| DeviceError::Api("register this device first".to_string()))
    }

    pub fn public_key_b64(&self) -> String {
        STANDARD.encode(self.signing.verifying_key().to_bytes())
    }

    /// `X-Device-ID` and `X-Device-Proof` for one request.
    pub fn proof_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(String, String), DeviceError> {
        let device_id = self.require_device_id()?.to_string();
        let proof = self.sign_proof(method, path, body)?;
        Ok((device_id, proof))
    }

    /// Sign one request without a registered device id (device-link polling).
    pub fn sign_proof(&self, method: &str, path: &str, body: &[u8]) -> Result<String, DeviceError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| DeviceError::Clock)?
            .as_secs();
        let nonce = Uuid::new_v4().to_string();
        let body_hash = hex_sha256(body);
        let message = canonical_message(method, path, timestamp, &nonce, &body_hash);
        let signature = self.signing.sign(message.as_bytes());
        Ok(format!(
            "v1:{timestamp}:{nonce}:{body_hash}:{}",
            STANDARD.encode(signature.to_bytes())
        ))
    }
}

pub fn canonical_message(
    method: &str,
    path: &str,
    timestamp: u64,
    nonce: &str,
    body_sha256: &str,
) -> String {
    format!(
        "v1\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        path,
        timestamp,
        nonce,
        body_sha256
    )
}

pub fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn stored_device_id() -> Result<Option<String>, DeviceError> {
    read_secret(SERVER_ID_ENTRY)
}

/// Destroy the device key pair, ids and tokens (revoke and wipe).
pub fn clear_identity() -> Result<(), DeviceError> {
    for name in [
        PRIVATE_KEY_ENTRY,
        LOCAL_ID_ENTRY,
        SERVER_ID_ENTRY,
        REFRESH_TOKEN_ENTRY,
    ] {
        if let Ok(item) = entry(name) {
            let _ = item.delete_credential();
        }
    }
    set_access_token(None);
    Ok(())
}

pub fn store_tokens(tokens: &TokenPair) -> Result<(), DeviceError> {
    write_secret(REFRESH_TOKEN_ENTRY, &tokens.refresh_token)?;
    set_access_token(Some(tokens.access_token.clone()));
    Ok(())
}

pub fn signed_in() -> bool {
    stored_refresh_token().ok().flatten().is_some()
}

pub fn stored_refresh_token() -> Result<Option<String>, DeviceError> {
    read_secret(REFRESH_TOKEN_ENTRY)
}

pub fn clear_tokens() -> Result<(), DeviceError> {
    set_access_token(None);
    if let Ok(item) = entry(REFRESH_TOKEN_ENTRY) {
        let _ = item.delete_credential();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{canonical_message, hex_sha256};
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    #[test]
    fn canonical_message_matches_the_server_format() {
        assert_eq!(
            canonical_message("get", "/api/v1/x", 1700000000, "n1", "abc"),
            "v1\nGET\n/api/v1/x\n1700000000\nn1\nabc"
        );
    }

    #[test]
    fn body_hash_is_sha256_hex() {
        let expected: String = Sha256::digest(b"{}")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex_sha256(b"{}"), expected);
    }

    #[test]
    fn signatures_verify_with_the_public_key() {
        let signing = SigningKey::generate(&mut rand::rngs::OsRng);
        let message = canonical_message("GET", "/api/v1/x", 1, "n1", "h");
        let signature = signing.sign(message.as_bytes());
        assert!(signing
            .verifying_key()
            .verify_strict(message.as_bytes(), &signature)
            .is_ok());
    }
}
