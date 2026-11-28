//! Device identity (M3-T23).
//!
//! An Ed25519 key pair is generated on first run; the private key lives in the OS
//! keychain (TPM-backed where available) and the public key is registered with IAM.
//! Requests carry the device id plus a signature over method, path, body hash,
//! nonce and timestamp (ADR-010).

pub const KEYCHAIN_SERVICE: &str = "com.neatsprint.agent";
