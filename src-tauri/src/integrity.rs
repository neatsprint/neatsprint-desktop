//! Best-effort startup integrity check and watchdog (ADR-049 D-9, IMP-AGT-07).
//!
//! The build script produces a manifest of SHA-256 hashes for the bundled resources and signs
//! it with the release `INTEGRITY_SIGNING_KEY` when configured. At startup (and every five
//! minutes in a lightweight in-process watchdog) the agent verifies the signature and the
//! resource files and records the result for diagnostics.
//!
//! This is defense-in-depth only. A local administrator can patch the binary, replace the
//! resources and bypass the check; it is never a tamper-proof control.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::Manager;

const MANIFEST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/manifest.json"));
const SIGNATURE_B64: &str = include_str!(concat!(env!("OUT_DIR"), "/manifest.sig"));
const PUBLIC_KEY_B64: &str = env!("INTEGRITY_PUBLIC_KEY");
const WATCHDOG_SECONDS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityReport {
    pub state: String,
    pub detail: Option<String>,
    pub checked_files: usize,
}

impl IntegrityReport {
    fn new(state: &str, detail: Option<String>, checked_files: usize) -> Self {
        Self {
            state: state.to_string(),
            detail,
            checked_files,
        }
    }

    pub fn not_checked() -> Self {
        Self::new("NOT_CHECKED", None, 0)
    }
}

#[derive(Debug, Deserialize)]
struct Manifest {
    version: u32,
    files: BTreeMap<String, String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn safe_relative(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    if path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Verify a signed manifest and the resource files beneath `resources_dir`.
///
/// `manifest` is signed as raw bytes (the exact JSON produced by the build script). An empty
/// public key/signature means the build did not configure a signing key and reports
/// `UNSIGNED_DEV`; release builds must provide `INTEGRITY_SIGNING_KEY`.
pub fn verify_manifest(
    manifest: &[u8],
    signature_b64: &str,
    public_key_b64: &str,
    resources_dir: &Path,
) -> IntegrityReport {
    let signature_b64 = signature_b64.trim();
    let public_key_b64 = public_key_b64.trim();
    if public_key_b64.is_empty() || signature_b64.is_empty() {
        return IntegrityReport::new(
            "UNSIGNED_DEV",
            Some("manifest signing key not configured for this build".to_string()),
            0,
        );
    }
    let Ok(key_bytes) = STANDARD.decode(public_key_b64) else {
        return IntegrityReport::new(
            "INVALID",
            Some("manifest_public_key_invalid".to_string()),
            0,
        );
    };
    let Ok(key_bytes): Result<[u8; 32], _> = key_bytes.try_into() else {
        return IntegrityReport::new(
            "INVALID",
            Some("manifest_public_key_invalid".to_string()),
            0,
        );
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&key_bytes) else {
        return IntegrityReport::new(
            "INVALID",
            Some("manifest_public_key_invalid".to_string()),
            0,
        );
    };
    let Ok(sig_bytes) = STANDARD.decode(signature_b64) else {
        return IntegrityReport::new("INVALID", Some("manifest_signature_invalid".to_string()), 0);
    };
    let Ok(sig_bytes): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return IntegrityReport::new("INVALID", Some("manifest_signature_invalid".to_string()), 0);
    };
    let signature = Signature::from_bytes(&sig_bytes);
    if verifying.verify(manifest, &signature).is_err() {
        return IntegrityReport::new("INVALID", Some("manifest_signature_invalid".to_string()), 0);
    }
    let Ok(parsed) = serde_json::from_slice::<Manifest>(manifest) else {
        return IntegrityReport::new("INVALID", Some("manifest_malformed".to_string()), 0);
    };
    if parsed.version != 1 {
        return IntegrityReport::new(
            "INVALID",
            Some(format!("manifest_version_unsupported:{}", parsed.version)),
            0,
        );
    }
    let mut checked = 0usize;
    for (name, expected) in &parsed.files {
        let Some(relative) = safe_relative(name) else {
            return IntegrityReport::new(
                "INVALID",
                Some(format!("manifest_path_invalid:{name}")),
                checked,
            );
        };
        let Ok(bytes) = fs::read(resources_dir.join(&relative)) else {
            return IntegrityReport::new(
                "INVALID",
                Some(format!("resource_missing:{name}")),
                checked,
            );
        };
        let actual = hex(&Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(expected) {
            return IntegrityReport::new(
                "INVALID",
                Some(format!("resource_hash_mismatch:{name}")),
                checked,
            );
        }
        checked += 1;
    }
    IntegrityReport::new("VALID", None, checked)
}

fn resource_candidates(app: &tauri::AppHandle) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(dir) = app.path().resource_dir() {
        candidates.push(dir.join("resources"));
        candidates.push(dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("resources"));
            candidates.push(parent.to_path_buf());
        }
    }
    candidates
}

pub fn check_app(app: &tauri::AppHandle) -> IntegrityReport {
    if PUBLIC_KEY_B64.trim().is_empty() || SIGNATURE_B64.trim().is_empty() {
        return verify_manifest(MANIFEST, SIGNATURE_B64, PUBLIC_KEY_B64, Path::new("."));
    }
    let candidates = resource_candidates(app);
    for dir in &candidates {
        if dir.join("monitoring-notice.txt").is_file() {
            return verify_manifest(MANIFEST, SIGNATURE_B64, PUBLIC_KEY_B64, dir);
        }
    }
    IntegrityReport::new(
        "INVALID",
        Some("resource_directory_not_found".to_string()),
        0,
    )
}

fn store() -> &'static Mutex<IntegrityReport> {
    static REPORT: OnceLock<Mutex<IntegrityReport>> = OnceLock::new();
    REPORT.get_or_init(|| Mutex::new(IntegrityReport::not_checked()))
}

pub fn current_report() -> IntegrityReport {
    store()
        .lock()
        .map(|report| report.clone())
        .unwrap_or_else(|_| IntegrityReport::not_checked())
}

pub fn run_check(app: &tauri::AppHandle) -> IntegrityReport {
    let report = check_app(app);
    match report.state.as_str() {
        "INVALID" => {
            tracing::warn!(detail = ?report.detail, "desktop resource integrity check failed")
        }
        "UNSIGNED_DEV" => {
            tracing::info!("desktop resource integrity check running unsigned (development build)")
        }
        _ => tracing::info!(
            checked_files = report.checked_files,
            "desktop resource integrity check passed"
        ),
    }
    if let Ok(mut slot) = store().lock() {
        *slot = report.clone();
    }
    report
}

/// Best-effort in-process watchdog: re-check the signed resource manifest periodically.
pub fn spawn_watchdog(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(WATCHDOG_SECONDS));
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = run_check(&app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{verify_manifest, IntegrityReport};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::Digest;

    fn signed_manifest(seed: u8, files: &[(&str, &str)]) -> (Vec<u8>, String, String) {
        let entries = files
            .iter()
            .map(|(name, digest)| format!("\"{name}\":\"{digest}\""))
            .collect::<Vec<_>>()
            .join(",");
        let manifest = format!("{{\"version\":1,\"files\":{{{entries}}}}}").into_bytes();
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let signature = STANDARD.encode(signing.sign(&manifest).to_bytes());
        let public = STANDARD.encode(signing.verifying_key().to_bytes());
        (manifest, signature, public)
    }

    fn digest(bytes: &[u8]) -> String {
        super::hex(&sha2::Sha256::digest(bytes))
    }

    #[test]
    fn valid_signed_manifest_passes_and_tampering_fails() {
        let dir = tempfile::tempdir().expect("temp dir");
        let notice = b"monitoring notice";
        std::fs::write(dir.path().join("notice.txt"), notice).expect("write");
        let (manifest, signature, public) = signed_manifest(7, &[("notice.txt", &digest(notice))]);

        let report = verify_manifest(&manifest, &signature, &public, dir.path());
        assert_eq!(
            report,
            IntegrityReport {
                state: "VALID".to_string(),
                detail: None,
                checked_files: 1,
            }
        );

        std::fs::write(dir.path().join("notice.txt"), b"changed").expect("tamper");
        let tampered = verify_manifest(&manifest, &signature, &public, dir.path());
        assert_eq!(tampered.state, "INVALID");
        assert_eq!(
            tampered.detail.as_deref(),
            Some("resource_hash_mismatch:notice.txt")
        );
    }

    #[test]
    fn invalid_signature_missing_resource_and_path_traversal_are_rejected() {
        let dir = tempfile::tempdir().expect("temp dir");
        let notice = b"monitoring notice";
        std::fs::write(dir.path().join("notice.txt"), notice).expect("write");
        let (manifest, signature, public) = signed_manifest(7, &[("notice.txt", &digest(notice))]);

        let bad_sig = verify_manifest(&manifest, "AAAA", &public, dir.path());
        assert_eq!(
            bad_sig.detail.as_deref(),
            Some("manifest_signature_invalid")
        );

        let missing = verify_manifest(
            &manifest,
            &signature,
            &public,
            dir.path().join("missing").as_path(),
        );
        assert_eq!(missing.state, "INVALID");

        let (escape, escape_sig, escape_public) =
            signed_manifest(7, &[("../secret.txt", &digest(notice))]);
        let traversal = verify_manifest(&escape, &escape_sig, &escape_public, dir.path());
        assert_eq!(
            traversal.detail.as_deref(),
            Some("manifest_path_invalid:../secret.txt")
        );
    }

    #[test]
    fn unconfigured_build_reports_unsigned_dev() {
        let report = verify_manifest(b"{}", "", "", std::path::Path::new("."));
        assert_eq!(report.state, "UNSIGNED_DEV");
    }
}
