//! Build the signed resource manifest for the desktop integrity check (IMP-AGT-07, D-9).
//!
//! The manifest lists SHA-256 hashes of the bundled resources. When
//! `INTEGRITY_SIGNING_KEY` (base64 32-byte Ed25519 seed) is present, the manifest is signed and
//! the matching public key is embedded in the binary; without it builds are development builds
//! and the runtime check reports `UNSIGNED_DEV`. Release pipelines provide the key from CI
//! secrets; the private key is never committed.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

fn collect_files(dir: &Path, base: &Path, files: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, base, files);
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let Ok(relative) = path.strip_prefix(base) else {
            continue;
        };
        let name = relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let bytes = fs::read(&path).expect("resource file should be readable");
        files.insert(name, hex(&Sha256::digest(bytes)));
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let resources = manifest_dir.join("resources");
    println!("cargo:rerun-if-changed={}", resources.display());
    println!("cargo:rerun-if-env-changed=INTEGRITY_SIGNING_KEY");

    let mut files = BTreeMap::new();
    collect_files(&resources, &resources, &mut files);
    let entries = files
        .iter()
        .map(|(name, digest)| format!("{}:{}", json_string(name), json_string(digest)))
        .collect::<Vec<_>>()
        .join(",");
    let manifest = format!("{{\"version\":1,\"files\":{{{entries}}}}}");

    let key = env::var("INTEGRITY_SIGNING_KEY").ok();
    let (signature, public_key) = match key.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(encoded) => {
            let raw = STANDARD
                .decode(encoded)
                .expect("INTEGRITY_SIGNING_KEY must be base64");
            let seed: [u8; 32] = raw
                .try_into()
                .expect("INTEGRITY_SIGNING_KEY must decode to 32 bytes");
            let signing = SigningKey::from_bytes(&seed);
            let sig = signing.sign(manifest.as_bytes());
            (
                STANDARD.encode(sig.to_bytes()),
                STANDARD.encode(signing.verifying_key().to_bytes()),
            )
        }
        None => (String::new(), String::new()),
    };

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("manifest.json"), manifest.as_bytes()).expect("write manifest");
    fs::write(out_dir.join("manifest.sig"), signature.as_bytes()).expect("write signature");
    println!("cargo:rustc-env=INTEGRITY_PUBLIC_KEY={public_key}");
    tauri_build::build();
}
