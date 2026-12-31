//! Runtime configuration resolution for the desktop agent.
//!
//! Precedence:
//! 1. Debug/test builds: `NEATSPRINT_API_BASE` and `NEATSPRINT_WEB_BASE` environment variables.
//! 2. Administrator/installer config file (`agent.json`), HTTPS URLs only.
//! 3. Compiled defaults: localhost in debug builds, the public TaskApp origin in release builds.
//!
//! Release builds intentionally ignore the environment overrides so another local process or a
//! stray user environment variable cannot redirect a production agent to a different server.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

pub const PRODUCTION_API_BASE: &str = "https://tasksapp.neatsprint.com/api/v1";
pub const PRODUCTION_WEB_BASE: &str = "https://tasksapp.neatsprint.com";
pub const DEVELOPMENT_API_BASE: &str = "http://localhost:8000/api/v1";

const CONFIG_FILE_NAME: &str = "agent.json";

/// Optional administrator/installer override. Written only by an elevated installer or IT
/// (for example to `C:\ProgramData\NeatSprint\agent.json`), never by the application itself.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct AdminConfig {
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default)]
    pub web_base: Option<String>,
}

/// Path of the optional machine-level admin config file.
pub fn admin_config_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("NeatSprint").join(CONFIG_FILE_NAME)
    }
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/NeatSprint").join(CONFIG_FILE_NAME)
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        PathBuf::from("/etc/neatsprint").join(CONFIG_FILE_NAME)
    }
}

fn load_admin_config() -> Option<AdminConfig> {
    static CACHED: OnceLock<Option<AdminConfig>> = OnceLock::new();
    CACHED
        .get_or_init(|| load_admin_config_from(&admin_config_path()))
        .clone()
}

fn load_admin_config_from(path: &Path) -> Option<AdminConfig> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "could not read NeatSprint admin config");
            return None;
        }
    };
    match serde_json::from_str::<AdminConfig>(&text) {
        Ok(config) => Some(config),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "ignoring invalid NeatSprint admin config");
            None
        }
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.trim_end_matches('/').to_string())
    }
}

/// Validate a machine/admin override. Only plain HTTPS URLs without credentials, query or
/// fragment are accepted; the result has no trailing slash.
fn normalize_https(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = reqwest::Url::parse(trimmed).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').to_string())
}

fn origin_of(https_url: &str) -> Option<String> {
    let url = reqwest::Url::parse(https_url).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return None;
    }
    let mut origin = format!("{}://{}", url.scheme(), url.host_str()?);
    if let Some(port) = url.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Some(origin)
}

/// API base used by the Rust HTTP client and shown on the status screen.
pub fn resolve_api_base() -> String {
    let env_value = std::env::var("NEATSPRINT_API_BASE").ok();
    let admin = load_admin_config();
    resolve_api_base_with(env_value.as_deref(), admin.as_ref(), cfg!(debug_assertions))
}

/// Optional web origin the browser sign-in link must match.
pub fn resolve_web_base() -> Option<String> {
    let env_value = std::env::var("NEATSPRINT_WEB_BASE").ok();
    let admin = load_admin_config();
    resolve_web_base_with(env_value.as_deref(), admin.as_ref(), cfg!(debug_assertions))
}

fn resolve_api_base_with(
    env_value: Option<&str>,
    admin: Option<&AdminConfig>,
    debug_build: bool,
) -> String {
    if debug_build {
        if let Some(value) = env_value.and_then(non_empty_trimmed) {
            return value;
        }
    }
    if let Some(admin) = admin {
        if let Some(value) = admin.api_base.as_deref().and_then(normalize_https) {
            return value;
        }
    }
    if debug_build {
        DEVELOPMENT_API_BASE.to_string()
    } else {
        PRODUCTION_API_BASE.to_string()
    }
}

fn resolve_web_base_with(
    env_value: Option<&str>,
    admin: Option<&AdminConfig>,
    debug_build: bool,
) -> Option<String> {
    if debug_build {
        if let Some(value) = env_value.and_then(non_empty_trimmed) {
            return Some(value);
        }
    }
    if let Some(admin) = admin {
        if let Some(value) = admin.web_base.as_deref().and_then(normalize_https) {
            return Some(value);
        }
        if let Some(api_base) = admin.api_base.as_deref().and_then(normalize_https) {
            if let Some(origin) = origin_of(&api_base) {
                return Some(origin);
            }
        }
    }
    if debug_build {
        None
    } else {
        Some(PRODUCTION_WEB_BASE.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_constants_use_tasksapp_domain() {
        assert_eq!(
            PRODUCTION_API_BASE,
            "https://tasksapp.neatsprint.com/api/v1"
        );
        assert_eq!(PRODUCTION_WEB_BASE, "https://tasksapp.neatsprint.com");
    }

    #[test]
    fn debug_build_uses_env_override_before_admin_config() {
        let admin = AdminConfig {
            api_base: Some("https://admin.example.com/api/v1".to_string()),
            web_base: Some("https://admin.example.com".to_string()),
        };
        assert_eq!(
            resolve_api_base_with(Some("http://localhost:8100/api/v1"), Some(&admin), true),
            "http://localhost:8100/api/v1"
        );
        assert_eq!(
            resolve_web_base_with(Some("http://localhost:3100"), Some(&admin), true),
            Some("http://localhost:3100".to_string())
        );
    }

    #[test]
    fn debug_build_defaults_to_local_api_and_no_web_base() {
        assert_eq!(
            resolve_api_base_with(None, None, true),
            "http://localhost:8000/api/v1"
        );
        assert_eq!(resolve_web_base_with(None, None, true), None);
    }

    #[test]
    fn release_build_ignores_env_and_defaults_to_production() {
        assert_eq!(
            resolve_api_base_with(Some("https://evil.example.com/api/v1"), None, false),
            PRODUCTION_API_BASE
        );
        assert_eq!(
            resolve_web_base_with(Some("https://evil.example.com"), None, false),
            Some(PRODUCTION_WEB_BASE.to_string())
        );
    }

    #[test]
    fn admin_config_overrides_release_defaults() {
        let admin = AdminConfig {
            api_base: Some("https://staging.neatsprint.com/api/v1/".to_string()),
            web_base: Some("https://staging.neatsprint.com/".to_string()),
        };
        assert_eq!(
            resolve_api_base_with(None, Some(&admin), false),
            "https://staging.neatsprint.com/api/v1"
        );
        assert_eq!(
            resolve_web_base_with(None, Some(&admin), false),
            Some("https://staging.neatsprint.com".to_string())
        );
    }

    #[test]
    fn admin_web_base_is_derived_from_api_base_when_omitted() {
        let admin = AdminConfig {
            api_base: Some("https://staging.neatsprint.com/api/v1".to_string()),
            web_base: None,
        };
        assert_eq!(
            resolve_web_base_with(None, Some(&admin), false),
            Some("https://staging.neatsprint.com".to_string())
        );
    }

    #[test]
    fn admin_config_rejects_non_https_and_invalid_urls() {
        for bad in [
            "http://staging.neatsprint.com/api/v1",
            "https://user:pass@staging.neatsprint.com/api/v1",
            "https://staging.neatsprint.com/api/v1?x=1",
            "https://staging.neatsprint.com/api/v1#frag",
            "not-a-url",
            "",
        ] {
            let admin = AdminConfig {
                api_base: Some(bad.to_string()),
                web_base: Some(bad.to_string()),
            };
            assert_eq!(
                resolve_api_base_with(None, Some(&admin), false),
                PRODUCTION_API_BASE,
                "api_base should reject {bad:?}"
            );
            assert_eq!(
                resolve_web_base_with(None, Some(&admin), false),
                Some(PRODUCTION_WEB_BASE.to_string()),
                "web_base should reject {bad:?}"
            );
        }
    }

    #[test]
    fn admin_config_file_parsing_and_missing_or_invalid_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.json");
        assert_eq!(load_admin_config_from(&missing), None);

        let invalid = dir.path().join("invalid.json");
        std::fs::write(&invalid, "{not json").expect("write invalid");
        assert_eq!(load_admin_config_from(&invalid), None);

        let valid = dir.path().join("agent.json");
        std::fs::write(
            &valid,
            r#"{"api_base":"https://staging.neatsprint.com/api/v1","web_base":"https://staging.neatsprint.com"}"#,
        )
        .expect("write valid");
        assert_eq!(
            load_admin_config_from(&valid),
            Some(AdminConfig {
                api_base: Some("https://staging.neatsprint.com/api/v1".to_string()),
                web_base: Some("https://staging.neatsprint.com".to_string()),
            })
        );
    }
}
