//! Small API client for the gateway, with device proofs on every call (M3-T23).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::capture_lease::CaptureLease;
use crate::db::CachedTask;
use crate::device::{DeviceError, DeviceIdentity, DeviceRecord, TokenPair};
use crate::transparency;
#[derive(Debug, Clone)]
pub struct ApiClient {
    origin: String,
    prefix: String,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Debug, Deserialize)]
struct Problem {
    code: Option<String>,
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct LoginBody<'a> {
    email: &'a str,
    password: &'a str,
}

#[derive(Debug, Serialize)]
struct MfaLoginBody<'a> {
    mfa_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_code: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct LoginResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    mfa_required: bool,
    #[serde(default)]
    mfa_token: Option<String>,
}

/// `/auth/login` returns either tokens or an MFA challenge when the account has TOTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    Tokens(TokenPair),
    MfaRequired { mfa_token: String },
}

fn login_outcome(data: LoginResponse) -> Result<LoginOutcome, DeviceError> {
    if data.mfa_required {
        let mfa_token = data.mfa_token.ok_or_else(|| {
            DeviceError::Api("unexpected response: missing mfa_token".to_string())
        })?;
        return Ok(LoginOutcome::MfaRequired { mfa_token });
    }
    match (data.access_token, data.refresh_token) {
        (Some(access_token), Some(refresh_token)) => Ok(LoginOutcome::Tokens(TokenPair {
            access_token,
            refresh_token,
        })),
        _ => Err(DeviceError::Api(
            "unexpected response: missing access_token".to_string(),
        )),
    }
}

#[cfg(test)]
fn parse_login_body(body: &str) -> Result<LoginOutcome, DeviceError> {
    let parsed: Envelope<LoginResponse> = serde_json::from_str(body)
        .map_err(|error| DeviceError::Api(format!("unexpected response: {error}")))?;
    login_outcome(parsed.data)
}

#[derive(Debug, Serialize)]
struct RegisterBody<'a> {
    name: &'a str,
    platform: &'a str,
    public_key: &'a str,
    agent_version: &'a str,
}

#[derive(Debug, Serialize)]
struct DeviceSessionBody<'a> {
    device_id: &'a str,
}

#[derive(Debug, Deserialize)]
struct RefreshResponse {
    access_token: String,
    refresh_token: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceLinkStart {
    pub link_id: String,
    pub user_code: String,
    pub verification_url: String,
    pub verification_url_complete: String,
    pub public_key_fingerprint: String,
    pub expires_in: i64,
    pub interval: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TimePolicy {
    pub allow_time_without_sprint: bool,
    pub idle_threshold_minutes: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Me {
    pub id: String,
    pub email: String,
    pub full_name: String,
    pub tenant_id: String,
}

#[derive(Debug, Serialize)]
pub struct SyncEntry {
    pub client_id: String,
    pub item_id: Option<String>,
    pub sprint_id: Option<String>,
    pub started_at: String,
    pub ended_at: String,
    pub duration_seconds: i64,
    pub idle_seconds: i64,
    pub idle_note: Option<String>,
    pub idle_segments: Vec<IdleSegmentPayload>,
    pub source: String,
    pub comment: Option<String>,
}

/// Receipt metadata attached to a capture upload (ADR-049).
#[derive(Debug, Clone, Serialize)]
pub struct CaptureReceiptUpload {
    pub lease_id: String,
    pub slot_index: i64,
    pub client_capture_id: String,
    pub ciphertext_sha256: String,
    pub prev_hash: String,
    pub receipt_signature: String,
}

/// Signed capture deletion intent uploaded by the agent (IMP-AGT-02).
#[derive(Debug, Clone, Serialize)]
pub struct CaptureDeletionIntentUpload {
    pub lease_id: String,
    pub slot_index: i64,
    pub client_id: String,
    pub slot_time: String,
    pub signature: String,
}

/// One idle period in the payload shape shared by `/work/stop` and `/work/sync`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdleSegmentPayload {
    pub started_at: String,
    pub ended_at: String,
    pub idle_seconds: i64,
}

#[derive(Debug, Deserialize)]
pub struct SyncAck {
    pub created: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RemoteCommand {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
}

impl ApiClient {
    pub fn from_env() -> Self {
        let base = std::env::var("NEATSPRINT_API_BASE")
            .unwrap_or_else(|_| "http://localhost:8000/api/v1".to_string());
        let (origin, prefix) = match base.split_once("/api/") {
            Some((origin, rest)) => (origin.to_string(), format!("/api/{rest}")),
            None => (
                base.trim_end_matches('/').to_string(),
                "/api/v1".to_string(),
            ),
        };
        Self {
            origin,
            prefix,
            http: reqwest::Client::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}{}", self.origin, self.prefix, path)
    }

    fn signed_path(&self, path: &str) -> String {
        format!("{}{}", self.prefix, path)
    }

    async fn succeed<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
    ) -> Result<T, DeviceError> {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            let problem: Problem = serde_json::from_str(&body).unwrap_or(Problem {
                code: None,
                detail: None,
            });
            let code = problem.code.unwrap_or_else(|| status.to_string());
            let detail = problem
                .detail
                .unwrap_or_else(|| "request failed".to_string());
            return Err(DeviceError::Api(format!("{code}: {detail}")));
        }
        let parsed: Envelope<T> = serde_json::from_str(&body)
            .map_err(|error| DeviceError::Api(format!("unexpected response: {error}")))?;
        Ok(parsed.data)
    }

    pub async fn login(&self, email: &str, password: &str) -> Result<LoginOutcome, DeviceError> {
        let response = self
            .http
            .post(self.url("/auth/login"))
            .json(&LoginBody { email, password })
            .send()
            .await?;
        let outcome = self
            .succeed::<LoginResponse>(response)
            .await
            .and_then(login_outcome);
        let mfa_required = matches!(&outcome, Ok(LoginOutcome::MfaRequired { .. }));
        transparency::log(
            "auth.login",
            json!({ "ok": outcome.is_ok(), "mfa_required": mfa_required }),
        );
        outcome
    }

    /// Complete a password sign-in challenge with a TOTP or recovery code.
    pub async fn complete_mfa(
        &self,
        mfa_token: &str,
        code: Option<&str>,
        recovery_code: Option<&str>,
    ) -> Result<TokenPair, DeviceError> {
        let response = self
            .http
            .post(self.url("/auth/login/mfa"))
            .json(&MfaLoginBody {
                mfa_token,
                code,
                recovery_code,
            })
            .send()
            .await?;
        let tokens: Result<TokenPair, DeviceError> = self.succeed(response).await;
        transparency::log("auth.login_mfa", json!({ "ok": tokens.is_ok() }));
        tokens
    }

    pub async fn register_device(
        &self,
        token: &str,
        name: &str,
        platform: &str,
        public_key: &str,
    ) -> Result<DeviceRecord, DeviceError> {
        let response = self
            .http
            .post(self.url("/monitor/devices"))
            .bearer_auth(token)
            .json(&RegisterBody {
                name,
                platform,
                public_key,
                agent_version: crate::agent_version(),
            })
            .send()
            .await?;
        let record: Result<DeviceRecord, DeviceError> = self.succeed(response).await;
        transparency::log("device.register", json!({ "ok": record.is_ok() }));
        record
    }

    pub async fn bind_session(
        &self,
        token: &str,
        identity: &DeviceIdentity,
    ) -> Result<TokenPair, DeviceError> {
        let device_id = identity.require_device_id()?.to_string();
        let body = serde_json::to_vec(&DeviceSessionBody {
            device_id: &device_id,
        })
        .map_err(|error| DeviceError::Api(error.to_string()))?;
        let (device_id, proof) =
            identity.proof_headers("POST", &self.signed_path("/auth/device-session"), &body)?;
        let response = self
            .http
            .post(self.url("/auth/device-session"))
            .bearer_auth(token)
            .header("X-Device-ID", device_id)
            .header("X-Device-Proof", proof)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;
        let bound: Result<TokenPair, DeviceError> = self.succeed(response).await;
        transparency::log("device.bind", json!({ "ok": bound.is_ok() }));
        bound
    }

    async fn refresh(&self, refresh_token: &str) -> Result<TokenPair, DeviceError> {
        let response = self
            .http
            .post(self.url("/auth/refresh"))
            .json(&serde_json::json!({ "refresh_token": refresh_token }))
            .send()
            .await?;
        let status = response.status().as_u16();
        let refreshed: Result<RefreshResponse, DeviceError> = self.succeed(response).await;
        transparency::log(
            "auth.refresh",
            json!({ "status": status, "ok": refreshed.is_ok() }),
        );
        let refreshed = refreshed?;
        Ok(TokenPair {
            access_token: refreshed.access_token,
            refresh_token: refreshed.refresh_token,
        })
    }

    /// Start a browser-mediated device link (ADR-021).
    pub async fn device_link_start(
        &self,
        device_name: &str,
        platform: &str,
        public_key: &str,
        code_challenge: &str,
        agent_version: &str,
    ) -> Result<DeviceLinkStart, DeviceError> {
        let response = self
            .http
            .post(self.url("/auth/device-link/start"))
            .json(&json!({
                "device_name": device_name,
                "platform": platform,
                "public_key": public_key,
                "code_challenge": code_challenge,
                "agent_version": agent_version,
            }))
            .send()
            .await?;
        let result = self.succeed(response).await;
        transparency::log("device_link.start", json!({ "ok": result.is_ok() }));
        result
    }

    /// Long-poll an approved link. `Ok(None)` means "still pending".
    pub async fn device_link_poll(
        &self,
        link_id: &str,
        code_verifier: &str,
        identity: &DeviceIdentity,
    ) -> Result<Option<TokenPair>, DeviceError> {
        let body = serde_json::to_vec(&json!({
            "link_id": link_id,
            "code_verifier": code_verifier,
        }))
        .map_err(|error| DeviceError::Api(error.to_string()))?;
        let proof = identity.sign_proof("POST", "/api/v1/auth/device-link/poll", &body)?;
        let response = self
            .http
            .post(self.url("/auth/device-link/poll?wait=20"))
            .header("Content-Type", "application/json")
            .header("X-Device-Proof", proof)
            .body(body)
            .send()
            .await?;
        let status = response.status().as_u16();
        if status == 202 {
            return Ok(None);
        }
        if status == 200 {
            let tokens = self.succeed(response).await?;
            transparency::log("device_link.exchange", json!({ "ok": true }));
            return Ok(Some(tokens));
        }
        let body = response.text().await.unwrap_or_default();
        let problem: Problem = serde_json::from_str(&body).unwrap_or(Problem {
            code: None,
            detail: None,
        });
        Err(DeviceError::Api(
            problem.code.unwrap_or_else(|| status.to_string()),
        ))
    }

    pub async fn fetch_me(&self) -> Result<Me, DeviceError> {
        let value = self.signed_get("/auth/me").await?;
        serde_json::from_value(value)
            .map_err(|error| DeviceError::Api(format!("unexpected response: {error}")))
    }

    /// Fresh status of one backlog item, read before a timer-driven transition.
    pub async fn fetch_item_status(&self, item_id: &str) -> Result<String, DeviceError> {
        #[derive(Deserialize)]
        struct Item {
            status: String,
        }
        let value = self
            .signed_get(&format!("/tasks/backlog/{item_id}"))
            .await?;
        let item: Item = serde_json::from_value(value)
            .map_err(|error| DeviceError::Api(format!("unexpected item: {error}")))?;
        Ok(item.status)
    }

    pub async fn transition_item(&self, item_id: &str, status: &str) -> Result<(), DeviceError> {
        let body = serde_json::to_vec(&json!({ "status": status }))
            .map_err(|error| DeviceError::Api(error.to_string()))?;
        self.signed_post(&format!("/tasks/backlog/{item_id}/transition"), body)
            .await
            .map(|_| ())
    }

    /// GET with a device proof. Mints a fresh access token from the refresh token
    /// when the in-memory one is missing or expired.
    pub async fn signed_get(&self, path: &str) -> Result<serde_json::Value, DeviceError> {
        let identity = DeviceIdentity::load_or_create()?;

        if let Some(token) = crate::device::access_token() {
            match self.try_signed_get(&identity, &token, path).await {
                Ok(value) => return Ok(value),
                Err(DeviceError::Api(ref message)) if message.starts_with("token_expired") => {}
                Err(error) => return Err(error),
            }
        }

        let refresh = crate::device::stored_refresh_token()?
            .ok_or_else(|| DeviceError::Api("not signed in".to_string()))?;
        let tokens = self.refresh(&refresh).await?;
        crate::device::store_tokens(&tokens)?;
        self.try_signed_get(&identity, &tokens.access_token, path)
            .await
    }

    async fn try_signed_get(
        &self,
        identity: &DeviceIdentity,
        token: &str,
        path: &str,
    ) -> Result<serde_json::Value, DeviceError> {
        let (device_id, proof) = identity.proof_headers("GET", &self.signed_path(path), b"")?;
        let response = self
            .http
            .get(self.url(path))
            .bearer_auth(token)
            .header("X-Device-ID", device_id)
            .header("X-Device-Proof", proof)
            .send()
            .await?;
        let status = response.status().as_u16();
        let result: Result<serde_json::Value, DeviceError> = self.succeed(response).await;
        transparency::log(
            "api.request",
            json!({ "method": "GET", "path": path, "status": status, "ok": result.is_ok() }),
        );
        result
    }

    /// Privacy window and capture policy from Monitoring.
    pub async fn fetch_privacy_window(&self) -> Result<u64, DeviceError> {
        #[derive(Deserialize)]
        struct Policy {
            privacy_window_hours: u64,
        }
        let policy: Policy = serde_json::from_value(self.signed_get("/monitor/policy").await?)
            .map_err(|error| DeviceError::Api(format!("unexpected policy: {error}")))?;
        Ok(policy.privacy_window_hours)
    }

    /// The time policy needed before starting a timer: idle threshold and whether a task/sprint
    /// is optional.
    pub async fn fetch_time_policy(&self) -> Result<TimePolicy, DeviceError> {
        let value = self.signed_get("/work/policy").await?;
        Ok(TimePolicy {
            allow_time_without_sprint: value
                .get("allow_time_without_sprint")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            idle_threshold_minutes: value
                .get("idle_threshold_minutes")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(5)
                .clamp(1, 60),
        })
    }

    /// Every task assigned to the signed-in user, across projects.
    pub async fn fetch_my_tasks(&self) -> Result<Vec<CachedTask>, DeviceError> {
        #[derive(Deserialize)]
        struct Profile {
            id: String,
        }
        #[derive(Deserialize)]
        struct Project {
            id: String,
        }
        #[derive(Deserialize)]
        struct Item {
            id: String,
            sprint_id: Option<String>,
            key: String,
            title: String,
            status: String,
            assignee_id: Option<String>,
        }

        let me: Profile = serde_json::from_value(self.signed_get("/auth/me").await?)
            .map_err(|error| DeviceError::Api(format!("unexpected profile: {error}")))?;
        let projects: Vec<Project> =
            serde_json::from_value(self.signed_get("/tasks/projects").await?)
                .map_err(|error| DeviceError::Api(format!("unexpected projects: {error}")))?;

        let now = chrono::Utc::now().to_rfc3339();
        let mut tasks = Vec::new();
        for project in projects {
            let items: Vec<Item> = serde_json::from_value(
                self.signed_get(&format!("/tasks/projects/{}/backlog", project.id))
                    .await?,
            )
            .map_err(|error| DeviceError::Api(format!("unexpected backlog: {error}")))?;
            for item in items {
                if item.assignee_id.as_deref() == Some(me.id.as_str()) {
                    tasks.push(CachedTask {
                        id: item.id,
                        project_id: project.id.clone(),
                        sprint_id: item.sprint_id,
                        key: item.key,
                        title: item.title,
                        status: item.status,
                        updated_at: now.clone(),
                    });
                }
            }
        }
        Ok(tasks)
    }

    async fn try_signed_post(
        &self,
        identity: &DeviceIdentity,
        token: &str,
        path: &str,
        body: &[u8],
    ) -> Result<serde_json::Value, DeviceError> {
        let (device_id, proof) = identity.proof_headers("POST", &self.signed_path(path), body)?;
        let response = self
            .http
            .post(self.url(path))
            .bearer_auth(token)
            .header("X-Device-ID", device_id)
            .header("X-Device-Proof", proof)
            .header("Content-Type", "application/json")
            .body(body.to_vec())
            .send()
            .await?;
        let status = response.status().as_u16();
        let result: Result<serde_json::Value, DeviceError> = self.succeed(response).await;
        transparency::log(
            "api.request",
            json!({ "method": "POST", "path": path, "status": status, "ok": result.is_ok() }),
        );
        result
    }

    pub async fn signed_post(
        &self,
        path: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, DeviceError> {
        let identity = DeviceIdentity::load_or_create()?;

        if let Some(token) = crate::device::access_token() {
            match self.try_signed_post(&identity, &token, path, &body).await {
                Ok(value) => return Ok(value),
                Err(DeviceError::Api(ref message)) if message.starts_with("token_expired") => {}
                Err(error) => return Err(error),
            }
        }

        let refresh = crate::device::stored_refresh_token()?
            .ok_or_else(|| DeviceError::Api("not signed in".to_string()))?;
        let tokens = self.refresh(&refresh).await?;
        crate::device::store_tokens(&tokens)?;
        self.try_signed_post(&identity, &tokens.access_token, path, &body)
            .await
    }

    pub async fn sync_worklogs(&self, entries: &[SyncEntry]) -> Result<SyncAck, DeviceError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "entries": entries,
            "agent_version": crate::agent_version(),
        }))
        .map_err(|error| DeviceError::Api(error.to_string()))?;
        let value = self.signed_post("/work/sync", body).await?;
        serde_json::from_value(value)
            .map_err(|error| DeviceError::Api(format!("unexpected sync response: {error}")))
    }

    pub async fn fetch_commands(&self, device_id: &str) -> Result<Vec<RemoteCommand>, DeviceError> {
        let value = self
            .signed_get(&format!("/monitor/devices/{device_id}/commands"))
            .await?;
        serde_json::from_value(value)
            .map_err(|error| DeviceError::Api(format!("unexpected commands: {error}")))
    }

    pub async fn ack_command(&self, device_id: &str, command_id: &str) -> Result<(), DeviceError> {
        self.signed_post(
            &format!("/monitor/devices/{device_id}/commands/{command_id}/ack"),
            b"{}".to_vec(),
        )
        .await?;
        Ok(())
    }

    async fn ensure_token(&self) -> Result<String, DeviceError> {
        if let Some(token) = crate::device::access_token() {
            return Ok(token);
        }
        let refresh = crate::device::stored_refresh_token()?
            .ok_or_else(|| DeviceError::Api("not signed in".to_string()))?;
        let tokens = self.refresh(&refresh).await?;
        crate::device::store_tokens(&tokens)?;
        Ok(tokens.access_token)
    }

    fn id_from(value: &serde_json::Value) -> String {
        value
            .get("id")
            .and_then(|id| id.as_str())
            .unwrap_or_default()
            .to_string()
    }

    /// Start a server work session, clearing a stale one first.
    pub async fn start_work(&self, item_id: Option<&str>) -> Result<String, DeviceError> {
        let body = json!({
            "item_id": item_id,
            "agent_version": crate::agent_version(),
        })
        .to_string()
        .into_bytes();
        match self.signed_post("/work/start", body.clone()).await {
            Ok(value) => Ok(Self::id_from(&value)),
            // The same machine re-opened after a crash: stop its own stale session and start again.
            Err(DeviceError::Api(ref message)) if message.starts_with("session_exists") => {
                let _ = self.stop_work(None, None, None, 0, None, &[]).await;
                let value = self.signed_post("/work/start", body).await?;
                Ok(Self::id_from(&value))
            }
            // Another desktop or the web app owns the timer. Never stop it from here: the user
            // stops it on that device or from the phone (one timer per user, ADR-040).
            Err(DeviceError::Api(ref message))
                if message.starts_with("session_on_other_device") =>
            {
                let detail = message
                    .split_once(": ")
                    .map(|(_, detail)| detail)
                    .unwrap_or(message);
                Err(DeviceError::Api(format!("Timer already running. {detail}")))
            }
            Err(error) => Err(error),
        }
    }

    /// Stop the server session. Returns `false` when the server had no active session,
    /// so the caller knows the queued worklog still needs `/work/sync`.
    #[allow(clippy::too_many_arguments)]
    pub async fn stop_work(
        &self,
        elapsed_seconds: Option<i64>,
        client_id: Option<&str>,
        comment: Option<&str>,
        idle_seconds: i64,
        idle_note: Option<&str>,
        idle_segments: &[IdleSegmentPayload],
    ) -> Result<bool, DeviceError> {
        let body = json!({
            "elapsed_seconds": elapsed_seconds,
            "client_id": client_id,
            "comment": comment,
            "idle_seconds": idle_seconds,
            "idle_note": idle_note,
            "idle_segments": idle_segments,
        })
        .to_string()
        .into_bytes();
        match self.signed_post("/work/stop", body).await {
            Ok(_) => Ok(true),
            Err(DeviceError::Api(ref message)) if message.starts_with("no_active_session") => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn pause_work(&self) -> Result<(), DeviceError> {
        match self.signed_post("/work/pause", b"{}".to_vec()).await {
            Ok(_) => Ok(()),
            Err(DeviceError::Api(ref message)) if message.starts_with("not_running") => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub async fn resume_work(&self) -> Result<(), DeviceError> {
        match self.signed_post("/work/resume", b"{}".to_vec()).await {
            Ok(_) => Ok(()),
            Err(DeviceError::Api(ref message)) if message.starts_with("not_paused") => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub async fn start_monitoring(
        &self,
        work_session_id: &str,
        device_id: &str,
    ) -> Result<String, DeviceError> {
        let body = json!({
            "work_session_id": work_session_id,
            "device_id": device_id,
            "agent_version": crate::agent_version(),
            "platform": crate::device_link::platform(),
        })
        .to_string()
        .into_bytes();
        let value = self.signed_post("/monitor/sessions/start", body).await?;
        Ok(Self::id_from(&value))
    }

    pub async fn stop_monitoring(&self, session_id: &str) -> Result<(), DeviceError> {
        let body = b"{}".to_vec();
        self.signed_post(&format!("/monitor/sessions/{session_id}/stop"), body)
            .await
            .map(|_| ())
    }

    pub async fn heartbeat_monitor(
        &self,
        session_id: &str,
        active_seconds: i64,
        idle_seconds: i64,
    ) -> Result<(), DeviceError> {
        let body = json!({
            "active_seconds": active_seconds,
            "idle_seconds": idle_seconds,
            "agent_version": crate::agent_version(),
            "platform": crate::device_link::platform(),
        })
        .to_string()
        .into_bytes();
        self.signed_post(&format!("/monitor/sessions/{session_id}/heartbeat"), body)
            .await?;
        Ok(())
    }

    /// Submit a signed capture deletion intent so the server records a tombstone (IMP-AGT-02).
    pub async fn submit_capture_deletion(
        &self,
        intent: &CaptureDeletionIntentUpload,
    ) -> Result<(), DeviceError> {
        let body =
            serde_json::to_vec(intent).map_err(|error| DeviceError::Api(error.to_string()))?;
        self.signed_post("/monitor/capture-deletions", body).await?;
        Ok(())
    }

    /// Issue or renew this device's server capture lease (ADR-049).
    pub async fn issue_capture_lease(&self, device_id: &str) -> Result<CaptureLease, DeviceError> {
        let value = self
            .signed_post(
                &format!("/monitor/devices/{device_id}/capture-leases"),
                b"{}".to_vec(),
            )
            .await?;
        serde_json::from_value(value)
            .map_err(|error| DeviceError::Api(format!("unexpected capture lease: {error}")))
    }

    /// Multipart upload of one decrypted frame; the server KMS-encrypts it.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_screenshot(
        &self,
        session_id: &str,
        device_id: &str,
        captured_at: &str,
        width: u32,
        height: u32,
        png: Vec<u8>,
        receipt: Option<&CaptureReceiptUpload>,
    ) -> Result<(), DeviceError> {
        use reqwest::multipart::{Form, Part};

        let identity = DeviceIdentity::load_or_create()?;
        let (header_device, proof) =
            identity.proof_headers("POST", &self.signed_path("/monitor/screenshots"), b"")?;
        let token = self.ensure_token().await?;
        let part = Part::bytes(png)
            .file_name("capture.png")
            .mime_str("image/png")
            .map_err(|error| DeviceError::Api(error.to_string()))?;
        let mut form = Form::new()
            .text("session_id", session_id.to_string())
            .text("device_id", device_id.to_string())
            .text("captured_at", captured_at.to_string())
            .text("width", width.to_string())
            .text("height", height.to_string());
        if let Some(receipt) = receipt {
            form = form
                .text("lease_id", receipt.lease_id.clone())
                .text("slot_index", receipt.slot_index.to_string())
                .text("client_capture_id", receipt.client_capture_id.clone())
                .text("ciphertext_sha256", receipt.ciphertext_sha256.clone())
                .text("prev_hash", receipt.prev_hash.clone())
                .text("receipt_signature", receipt.receipt_signature.clone());
        }
        let form = form.part("file", part);

        let response = self
            .http
            .post(self.url("/monitor/screenshots"))
            .bearer_auth(token)
            .header("X-Device-ID", header_device)
            .header("X-Device-Proof", proof)
            .multipart(form)
            .send()
            .await?;
        self.succeed::<serde_json::Value>(response).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_returns_tokens_when_mfa_is_not_enrolled() {
        let body = r#"{"data":{"access_token":"access","refresh_token":"refresh"}}"#;
        assert_eq!(
            parse_login_body(body).unwrap(),
            LoginOutcome::Tokens(TokenPair {
                access_token: "access".to_string(),
                refresh_token: "refresh".to_string(),
            })
        );
    }

    #[test]
    fn login_returns_mfa_challenge_instead_of_tokens() {
        let body =
            r#"{"data":{"mfa_required":true,"mfa_token":"challenge-token","expires_in":300}}"#;
        assert_eq!(
            parse_login_body(body).unwrap(),
            LoginOutcome::MfaRequired {
                mfa_token: "challenge-token".to_string(),
            }
        );
    }

    #[test]
    fn login_rejects_a_challenge_without_a_token() {
        let body = r#"{"data":{"mfa_required":true}}"#;
        assert!(parse_login_body(body)
            .unwrap_err()
            .to_string()
            .contains("missing mfa_token"));
    }

    #[test]
    fn login_rejects_a_response_without_tokens_or_a_challenge() {
        let body = r#"{"data":{"access_token":"access"}}"#;
        assert!(parse_login_body(body)
            .unwrap_err()
            .to_string()
            .contains("missing access_token"));
    }

    #[test]
    fn mfa_body_omits_the_unused_verifier() {
        let totp = serde_json::to_value(MfaLoginBody {
            mfa_token: "challenge-token",
            code: Some("123456"),
            recovery_code: None,
        })
        .unwrap();
        assert_eq!(
            totp,
            json!({ "mfa_token": "challenge-token", "code": "123456" })
        );
        let recovery = serde_json::to_value(MfaLoginBody {
            mfa_token: "challenge-token",
            code: None,
            recovery_code: Some("AAAA-BBBB"),
        })
        .unwrap();
        assert_eq!(
            recovery,
            json!({ "mfa_token": "challenge-token", "recovery_code": "AAAA-BBBB" })
        );
    }
}
