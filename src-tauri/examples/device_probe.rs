//! Local smoke check for M3-T23: login, device registration, binding and a signed
//! request, all through the agent's own modules.
//!
//! Run with the dev stack up:
//!   cargo run --example device_probe -- owner@acme-labs.com 'NeatSprint!2026'

use neatsprint_agent_lib::api::{ApiClient, LoginOutcome};
use neatsprint_agent_lib::device::{self, DeviceIdentity};

#[tokio::main]
async fn main() {
    let email = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "owner@acme-labs.com".to_string());
    let password = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "NeatSprint!2026".to_string());

    let client = ApiClient::from_env();
    let mut identity = DeviceIdentity::load_or_create().expect("device identity");
    println!("local id: {}", identity.local_id);
    println!("public key: {}", identity.public_key_b64());

    let unbound = match client.login(&email, &password).await.expect("login") {
        LoginOutcome::Tokens(tokens) => tokens,
        LoginOutcome::MfaRequired { mfa_token } => {
            let code = std::env::var("NEATSPRINT_MFA_CODE").ok();
            let recovery = std::env::var("NEATSPRINT_RECOVERY_CODE").ok();
            if code.is_none() && recovery.is_none() {
                panic!(
                    "Multi-factor is enabled for this account: set NEATSPRINT_MFA_CODE \
                     or NEATSPRINT_RECOVERY_CODE and run again."
                );
            }
            client
                .complete_mfa(&mfa_token, code.as_deref(), recovery.as_deref())
                .await
                .expect("mfa challenge")
        }
    };
    let record = client
        .register_device(
            &unbound.access_token,
            "M3-T23 probe",
            "WINDOWS",
            &identity.public_key_b64(),
        )
        .await
        .expect("device registration");
    println!("registered: {} ({})", record.id, record.status);
    identity
        .set_server_device_id(&record.id)
        .expect("remember device id");

    let bound = client
        .bind_session(&unbound.access_token, &identity)
        .await
        .expect("device session");
    device::store_tokens(&bound).expect("store tokens");
    println!("bound session stored");

    let devices = client
        .signed_get("/monitor/devices")
        .await
        .expect("signed request");
    let count = devices.as_array().map(Vec::len).unwrap_or(0);
    println!("signed request ok: {count} device(s) visible");
}
