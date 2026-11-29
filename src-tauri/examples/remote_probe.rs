//! Live remote-command probe for M3-T31 (uses the current data dir).
//!
//!   cargo run --example remote_probe

use neatsprint_agent_lib::api::ApiClient;
use neatsprint_agent_lib::db::{self, DbError};
use neatsprint_agent_lib::remote;

#[tokio::main]
async fn main() {
    let before = db::with_store(|store| {
        remote::state(store).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("state");
    println!("state before: {:?}", before);

    let client = ApiClient::from_env();
    let applied = remote::poll(&client).await.expect("poll commands");
    println!("commands applied: {applied}");

    let after = db::with_store(|store| {
        remote::state(store).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("state");
    println!("state after: {:?}", after);
}
