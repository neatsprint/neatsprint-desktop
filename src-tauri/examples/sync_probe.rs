//! Live sync probe for M3-T29.
//!
//!   cargo run --example sync_probe
//!
//! Requires a connected device and at least one queued worklog (stop a timer first).

use neatsprint_agent_lib::api::ApiClient;
use neatsprint_agent_lib::db::{self, DbError};
use neatsprint_agent_lib::sync;

#[tokio::main]
async fn main() {
    let rows = db::with_store(|store| store.due_worklogs("9999-12-31T00:00:00Z", 10))
        .expect("queued rows");
    for row in &rows {
        println!("queued row: {row:?}");
    }

    let before = db::with_store(sync::status).expect("status");
    println!(
        "before: queued={} tasks={} last_push={:?}",
        before.pending_worklogs, before.tasks, before.last_push_at
    );

    let client = ApiClient::from_env();
    let report = sync::run_once(&client).await;
    println!(
        "report: pushed={} skipped={} failed={} tasks={} error={:?}",
        report.pushed, report.skipped, report.failed, report.tasks, report.error
    );

    let after = db::with_store(|store| {
        sync::status(store).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("status");
    println!(
        "after: queued={} tasks={} last_push={:?} last_error={:?}",
        after.pending_worklogs, after.tasks, after.last_push_at, after.last_error
    );
}
