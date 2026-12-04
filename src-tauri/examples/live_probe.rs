//! Live check for M3-T41/T42: server session, capture upload, stop.
//!
//!   cargo run --example live_probe

use neatsprint_agent_lib::api::ApiClient;
use neatsprint_agent_lib::db::{self, DbError};
use neatsprint_agent_lib::{capture, live, sync};

#[tokio::main]
async fn main() {
    capture::ensure_dpi_awareness();
    let client = ApiClient::from_env();

    let started = live::start_timer(None).await.expect("start timer");
    println!("timer started: {:?}", started.state);

    match client.signed_get("/work/current").await {
        Ok(value) => println!(
            "server sees session: {} running, elapsed {}s",
            value.get("state").and_then(|v| v.as_str()).unwrap_or("?"),
            value
                .get("elapsed_seconds")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        ),
        Err(error) => println!("server session lookup failed: {error}"),
    }

    let frames = db::with_store(|store| {
        capture::capture_now(store, None).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("capture");
    println!("captured {} frame(s)", frames.len());

    let report = sync::run_once(&client).await;
    println!(
        "sync: uploaded={} pushed={} failed={} error={:?}",
        report.uploaded, report.pushed, report.failed, report.error
    );

    match client.signed_get("/monitor/screenshots/mine").await {
        Ok(value) => println!(
            "server screenshots for me: {}",
            value.as_array().map(Vec::len).unwrap_or(0)
        ),
        Err(error) => println!("screenshot lookup failed: {error}"),
    }

    let stopped = live::stop_timer(None).await.expect("stop timer");
    println!("timer stopped: {:?}s", stopped.stopped_seconds);

    match client.signed_get("/work/current").await {
        Ok(value) => println!("server session after stop: {:?}", value),
        Err(error) => println!("session after stop: {error}"),
    }
}
