//! Cross-process timer check for M3-T25.
//!
//! With a temporary data dir:
//!   $env:NEATSPRINT_DATA_DIR="$env:TEMP\ns-timer-probe"
//!   $env:NEATSPRINT_DB_SECRET_B64="<base64 32 bytes>"
//!   cargo run --example timer_probe -- start
//!   (wait past the 10 s grace window, as if the process had been killed)
//!   cargo run --example timer_probe -- status
//!   cargo run --example timer_probe -- stop

use neatsprint_agent_lib::db::with_store;
use neatsprint_agent_lib::timer;

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "status".to_string());

    let result = match mode.as_str() {
        "start" => with_store(|store| timer::start(store, None)),
        // Start, heartbeat once after 3 s, then exit like a killed process.
        "run" => with_store(|store| timer::start(store, None)).and_then(|_| {
            std::thread::sleep(std::time::Duration::from_secs(3));
            with_store(timer::snapshot_now)
        }),
        "stop" => with_store(|store| timer::stop(store, None)),
        _ => with_store(timer::snapshot_now),
    };

    match result {
        Ok(snapshot) => println!(
            "{}: state={:?} elapsed={}s idle={}s queued={}",
            mode,
            snapshot.state,
            snapshot.elapsed_seconds,
            snapshot.idle_seconds,
            snapshot.queued_worklogs
        ),
        Err(error) => {
            eprintln!("{mode} failed: {error}");
            std::process::exit(1);
        }
    }
}
