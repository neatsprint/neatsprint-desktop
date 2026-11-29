//! Real capture probe for M3-T27.
//!
//! Captures once through the Windows GDI path, decrypts the blob in memory to prove
//! it is a PNG, then removes the frame again.
//!
//!   cargo run --example capture_probe

use neatsprint_agent_lib::capture;
use neatsprint_agent_lib::db::{self, DbError};

fn main() {
    capture::ensure_dpi_awareness();

    let status = db::with_store(|store| {
        capture::status(store).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("capture status");
    println!(
        "monitors: {} [{}], interval {}–{}s, pending {}",
        status.monitored,
        status
            .monitors
            .iter()
            .map(|monitor| format!("{} {}x{}", monitor.name, monitor.width, monitor.height))
            .collect::<Vec<_>>()
            .join(", "),
        status.min_seconds,
        status.max_seconds,
        status.pending
    );

    let results = db::with_store(|store| {
        capture::capture_now(store, None).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("capture");

    for frame in &results {
        let (encrypted, is_png) = db::with_store(|store| {
            let path = capture::captures_dir(store).join(format!("{}.bin", frame.id));
            let blob = std::fs::read(path).map_err(DbError::Io)?;
            let plain =
                capture::decrypt_frame(&blob).map_err(|error| DbError::Key(error.to_string()))?;
            Ok((blob.len(), plain.starts_with(&[0x89, b'P', b'N', b'G'])))
        })
        .expect("read frame");
        println!(
            "{} on {}: {} bytes encrypted, PNG magic = {is_png}",
            frame.id, frame.monitor, encrypted
        );
        db::with_store(|store| {
            capture::mark_deleted(store, &frame.id, &chrono::Utc::now().to_rfc3339())
                .map_err(|error| DbError::Key(error.to_string()))
        })
        .expect("mark deleted");
    }

    let cleanup = db::with_store(|store| {
        capture::cleanup(store).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("cleanup");
    println!(
        "cleanup removed {} row(s), {} orphan file(s)",
        cleanup.1, cleanup.0
    );
}
