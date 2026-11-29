//! Real review-tray probe for M3-T28: capture, list, preview in memory, delete.
//!
//!   cargo run --example review_probe

use neatsprint_agent_lib::capture;
use neatsprint_agent_lib::db::{self, DbError};
use neatsprint_agent_lib::review;

fn main() {
    capture::ensure_dpi_awareness();

    let frames = db::with_store(|store| {
        capture::capture_now(store, None).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("capture");
    println!("captured {} frame(s)", frames.len());

    let items = db::with_store(|store| {
        review::list(store, chrono::Utc::now()).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("list");
    for item in &items {
        println!(
            "pending {} · {} KB · {}s left",
            item.id,
            item.bytes / 1024,
            item.remaining_seconds
        );
    }

    let first = frames.first().expect("frame");
    let preview = db::with_store(|store| {
        review::preview(store, &first.id).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("preview");
    println!(
        "preview data URL: {} chars, prefix {}",
        preview.len(),
        &preview[..30]
    );

    let remaining = db::with_store(|store| {
        review::delete(store, &first.id).map_err(|error| DbError::Key(error.to_string()))
    })
    .expect("delete");
    println!("deleted; {remaining} pending remain");
}
