//! Live check for M3-T26: pull assigned tasks and cache them.
//!
//! Requires a connected device (run `device_probe` first) and the dev stack:
//!   cargo run --example tasks_probe

use neatsprint_agent_lib::api::ApiClient;
use neatsprint_agent_lib::db;

#[tokio::main]
async fn main() {
    let client = ApiClient::from_env();
    let tasks = client.fetch_my_tasks().await.expect("fetch assigned tasks");
    for task in &tasks {
        println!("{} [{}] {}", task.key, task.status, task.title);
    }

    db::with_store(|store| {
        for task in &tasks {
            store.upsert_task(task)?;
        }
        Ok(())
    })
    .expect("cache tasks");

    let cached = db::with_store(|store| store.tasks()).expect("read cache");
    let order: Vec<&str> = cached.iter().map(|task| task.key.as_str()).collect();
    println!("cached {} task(s), order {:?}", cached.len(), order);
}
