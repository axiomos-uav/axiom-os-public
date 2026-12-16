//! Host perf smoke: append N audit events. Not a formal benchmark.
use std::env;
use std::time::Instant;

use axiom_types::EventCategory;
use axld::{AxldConfig, AxldService};

fn main() {
    let n: u32 = env::var("AXIOM_PERF_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000);
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1");
    let cfg = AxldConfig {
        device_id: "perf-dev".into(),
        events_dir: dir.path().join("events"),
        buffer_dir: dir.path().join("buffer"),
        anchors_path: dir.path().join("anchors.jsonl"),
        batch_size: 32,
    };
    let mut svc = AxldService::open_softkey_local(
        cfg,
        dir.path().join("keys").join("k.json"),
        dir.path().join("ledger"),
    )
    .expect("axld");

    let t0 = Instant::now();
    for i in 0..n {
        svc.append(EventCategory::Sensor, serde_json::json!({"i": i}))
            .expect("append");
    }
    let _ = svc.flush_batch();
    let elapsed = t0.elapsed();
    let rate = (n as f64) / elapsed.as_secs_f64().max(1e-9);
    println!(
        "axld_append n={n} elapsed_ms={:.3} rate_per_s={:.1}",
        elapsed.as_secs_f64() * 1000.0,
        rate
    );
}
