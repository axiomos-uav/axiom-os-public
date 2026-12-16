//! S-EV Cluster 6 — host baseline for axld audit append throughput.
//!
//! Measures `append_event` + final `flush_batch` over `AXIOM_PERF_N`
//! iterations (includes the per-event signature + fsync-per-persist path,
//! which is the dominant flash-wear item — GAP-PERF-02). Host only; target
//! numbers stay open until CM4/bench.
//!
//! Runs only when `AXIOM_PERF_N` is set:
//!
//! ```text
//! AXIOM_PERF_N=1000 cargo test -p axld --test axld_append_perf -- --nocapture
//! ```
//!
//! Artifact: `perf-out/axld_append_perf_<YYYYMMDD>.json`
//! (override directory with `AXIOM_PERF_OUT`).

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axiom_types::EventCategory;
use axld::{AxldConfig, AxldService};

fn utc_yyyymmdd() -> String {
    // Howard Hinnant civil_from_days (filename only; date is also in JSON).
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs()
        / 86_400;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}")
}

struct DiskSnapshot {
    events_bytes: u64,
    buffer_bytes: u64,
    anchors_bytes: u64,
    ledger_bytes: u64,
}

impl DiskSnapshot {
    fn capture(
        events_dir: &Path,
        buffer_dir: &Path,
        anchors_path: &Path,
        ledger_path: &Path,
    ) -> Self {
        Self {
            events_bytes: path_bytes(events_dir),
            buffer_bytes: path_bytes(buffer_dir),
            anchors_bytes: path_bytes(anchors_path),
            ledger_bytes: path_bytes(ledger_path),
        }
    }

    fn total(&self) -> u64 {
        self.events_bytes + self.buffer_bytes + self.anchors_bytes + self.ledger_bytes
    }
}

/// Recursive byte size of a file or directory; missing paths count as zero.
fn path_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries.flatten().map(|e| path_bytes(&e.path())).sum()
}

#[test]
fn axld_append_perf() {
    let Ok(raw_n) = std::env::var("AXIOM_PERF_N") else {
        eprintln!("skip: set AXIOM_PERF_N (e.g. 1000) to run the append perf baseline");
        return;
    };
    let n: u32 = raw_n.parse().expect("AXIOM_PERF_N is an integer");
    assert!(n > 0, "AXIOM_PERF_N must be > 0");

    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1");
    let events_dir = dir.path().join("events");
    let buffer_dir = dir.path().join("buffer");
    let anchors_path = dir.path().join("anchors.jsonl");
    let ledger_path = dir.path().join("ledger.jsonl");
    let cfg = AxldConfig {
        device_id: "ev-perf".into(),
        events_dir: events_dir.clone(),
        buffer_dir: buffer_dir.clone(),
        anchors_path: anchors_path.clone(),
        batch_size: 32,
    };
    let mut svc =
        AxldService::open_softkey_local(cfg, dir.path().join("keys").join("k.json"), &ledger_path)
            .expect("axld");

    // Snapshot after open (key store/dirs/recovers exist) so growth is
    // attributable to appends + flushes only.
    let before = DiskSnapshot::capture(&events_dir, &buffer_dir, &anchors_path, &ledger_path);

    // EV payloads exercise the new categories/validation-visible path.
    let t0 = Instant::now();
    for i in 0..n {
        let category = match i % 3 {
            0 => EventCategory::ChargeStart,
            1 => EventCategory::DiagnosticAccess,
            _ => EventCategory::SafeStateEnter,
        };
        svc.append(category, serde_json::json!({"i": i}))
            .expect("append");
    }
    svc.flush_batch().expect("flush");
    let append_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let after = DiskSnapshot::capture(&events_dir, &buffer_dir, &anchors_path, &ledger_path);
    let disk_growth_bytes = after.total().saturating_sub(before.total());
    let events_growth_bytes = after.events_bytes.saturating_sub(before.events_bytes);
    let anchors_growth_bytes = after.anchors_bytes.saturating_sub(before.anchors_bytes);
    let ledger_growth_bytes = after.ledger_bytes.saturating_sub(before.ledger_bytes);
    let buffer_growth_bytes = after.buffer_bytes.saturating_sub(before.buffer_bytes);

    let report = serde_json::json!({
        "harness": "axld_append_perf",
        "profile": "axiom-ev",
        "n": n,
        "append_ms": round(append_ms),
        "append_rate_per_s": round(n as f64 / (append_ms / 1000.0)),
        "disk_growth_bytes": disk_growth_bytes,
        "disk_growth_per_event_bytes": round(disk_growth_bytes as f64 / n as f64),
        "disk_growth_by_store": {
            "events_bytes": events_growth_bytes,
            "anchors_bytes": anchors_growth_bytes,
            "ledger_bytes": ledger_growth_bytes,
            "buffer_bytes": buffer_growth_bytes,
        },
        "disk_final_bytes": after.total(),
        "scope": "host only; includes per-event signature + fsync-per-persist; disk growth covers events/anchors/ledger/buffer; not target numbers",
        "utc_date": utc_yyyymmdd(),
    });
    eprintln!(
        "axld_append_perf n={n} append_ms={append_ms:.1} disk_growth_bytes={disk_growth_bytes}"
    );
    write_artifact("axld_append_perf", &report);
}

fn round(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn write_artifact(name: &str, report: &serde_json::Value) {
    let dir = match std::env::var("AXIOM_PERF_OUT") {
        Ok(p) => PathBuf::from(p),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join("perf-out"),
    };
    std::fs::create_dir_all(&dir).expect("evidence dir");
    let date = report["utc_date"].as_str().unwrap_or("unknown");
    let path = dir.join(format!("{name}_{date}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(report).unwrap() + "\n")
        .expect("write artifact");
    eprintln!("wrote {}", path.display());
}
