//! S-EV Cluster 6 — host baseline for the EVs CAN signing path.
//!
//! Measures, over `AXIOM_PERF_N` iterations: full envelope sign, MAVLink v2
//! decode, verify, and CAN FD segment+reassemble. Not a formal benchmark and
//! **not** target latency (GAP-PERF-01 stays open until CM4/bench numbers).
//!
//! Runs only when `AXIOM_PERF_N` is set, so `cargo test --workspace` stays
//! fast and never writes artifacts:
//!
//! ```text
//! AXIOM_PERF_N=1000 cargo test -p axsign --test axsign_can_perf -- --nocapture
//! ```
//!
//! Artifact: `perf-out/axsign_can_perf_<YYYYMMDD>.json`
//! (override directory with `AXIOM_PERF_OUT`).

use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axkey::open_key_backend;
use axsign::{can, AxsignProxy, MavlinkV2Codec, ProxyDecision};

fn utc_yyyymmdd() -> String {
    // Howard Hinnant civil_from_days; host clocks are sane enough for a
    // filename, and the exact date is also recorded inside the JSON.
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

#[test]
fn axsign_can_sign_verify_perf() {
    let Ok(raw_n) = std::env::var("AXIOM_PERF_N") else {
        eprintln!("skip: set AXIOM_PERF_N (e.g. 1000) to run the CAN perf baseline");
        return;
    };
    let n: u32 = raw_n.parse().expect("AXIOM_PERF_N is an integer");
    assert!(n > 0, "AXIOM_PERF_N must be > 0");

    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1");
    let keys = open_key_backend("softkey", dir.path().join("keys").join("k.json")).expect("keys");
    let mut proxy = AxsignProxy::new(keys, "ev-perf");
    let codec = MavlinkV2Codec;

    let mut sign_ms = 0f64;
    let mut verify_ms = 0f64;
    let mut segment_ms = 0f64;
    let mut ok = 0u32;

    for i in 0..n {
        let t0 = Instant::now();
        let frame = proxy
            .sign_frame(400, &format!("ev-torque-{i}").into_bytes())
            .expect("sign_frame");
        sign_ms += t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let cmd = codec.decode_frame(&frame).expect("decode_frame");
        match proxy.verify_decoded(&cmd).expect("verify_decoded") {
            ProxyDecision::Accept => ok += 1,
            other => panic!("expected Accept, got {other:?}"),
        }
        verify_ms += t1.elapsed().as_secs_f64() * 1000.0;

        // CAN FD segment + in-order reassembly (no socket: host has no vcan).
        let t2 = Instant::now();
        let session = i as u8;
        let segments = can::encode_segments(&frame, session, can::DEFAULT_CAN_ID).expect("segment");
        let mut reassembler = can::SegmentReassembler::new();
        let mut reassembled = None;
        for segment in &segments {
            if let Some(done) = reassembler.push(&segment.data) {
                reassembled = Some(done);
            }
        }
        assert_eq!(reassembled.expect("reassembled"), frame);
        segment_ms += t2.elapsed().as_secs_f64() * 1000.0;
    }

    let report = serde_json::json!({
        "harness": "axsign_can_perf",
        "profile": "axiom-ev",
        "n": n,
        "signed_ok": ok,
        "sign_ms": round(sign_ms),
        "verify_ms": round(verify_ms),
        "segment_ms": round(segment_ms),
        "rate_per_s": round(n as f64 / ((sign_ms + verify_ms + segment_ms) / 1000.0)),
        "scope": "host only; HMAC-free Ed25519 via axsign, no vcan/driver; not target latency",
        "utc_date": utc_yyyymmdd(),
    });
    eprintln!(
        "axsign_can_perf n={n} sign_ms={:.1} verify_ms={:.1} segment_ms={:.1}",
        sign_ms, verify_ms, segment_ms
    );
    write_artifact("axsign_can_perf", &report);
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
