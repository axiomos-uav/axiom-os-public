//! Host perf smoke: sign + verify N commands (JSON and MAVLink v2 envelope
//! paths). Not a formal benchmark.
use std::env;
use std::time::Instant;

use axkey::open_key_backend;
use axsign::{AxsignProxy, MavlinkV2Codec};

fn main() {
    let n: u32 = env::var("AXIOM_PERF_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000);
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1");
    let keys = open_key_backend("softkey", dir.path().join("keys").join("k.json")).expect("keys");
    let mut proxy = AxsignProxy::new(keys, "perf-dev");

    let t0 = Instant::now();
    for i in 0..n {
        let cmd = proxy
            .sign_command(1, &format!("arm-{i}").into_bytes())
            .expect("sign");
        let d = proxy.verify_command(&cmd).expect("verify");
        assert!(matches!(d, axsign::ProxyDecision::Accept));
    }
    let elapsed = t0.elapsed();
    let rate = (n as f64) / elapsed.as_secs_f64().max(1e-9);
    println!(
        "axsign_sign_verify n={n} elapsed_ms={:.3} rate_per_s={:.1}",
        elapsed.as_secs_f64() * 1000.0,
        rate
    );

    // Binary envelope path: full sign → frame → decode → verify cycle.
    // Same persist-per-op semantics as the JSON path (nonce store fsyncs).
    let t1 = Instant::now();
    for i in 0..n {
        let frame = proxy
            .sign_frame(400, &format!("arm-{i}").into_bytes())
            .expect("sign_frame");
        let cmd = MavlinkV2Codec.decode_frame(&frame).expect("decode_frame");
        let d = proxy.verify_decoded(&cmd).expect("verify_decoded");
        assert!(matches!(d, axsign::ProxyDecision::Accept));
    }
    let elapsed = t1.elapsed();
    let rate = (n as f64) / elapsed.as_secs_f64().max(1e-9);
    println!(
        "axsign_frame_sign_verify n={n} elapsed_ms={:.3} rate_per_s={:.1}",
        elapsed.as_secs_f64() * 1000.0,
        rate
    );

    // Codec-only cost (framing + CRC, no crypto, no store writes) — bounds the
    // per-datagram CPU floor for the mavlink-udp ingress.
    let payload = vec![0xA5u8; 64];
    let sig = [0x42u8; 64];
    let codec = MavlinkV2Codec;
    let t2 = Instant::now();
    for _ in 0..(n.max(10_000)) {
        let frame = codec
            .encode_envelope_frame(400, &payload, 1, 1, &sig)
            .expect("encode");
        let cmd = codec.decode_frame(&frame).expect("decode");
        assert_eq!(cmd.payload, payload);
    }
    let m = n.max(10_000);
    let elapsed = t2.elapsed();
    let rate = (m as f64) / elapsed.as_secs_f64().max(1e-9);
    println!(
        "mavlink_frame_codec_only n={m} elapsed_ms={:.3} rate_per_s={:.1}",
        elapsed.as_secs_f64() * 1000.0,
        rate
    );
}
