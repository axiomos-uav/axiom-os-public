//! End-to-end EV CAN command authenticity (S-EV Cluster 3/4 + GAP-P2-01 host).
//!
//! Exercises the whole P2 pipeline with production components only:
//! softkey key → `AxsignProxy::sign_frame` (Ed25519) → CAN FD segmentation →
//! `CanIngress` (CAN-ID filter + `SegmentReassembler`) → `MavlinkV2Codec`
//! decode → `process_decoded` (verify + nonce window + FC forward + audit) →
//! `AxldService` Merkle anchor → `export_vehicle_bundle` → `axverify`.
//!
//! Scope note: the test drives [`CanIngress`], the same decision core
//! `run_can_ingress` calls, including its non-EV CAN-ID filter. The SocketCAN
//! recv loop itself is not exercised; `CanFcTransport` wire framing has
//! socketpair coverage in `src/can.rs`, and this host has no `vcan` (see
//! GAP_REGISTER GAP-P2-01).
//!
//! Unsigned/non-envelope traffic is dropped before verification (matching
//! `run_can_ingress`), so it produces no audit event and no forward.

use std::path::{Path, PathBuf};
use std::sync::Once;

use axiom_ports::{AuditSink, EventStore, FcTransport, MavCodec};
use axiom_types::{Event, EventCategory, Result};
use axkey::open_key_backend;
use axld::{AxldConfig, AxldService, JsonlEventStore};
use axsign::{can, AxsignProxy, CanIngress, CanIngressOutcome, MavlinkV2Codec, ProxyDecision};
use tempfile::TempDir;

const PAYLOAD: &[u8] = b"ARM_TORQUE_REQ";

/// `set_var` mutates process-global state; the tests run in parallel, so make
/// the write happen once before any test reads the environment.
static ENV_INIT: Once = Once::new();

/// Collects frames the proxy would forward to the vehicle control unit.
#[derive(Debug, Default)]
struct SpyFc {
    frames: Vec<Vec<u8>>,
}

impl FcTransport for SpyFc {
    fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        self.frames.push(frame.to_vec());
        Ok(())
    }
}

struct Harness {
    proxy: AxsignProxy,
    audit: AxldService,
    key_store: PathBuf,
    events_dir: PathBuf,
    bundle_dir: PathBuf,
    ledger: PathBuf,
    _dir: TempDir,
}

fn harness() -> Harness {
    // Same softkey posture as the other axsign tests; never "0" (prod ban).
    ENV_INIT.call_once(|| std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1"));
    let dir = tempfile::tempdir().expect("tempdir");
    let key_store = dir.path().join("keys").join("keys.json");
    let events_dir = dir.path().join("events");
    let proxy = AxsignProxy::new(
        open_key_backend("softkey", &key_store).expect("key backend"),
        "ev-test-1",
    );
    let cfg = AxldConfig {
        device_id: "ev-test-1".into(),
        events_dir: events_dir.clone(),
        buffer_dir: dir.path().join("buffer"),
        anchors_path: dir.path().join("anchors.jsonl"),
        batch_size: 4,
    };
    let ledger = dir.path().join("ledger.jsonl");
    let audit = AxldService::open_local(cfg, "softkey", &key_store, &ledger).expect("axld");
    Harness {
        proxy,
        audit,
        key_store,
        events_dir,
        bundle_dir: dir.path().join("bundle"),
        ledger,
        _dir: dir,
    }
}

/// Feed segmented CAN FD frames through the production ingress core.
fn feed(
    segments: &[can::CanFdFrame],
    ingress: &mut CanIngress,
    proxy: &mut AxsignProxy,
    audit: &mut dyn AuditSink,
    fc: &mut SpyFc,
    peer: &str,
) -> Result<Vec<Option<ProxyDecision>>> {
    let mut decisions = Vec::with_capacity(segments.len());
    for segment in segments {
        // Reborrow each iteration so one FC handle can forward across
        // multiple completed envelopes.
        let fc_ref: Option<&mut dyn FcTransport> = Some(&mut *fc);
        let outcome =
            ingress.push_can_frame(segment.can_id, &segment.data, proxy, audit, fc_ref, peer)?;
        decisions.push(match outcome {
            CanIngressOutcome::Ignored => None,
            CanIngressOutcome::Decided { decision, .. } => Some(decision),
        });
    }
    Ok(decisions)
}

fn load_events(events_dir: &Path) -> Result<Vec<Event>> {
    JsonlEventStore::open(events_dir)?.load_all()
}

fn assert_not_forwarded(fc: &SpyFc, before: usize, what: &str) {
    assert_eq!(fc.frames.len(), before, "{what} must not be forwarded");
}

#[test]
fn can_signing_rejects_unsigned_and_replay_forwards_signed_and_verifies_bundle() -> Result<()> {
    let mut h = harness();
    let mut fc = SpyFc::default();
    let mut ingress = CanIngress::new();

    // --- 1. Attacker injects a non-envelope "unsigned" CAN frame. ---
    // Valid segmentation header, but the payload is not an Axiom envelope:
    // the ingress drops it before verification (no forward, no audit).
    let unsigned = can::encode_segments(b"UNSIGNED_FRAME", 0, can::DEFAULT_CAN_ID)?;
    let decisions = feed(
        &unsigned,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(decisions, vec![None]);
    assert_not_forwarded(&fc, 0, "unsigned frame");
    assert!(
        load_events(&h.events_dir)?.is_empty(),
        "an undecodable frame is dropped before audit"
    );

    // --- 2. A legitimately signed envelope is accepted and forwarded. ---
    let signed = h.proxy.sign_frame(400, PAYLOAD)?;
    let signed_segments = can::encode_segments(&signed, 7, can::DEFAULT_CAN_ID)?;
    assert!(
        signed_segments.len() > 1,
        "a signed envelope must exercise multi-frame reassembly"
    );
    let decisions = feed(
        &signed_segments,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(decisions.last(), Some(&Some(ProxyDecision::Accept)));
    assert_eq!(
        fc.frames,
        vec![signed.clone()],
        "the reassembled envelope must be forwarded byte-identically"
    );

    // --- 3. Replaying the same signed frame is rejected and not forwarded. ---
    let forwarded = fc.frames.len();
    let decisions = feed(
        &signed_segments,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(
        decisions.last(),
        Some(&Some(ProxyDecision::Reject("replay")))
    );
    assert_not_forwarded(&fc, forwarded, "replayed frame");

    // --- 4. A frame with a tampered signature is rejected and not forwarded. ---
    let mut cmd = MavlinkV2Codec.decode_frame(&h.proxy.sign_frame(400, PAYLOAD)?)?;
    let sig = cmd.sig.as_mut().expect("signed envelope");
    *sig.last_mut().unwrap() ^= 0xFF;
    // Re-encode so the MAVLink CRC is valid and only the signature is bad.
    let tampered = MavlinkV2Codec.encode_wire(&cmd)?;
    let tampered_segments = can::encode_segments(&tampered, 8, can::DEFAULT_CAN_ID)?;
    let forwarded = fc.frames.len();
    let decisions = feed(
        &tampered_segments,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(
        decisions.last(),
        Some(&Some(ProxyDecision::Reject("bad_signature")))
    );
    assert_not_forwarded(&fc, forwarded, "tampered frame");

    // --- 5. Audit recorded accept + both rejects, with reasons and peer. ---
    let events = load_events(&h.events_dir)?;
    let categories: Vec<EventCategory> = events.iter().map(|e| e.category).collect();
    assert_eq!(
        categories,
        vec![
            EventCategory::CmdReceived,
            EventCategory::CmdRejected,
            EventCategory::CmdRejected,
        ]
    );
    assert_eq!(events[1].payload["reason"], serde_json::json!("replay"));
    assert_eq!(
        events[2].payload["reason"],
        serde_json::json!("bad_signature")
    );
    assert_eq!(events[0].payload["peer"], serde_json::json!("can:vcan0"));

    // --- 6. Anchor, export the vehicle bundle, and verify it independently. ---
    h.audit.flush_batch()?.expect("one Merkle anchor");
    h.audit.export_vehicle_bundle(&h.bundle_dir)?;
    let report = axverify::verify_vehicle_bundle(
        &h.bundle_dir.join("events.jsonl"),
        &h.bundle_dir.join("anchors.jsonl"),
        Some(&h.key_store),
        None,
    )?;
    assert!(report.ok, "bundle verification failed: {report:?}");
    assert!(report.coverage_complete);
    assert!(report.signatures_verified);
    assert_eq!(report.events_checked, 3);
    assert_eq!(report.anchors_checked, 1);
    // The exported bundle must not contain forwarded-only artifacts: the
    // forwarded envelopes live in `fc`, while the audit log holds 3 events.
    assert!(h.ledger.exists(), "local ledger anchors the batch");
    Ok(())
}

#[test]
fn can_signing_ignores_non_ev_can_id() -> Result<()> {
    // The CAN-ID filter is a security control: only the EV command ID may
    // reach reassembly, so another ECU's traffic cannot corrupt an envelope.
    let mut h = harness();
    let mut fc = SpyFc::default();
    let mut ingress = CanIngress::new();
    let frame = h.proxy.sign_frame(400, PAYLOAD)?;

    let mut foreign = can::encode_segments(&frame, 4, can::DEFAULT_CAN_ID)?;
    for segment in &mut foreign {
        segment.can_id = can::DEFAULT_CAN_ID + 1;
    }
    let decisions = feed(
        &foreign,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert!(decisions.iter().all(Option::is_none));
    assert_not_forwarded(&fc, 0, "non-EV CAN ID");
    assert!(load_events(&h.events_dir)?.is_empty());

    // Wrong-ID traffic must not poison reassembly for the real command ID.
    let good = can::encode_segments(&frame, 5, can::DEFAULT_CAN_ID)?;
    let decisions = feed(
        &good,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(decisions.last(), Some(&Some(ProxyDecision::Accept)));
    assert_eq!(fc.frames, vec![frame]);
    Ok(())
}

#[test]
fn can_signing_segment_gap_drops_partial_envelope() -> Result<()> {
    // Fail-closed transport behaviour: losing one segment must not deliver a
    // partial/garbled envelope to verification or the FC.
    let mut h = harness();
    let mut fc = SpyFc::default();
    let mut ingress = CanIngress::new();
    let frame = h.proxy.sign_frame(400, PAYLOAD)?;
    let segments = can::encode_segments(&frame, 3, can::DEFAULT_CAN_ID)?;
    assert!(segments.len() > 1);

    let decisions = feed(
        &segments[1..],
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert!(decisions.iter().all(Option::is_none));
    assert_not_forwarded(&fc, 0, "partial envelope");
    assert!(load_events(&h.events_dir)?.is_empty());
    Ok(())
}

#[test]
fn can_signing_verification_fails_without_the_signing_key() -> Result<()> {
    // A different key store must not verify the exported bundle. Assert the
    // report specifically: an IO/parse error would otherwise look like a pass.
    let mut h = harness();
    let mut fc = SpyFc::default();
    let mut ingress = CanIngress::new();
    let frame = h.proxy.sign_frame(400, PAYLOAD)?;
    let segments = can::encode_segments(&frame, 1, can::DEFAULT_CAN_ID)?;
    let decisions = feed(
        &segments,
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        "can:vcan0",
    )?;
    assert_eq!(decisions.last(), Some(&Some(ProxyDecision::Accept)));
    h.audit.flush_batch()?;
    h.audit.export_vehicle_bundle(&h.bundle_dir)?;

    let other = tempfile::tempdir()?;
    let other_store = other.path().join("keys").join("keys.json");
    let _ = open_key_backend("softkey", &other_store)?;
    let report = axverify::verify_vehicle_bundle(
        &h.bundle_dir.join("events.jsonl"),
        &h.bundle_dir.join("anchors.jsonl"),
        Some(&other_store),
        None,
    )
    .expect("foreign-key verification must return a report, not an IO/parse error");
    assert!(!report.ok, "foreign key must not verify: {report:?}");
    assert!(
        report.gaps.iter().any(|g| g.contains("signature invalid")),
        "failure must be a signature gap, not a bundle/parse problem: {report:?}"
    );
    Ok(())
}
