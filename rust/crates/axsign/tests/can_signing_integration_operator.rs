//! Operator-authority variant of `can_signing_integration` (AXIOM-SEC-003).
//!
//! The existing test exercises the device-key lab mode and stays unchanged.
//! Here the command authority is a provisioned operator allowlist: the ground
//! station signs with its own Ed25519 key, the device key is only used for
//! audit/identity, and the replay watermark is per sender and durable.
//!
//! Host/sim only: softkey device identity, no metal claim.

use std::path::{Path, PathBuf};
use std::sync::Once;

use axiom_ports::{AuditSink, EventStore, FcTransport};
use axiom_types::{Event, EventCategory, Result, SignPayload};
use axkey::{open_key_backend, SenderNonceStore, DEFAULT_KEY_ID};
use axld::{AxldConfig, AxldService, JsonlEventStore};
use axsign::{
    can, encode_mav_message, AxsignProxy, CanIngress, CanIngressOutcome, MavlinkV2Codec,
    OperatorKey, OperatorSigner, ProxyDecision,
};
use tempfile::TempDir;

const PAYLOAD: &[u8] = b"ARM_TORQUE_REQ";
const DEVICE_ID: &str = "ev-operator-1";
const TS: i64 = 1_700_000_000;

static ENV_INIT: Once = Once::new();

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
    operator: OperatorSigner,
    _dir: TempDir,
}

fn operator(seed: u8) -> OperatorSigner {
    OperatorSigner::from_seed_hex(&hex::encode([seed; 32])).unwrap()
}

fn harness(operator: OperatorSigner) -> Harness {
    ENV_INIT.call_once(|| std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1"));
    let dir = tempfile::tempdir().expect("tempdir");
    let key_store = dir.path().join("keys").join("keys.json");
    let keys = open_key_backend("softkey", &key_store).expect("device key backend");
    let allowlist: Vec<OperatorKey> = vec![operator.operator_key("ground-station-1").unwrap()];
    let nonces =
        SenderNonceStore::open_or_create(dir.path().join("state").join("sender_nonces.json"))
            .expect("sender nonce store");
    let proxy = AxsignProxy::new_with_operator_keys(keys, DEVICE_ID, allowlist, nonces)
        .expect("operator proxy");
    let events_dir = dir.path().join("events");
    let cfg = AxldConfig {
        device_id: DEVICE_ID.into(),
        events_dir: events_dir.clone(),
        buffer_dir: dir.path().join("buffer"),
        anchors_path: dir.path().join("anchors.jsonl"),
        batch_size: 4,
    };
    let audit =
        AxldService::open_local(cfg, "softkey", &key_store, dir.path().join("ledger.jsonl"))
            .expect("axld");
    Harness {
        proxy,
        audit,
        key_store,
        events_dir,
        bundle_dir: dir.path().join("bundle"),
        operator,
        _dir: dir,
    }
}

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

fn push_frame(
    ingress: &mut CanIngress,
    proxy: &mut AxsignProxy,
    audit: &mut dyn AuditSink,
    fc: &mut SpyFc,
    frame: &[u8],
    seq: u8,
) -> Result<Vec<Option<ProxyDecision>>> {
    let segments = can::encode_segments(frame, seq, can::DEFAULT_CAN_ID)?;
    feed(&segments, ingress, proxy, audit, fc, "can:vcan0")
}

fn load_events(events_dir: &Path) -> Result<Vec<Event>> {
    JsonlEventStore::open(events_dir)?.load_all()
}

/// A command signed with the device identity key must no longer be accepted.
fn device_signed_frame(key_store: &Path, nonce: u64) -> Result<Vec<u8>> {
    let mut keys = open_key_backend("softkey", key_store)?;
    let sp = SignPayload {
        message: encode_mav_message(400, PAYLOAD),
        nonce,
        device_id: DEVICE_ID.into(),
        timestamp_unix: TS,
    };
    let sig = keys.sign(DEFAULT_KEY_ID, &sp.encode())?;
    MavlinkV2Codec.encode_envelope_frame(400, PAYLOAD, nonce, TS, &sig)
}

#[test]
fn operator_authority_accepts_operator_rejects_device_key_and_replay() -> Result<()> {
    let mut h = harness(operator(11));
    let mut fc = SpyFc::default();
    let mut ingress = CanIngress::new();

    // 1. Operator-signed command: accepted, forwarded, attributed.
    let frame = h.operator.sign_frame(DEVICE_ID, 400, PAYLOAD, 1, TS)?;
    let decisions = push_frame(&mut ingress, &mut h.proxy, &mut h.audit, &mut fc, &frame, 1)?;
    assert_eq!(decisions.last(), Some(&Some(ProxyDecision::Accept)));
    assert_eq!(fc.frames, vec![frame.clone()]);

    // 2. Replay of the same operator nonce: rejected, not forwarded.
    let decisions = push_frame(&mut ingress, &mut h.proxy, &mut h.audit, &mut fc, &frame, 2)?;
    assert_eq!(
        decisions.last(),
        Some(&Some(ProxyDecision::Reject("replay")))
    );
    assert_eq!(fc.frames.len(), 1);

    // 3. Device-key-signed command: rejected in operator mode.
    let device = device_signed_frame(&h.key_store, 20)?;
    let decisions = push_frame(
        &mut ingress,
        &mut h.proxy,
        &mut h.audit,
        &mut fc,
        &device,
        3,
    )?;
    assert_eq!(
        decisions.last(),
        Some(&Some(ProxyDecision::Reject("bad_signature")))
    );
    assert_eq!(fc.frames.len(), 1);

    // 4. Unknown operator key: rejected.
    let unknown = operator(12);
    let frame = unknown.sign_frame(DEVICE_ID, 400, PAYLOAD, 1, TS)?;
    let decisions = push_frame(&mut ingress, &mut h.proxy, &mut h.audit, &mut fc, &frame, 4)?;
    assert_eq!(
        decisions.last(),
        Some(&Some(ProxyDecision::Reject("bad_signature")))
    );
    assert_eq!(fc.frames.len(), 1);

    // 5. Audit records the operator sender, and the device key never appears as
    //    a command sender.
    let events = load_events(&h.events_dir)?;
    let categories: Vec<EventCategory> = events.iter().map(|e| e.category).collect();
    assert_eq!(
        categories,
        vec![
            EventCategory::CmdReceived,
            EventCategory::CmdRejected,
            EventCategory::CmdRejected,
            EventCategory::CmdRejected,
        ]
    );
    assert_eq!(events[0].payload["sender"], "ground-station-1");
    assert_eq!(events[1].payload["reason"], "replay");
    assert_eq!(events[1].payload["sender"], "ground-station-1");
    assert_eq!(events[2].payload["reason"], "bad_signature");
    assert!(events[2].payload["sender"].is_null());
    assert!(events[3].payload["sender"].is_null());
    assert!(
        events
            .iter()
            .all(|e| e.payload["sender"] != serde_json::json!(DEFAULT_KEY_ID)),
        "the device identity key must not be a command sender in operator mode"
    );

    // 6. The audit chain still anchors and verifies independently.
    // The fourth event filled the batch (anchored on append); flush is a
    // no-op here but keeps the test valid for other batch sizes.
    let _ = h.audit.flush_batch()?;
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
    assert_eq!(report.events_checked, 4);
    Ok(())
}
