//! Fail-closed command auth — depends on KeyBackend + AuditSink (DIP).

mod audit_limit;
pub mod can;
mod fc;
pub mod ingress;
mod ipc_audit_sink;
mod mavlink_v2;
mod operator;

pub use audit_limit::{
    unix_now_ms, RateLimitedAudit, REJECT_AUDIT_CAPACITY, REJECT_AUDIT_REFILL_PER_S,
};
pub use can::{CanFcTransport, SegmentReassembler};
pub use fc::UdpFcTransport;
pub use ingress::{CanIngress, CanIngressOutcome};
pub use ipc_audit_sink::IpcAuditSink;
pub use mavlink_v2::{JsonMavCodec, MavlinkV2Codec, MAVLINK_STX_V2, MAX_FRAME_BYTES};
pub use operator::{
    load_operator_key_allowlist, parse_operator_key_allowlist, resolve_command_authority,
    validate_operator_key_list, CommandAuthority, OperatorKey, OperatorSigner, MAX_ALLOWLIST_BYTES,
    MAX_OPERATOR_KEYS,
};

/// Build the reject-bounded audit wrapper shared by every axsign ingress.
///
/// Accepted commands are never limited; only `CmdRejected` bursts from
/// unauthenticated peers are bounded (AXIOM-SEC-004: the tcp-json demo
/// ingress shares this bound so lab runs match the deployed ingresses).
pub fn bounded_audit(inner: Box<dyn AuditSink>) -> RateLimitedAudit {
    RateLimitedAudit::new(
        inner,
        REJECT_AUDIT_CAPACITY,
        REJECT_AUDIT_REFILL_PER_S,
        Box::new(unix_now_ms),
    )
}

use axiom_ports::{AuditSink, DecodedCommand, FcTransport, KeyBackend};
use axiom_types::{AxiomError, EventCategory, Result, SignPayload, Timestamp};
use axkey::{SenderNonceStore, SoftKeyBackend, DEFAULT_KEY_ID};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MavCommand {
    pub msg_id: u32,
    pub payload_hex: String,
    #[serde(default)]
    pub nonce: Option<u64>,
    #[serde(default)]
    pub sig_hex: Option<String>,
    #[serde(default)]
    pub ts: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyDecision {
    Accept,
    Reject(&'static str),
}

pub struct AxsignProxy {
    pub device_id: String,
    keys: Box<dyn KeyBackend>,
    operator: Option<OperatorAuthority>,
}

/// Operator-mode command authority: allowlisted public keys plus durable
/// per-sender replay watermarks (the device store only tracks its own ids).
struct OperatorAuthority {
    keys: Vec<OperatorKey>,
    nonces: SenderNonceStore,
}

impl AxsignProxy {
    /// Legacy/lab constructor: commands must be signed by the device identity
    /// key. Production uses [`AxsignProxy::new_with_operator_keys`].
    pub fn new(keys: Box<dyn KeyBackend>, device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            keys,
            operator: None,
        }
    }

    /// Operator-mode constructor (AXIOM-SEC-003): commands are verified against
    /// the provisioned operator allowlist, never against the device key. The
    /// device key stays available for identity/audit signing by axld.
    pub fn new_with_operator_keys(
        keys: Box<dyn KeyBackend>,
        device_id: impl Into<String>,
        operator_keys: Vec<OperatorKey>,
        sender_nonces: SenderNonceStore,
    ) -> Result<Self> {
        validate_operator_key_list(&operator_keys)?;
        Ok(Self {
            device_id: device_id.into(),
            keys,
            operator: Some(OperatorAuthority {
                keys: operator_keys,
                nonces: sender_nonces,
            }),
        })
    }

    pub fn is_operator_mode(&self) -> bool {
        self.operator.is_some()
    }

    /// Durable watermark for an operator sender (operator mode only).
    pub fn sender_watermark(&self, sender: &str) -> Option<u64> {
        self.operator
            .as_ref()
            .map(|authority| authority.nonces.watermark(sender))
    }

    pub fn sign_command(&mut self, msg_id: u32, payload: &[u8]) -> Result<MavCommand> {
        let nonce = self.keys.next_nonce(DEFAULT_KEY_ID)?;
        let ts = Timestamp::now().as_second();
        let sp = SignPayload {
            message: encode_mav_message(msg_id, payload),
            nonce,
            device_id: self.device_id.clone(),
            timestamp_unix: ts,
        };
        let sig = self.keys.sign(DEFAULT_KEY_ID, &sp.encode())?;
        Ok(MavCommand {
            msg_id,
            payload_hex: hex::encode(payload),
            nonce: Some(nonce),
            sig_hex: Some(hex::encode(sig)),
            ts: Some(ts),
        })
    }

    /// Sign a command and return the full binary MAVLink v2 envelope frame.
    pub fn sign_frame(&mut self, msg_id: u32, payload: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.keys.next_nonce(DEFAULT_KEY_ID)?;
        let ts = Timestamp::now().as_second();
        let sp = SignPayload {
            message: encode_mav_message(msg_id, payload),
            nonce,
            device_id: self.device_id.clone(),
            timestamp_unix: ts,
        };
        let sig = self.keys.sign(DEFAULT_KEY_ID, &sp.encode())?;
        MavlinkV2Codec.encode_envelope_frame(msg_id, payload, nonce, ts, &sig)
    }

    pub fn verify_command(&mut self, cmd: &MavCommand) -> Result<ProxyDecision> {
        Ok(self.verify_command_with_sender(cmd)?.0)
    }

    fn verify_command_with_sender(
        &mut self,
        cmd: &MavCommand,
    ) -> Result<(ProxyDecision, Option<String>)> {
        let (Some(nonce), Some(sig_hex), Some(ts)) = (cmd.nonce, cmd.sig_hex.as_ref(), cmd.ts)
        else {
            return Ok((ProxyDecision::Reject("unsigned"), None));
        };
        let payload =
            hex::decode(&cmd.payload_hex).map_err(|e| AxiomError::Crypto(e.to_string()))?;
        let sig = hex::decode(sig_hex).map_err(|e| AxiomError::Crypto(e.to_string()))?;
        self.verify_core(cmd.msg_id, &payload, nonce, &sig, ts)
    }

    /// Verify a command decoded from a binary MAVLink v2 envelope frame.
    pub fn verify_decoded(&mut self, cmd: &DecodedCommand) -> Result<ProxyDecision> {
        Ok(self.verify_decoded_with_sender(cmd)?.0)
    }

    fn verify_decoded_with_sender(
        &mut self,
        cmd: &DecodedCommand,
    ) -> Result<(ProxyDecision, Option<String>)> {
        let (Some(nonce), Some(sig), Some(ts)) = (cmd.nonce, cmd.sig.as_ref(), cmd.ts) else {
            return Ok((ProxyDecision::Reject("unsigned"), None));
        };
        self.verify_core(cmd.msg_id, &cmd.payload, nonce, sig, ts)
    }

    /// Returns the decision plus the attributed sender id (`device_identity` in
    /// lab mode, the matched allowlist id in operator mode; `None` for unsigned
    /// input or a signature that matched no allowlisted key).
    fn verify_core(
        &mut self,
        msg_id: u32,
        payload: &[u8],
        nonce: u64,
        sig: &[u8],
        ts: i64,
    ) -> Result<(ProxyDecision, Option<String>)> {
        let sp = SignPayload {
            message: encode_mav_message(msg_id, payload),
            nonce,
            device_id: self.device_id.clone(),
            timestamp_unix: ts,
        };
        let encoded = sp.encode();
        let Self { keys, operator, .. } = self;
        let Some(authority) = operator.as_mut() else {
            // Lab/legacy device-key authority (explicitly enabled at startup).
            if !keys.verify(DEFAULT_KEY_ID, &encoded, sig)? {
                return Ok((ProxyDecision::Reject("bad_signature"), None));
            }
            let decision = match keys.check_and_advance_nonce(DEFAULT_KEY_ID, nonce) {
                Ok(()) => ProxyDecision::Accept,
                Err(AxiomError::Replay { .. }) => ProxyDecision::Reject("replay"),
                Err(AxiomError::Config(msg)) if msg.starts_with("nonce beyond window") => {
                    ProxyDecision::Reject("nonce_window")
                }
                Err(e) => return Err(e),
            };
            return Ok((decision, Some(DEFAULT_KEY_ID.to_string())));
        };

        // Operator mode: try each allowlisted key. No device-key fallback.
        let mut sender = None;
        for key in &authority.keys {
            if SoftKeyBackend::verify_raw(&key.pubkey, &encoded, sig)? {
                sender = Some(key.id.clone());
                break;
            }
        }
        let Some(sender) = sender else {
            return Ok((ProxyDecision::Reject("bad_signature"), None));
        };
        let decision = match authority.nonces.check_and_advance(&sender, nonce) {
            Ok(()) => ProxyDecision::Accept,
            Err(AxiomError::Replay { .. }) => ProxyDecision::Reject("replay"),
            Err(AxiomError::Config(msg)) if msg.starts_with("nonce beyond window") => {
                ProxyDecision::Reject("nonce_window")
            }
            Err(e) => return Err(e),
        };
        Ok((decision, Some(sender)))
    }

    /// Fail-closed: audit sink errors propagate (never Accept after silent audit failure).
    pub fn process_with_audit(
        &mut self,
        cmd: &MavCommand,
        audit: &mut dyn AuditSink,
    ) -> Result<ProxyDecision> {
        let (decision, sender) = self.verify_command_with_sender(cmd)?;
        match decision {
            ProxyDecision::Accept => {
                audit.append(
                    EventCategory::CmdReceived,
                    serde_json::json!({
                        "msg_id": cmd.msg_id,
                        "nonce": cmd.nonce,
                        "sender": sender,
                    }),
                )?;
            }
            ProxyDecision::Reject(reason) => {
                audit.append(
                    EventCategory::CmdRejected,
                    serde_json::json!({
                        "msg_id": cmd.msg_id,
                        "reason": reason,
                        "sender": sender,
                    }),
                )?;
            }
        }
        Ok(decision)
    }

    /// Binary-envelope path with FC forwarding. Order on Accept: FC write first,
    /// then the audit append; an audit failure after the FC write propagates an
    /// error (never Accept) — documented reconciliation gap in the interface freeze.
    /// `peer` (UDP source address) is recorded in audit payloads when known.
    #[allow(clippy::too_many_arguments)]
    pub fn process_decoded(
        &mut self,
        cmd: &DecodedCommand,
        frame: &[u8],
        audit: &mut dyn AuditSink,
        fc: Option<&mut dyn FcTransport>,
        peer: Option<&str>,
    ) -> Result<ProxyDecision> {
        let (decision, sender) = self.verify_decoded_with_sender(cmd)?;
        match decision {
            ProxyDecision::Accept => {
                if let Some(fc) = fc {
                    if let Err(e) = fc.send_frame(frame) {
                        audit.append(
                            EventCategory::CmdRejected,
                            serde_json::json!({
                                "msg_id": cmd.msg_id,
                                "reason": "fc_unreachable",
                                "error": e.to_string(),
                                "peer": peer,
                                "sender": sender,
                            }),
                        )?;
                        return Ok(ProxyDecision::Reject("fc_unreachable"));
                    }
                }
                audit.append(
                    EventCategory::CmdReceived,
                    serde_json::json!({
                        "msg_id": cmd.msg_id,
                        "nonce": cmd.nonce,
                        "peer": peer,
                        "sender": sender,
                    }),
                )?;
            }
            ProxyDecision::Reject(reason) => {
                audit.append(
                    EventCategory::CmdRejected,
                    serde_json::json!({
                        "msg_id": cmd.msg_id,
                        "reason": reason,
                        "peer": peer,
                        "sender": sender,
                    }),
                )?;
            }
        }
        Ok(decision)
    }
}

pub fn encode_mav_message(msg_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + payload.len());
    m.extend_from_slice(&msg_id.to_le_bytes());
    m.extend_from_slice(payload);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use axld::{AxldConfig, AxldService};
    use tempfile::tempdir;

    fn setup() -> (AxsignProxy, AxldService, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let base = dir.path();
        let keys = axkey::open_key_backend("softkey", base.join("keys").join("keys.json")).unwrap();
        let proxy = AxsignProxy::new(keys, "uav-001");
        let cfg = AxldConfig {
            device_id: "uav-001".into(),
            events_dir: base.join("events"),
            buffer_dir: base.join("buf"),
            anchors_path: base.join("anchors.jsonl"),
            batch_size: 32,
        };
        let audit = AxldService::open_softkey_local(
            cfg,
            base.join("keys").join("keys.json"),
            base.join("ledger.jsonl"),
        )
        .unwrap();
        (proxy, audit, dir)
    }

    #[test]
    fn unsigned_dropped() {
        let (mut proxy, mut audit, _dir) = setup();
        let cmd = MavCommand {
            msg_id: 400,
            payload_hex: hex::encode(b"ARM"),
            nonce: None,
            sig_hex: None,
            ts: None,
        };
        let d = proxy.process_with_audit(&cmd, &mut audit).unwrap();
        assert_eq!(d, ProxyDecision::Reject("unsigned"));
    }

    /// AXIOM-SEC-016: documents current envelope semantics — the nonce
    /// window tolerates gaps (loss) but NOT reordering: a validly signed
    /// older frame arriving after a newer one is rejected as replay.
    #[test]
    fn sec016_reordered_older_frame_rejected_gap_tolerated() {
        let (mut proxy, mut audit, _dir) = setup();
        let first = proxy.sign_command(400, b"ARM").unwrap();
        let second = proxy.sign_command(400, b"ARM").unwrap();
        assert!(second.nonce.unwrap() > first.nonce.unwrap());
        // Gap tolerated: the second (newer) frame is accepted even though
        // the first was never delivered.
        assert_eq!(
            proxy.process_with_audit(&second, &mut audit).unwrap(),
            ProxyDecision::Accept
        );
        // Reordering is not: the older, validly signed frame now fails the
        // monotonic watermark.
        assert_eq!(
            proxy.process_with_audit(&first, &mut audit).unwrap(),
            ProxyDecision::Reject("replay")
        );
    }

    #[test]
    fn signed_accepted_replay_rejected() {
        let (mut proxy, mut audit, _dir) = setup();
        let signed = proxy.sign_command(400, b"ARM").unwrap();
        assert_eq!(
            proxy.process_with_audit(&signed, &mut audit).unwrap(),
            ProxyDecision::Accept
        );
        assert_eq!(
            proxy.process_with_audit(&signed, &mut audit).unwrap(),
            ProxyDecision::Reject("replay")
        );
    }

    #[test]
    fn decoded_unsigned_rejected() {
        let (mut proxy, _audit, _dir) = setup();
        let cmd = DecodedCommand {
            msg_id: 400,
            payload: b"ARM".to_vec(),
            nonce: None,
            sig: None,
            ts: None,
        };
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("unsigned")
        );
    }

    #[test]
    fn decoded_bad_signature_rejected() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let mut cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let last = cmd.sig.as_mut().unwrap().len() - 1;
        cmd.sig.as_mut().unwrap()[last] ^= 0xFF;
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("bad_signature")
        );
    }

    #[test]
    fn decoded_replay_rejected() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(proxy.verify_decoded(&cmd).unwrap(), ProxyDecision::Accept);
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("replay")
        );
    }

    #[test]
    fn sign_frame_decode_verify_accept_roundtrip() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(cmd.msg_id, 400);
        assert_eq!(cmd.payload, b"ARM");
        assert_eq!(proxy.verify_decoded(&cmd).unwrap(), ProxyDecision::Accept);
    }

    struct SpyFc {
        frames: Vec<Vec<u8>>,
        fail: bool,
    }

    impl FcTransport for SpyFc {
        fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
            if self.fail {
                return Err(AxiomError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "fc down",
                )));
            }
            self.frames.push(frame.to_vec());
            Ok(())
        }
    }

    struct RecordingAudit {
        categories: Vec<EventCategory>,
        fail: bool,
    }

    impl AuditSink for RecordingAudit {
        fn append(&mut self, category: EventCategory, _payload: serde_json::Value) -> Result<u64> {
            if self.fail {
                return Err(AxiomError::Io(std::io::Error::other("audit disk full")));
            }
            self.categories.push(category);
            Ok(self.categories.len() as u64)
        }
    }

    #[test]
    fn accept_forwards_frame_then_audits() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut fc = SpyFc {
            frames: Vec::new(),
            fail: false,
        };
        let mut audit = RecordingAudit {
            categories: Vec::new(),
            fail: false,
        };
        let decision = proxy
            .process_decoded(&cmd, &frame, &mut audit, Some(&mut fc), None)
            .unwrap();
        assert_eq!(decision, ProxyDecision::Accept);
        assert_eq!(fc.frames, vec![frame.clone()]);
        assert_eq!(audit.categories, vec![EventCategory::CmdReceived]);
    }

    #[test]
    fn fc_write_error_rejects_not_accepts() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut fc = SpyFc {
            frames: Vec::new(),
            fail: true,
        };
        let mut audit = RecordingAudit {
            categories: Vec::new(),
            fail: false,
        };
        let decision = proxy
            .process_decoded(&cmd, &frame, &mut audit, Some(&mut fc), None)
            .unwrap();
        assert_eq!(decision, ProxyDecision::Reject("fc_unreachable"));
        assert!(fc.frames.is_empty());
        assert_eq!(audit.categories, vec![EventCategory::CmdRejected]);
    }

    #[test]
    fn fc_none_demo_accept() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut audit = RecordingAudit {
            categories: Vec::new(),
            fail: false,
        };
        let decision = proxy
            .process_decoded(&cmd, &frame, &mut audit, None, None)
            .unwrap();
        assert_eq!(decision, ProxyDecision::Accept);
        assert_eq!(audit.categories, vec![EventCategory::CmdReceived]);
    }

    #[test]
    fn audit_error_propagates_after_fc_write() {
        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut fc = SpyFc {
            frames: Vec::new(),
            fail: false,
        };
        let mut audit = RecordingAudit {
            categories: Vec::new(),
            fail: true,
        };
        assert!(proxy
            .process_decoded(&cmd, &frame, &mut audit, Some(&mut fc), None)
            .is_err());
        // Documented reconciliation gap: the frame reached the FC, the caller
        // never saw Accept. Nothing may claim success.
    }

    #[test]
    fn decoded_nonce_beyond_window_rejected() {
        let (mut proxy, _audit, _dir) = setup();
        // Window accepts rx_nonce < nonce <= rx_nonce + 64. Signing 65 commands
        // yields a last frame whose nonce is beyond a fresh (rx_nonce = 0) window.
        let mut last = None;
        for _ in 0..=axkey::DEFAULT_NONCE_WINDOW {
            last = Some(proxy.sign_frame(400, b"ARM").unwrap());
        }
        let cmd = MavlinkV2Codec.decode_frame(&last.unwrap()).unwrap();
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("nonce_window")
        );
    }

    #[test]
    fn peer_recorded_in_reject_audit() {
        struct CaptureAudit {
            payloads: Vec<serde_json::Value>,
        }
        impl AuditSink for CaptureAudit {
            fn append(
                &mut self,
                _category: EventCategory,
                payload: serde_json::Value,
            ) -> Result<u64> {
                self.payloads.push(payload);
                Ok(self.payloads.len() as u64)
            }
        }

        let (mut proxy, _audit, _dir) = setup();
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        // Tamper the signature so the command is rejected and attributed.
        let mut cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let last = cmd.sig.as_mut().unwrap().len() - 1;
        cmd.sig.as_mut().unwrap()[last] ^= 0xFF;

        let mut audit = CaptureAudit {
            payloads: Vec::new(),
        };
        proxy
            .process_decoded(&cmd, &frame, &mut audit, None, Some("192.168.7.42:51234"))
            .unwrap();
        assert_eq!(
            audit.payloads[0]["peer"], "192.168.7.42:51234",
            "reject payload must carry the UDP peer for IR attribution"
        );
        assert_eq!(audit.payloads[0]["reason"], "bad_signature");
    }

    #[test]
    fn udp_fc_transport_delivers_frame() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = rx.local_addr().unwrap();
        let mut fc = UdpFcTransport::connect(&addr.to_string()).unwrap();
        let frame = vec![0xFD, 1, 2, 3];
        fc.send_frame(&frame).unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &frame[..]);
    }

    // --- AXIOM-SEC-003: operator command authority ---

    fn operator_signer(seed: u8) -> OperatorSigner {
        OperatorSigner::from_seed_hex(&hex::encode([seed; 32])).unwrap()
    }

    fn operator_proxy(dir: &std::path::Path, signers: &[OperatorSigner]) -> AxsignProxy {
        let keys = axkey::open_key_backend("softkey", dir.join("keys").join("keys.json")).unwrap();
        let allowlist: Vec<OperatorKey> = signers
            .iter()
            .enumerate()
            .map(|(i, signer)| signer.operator_key(format!("gs-{}", i + 1)).unwrap())
            .collect();
        let nonces =
            axkey::SenderNonceStore::open_or_create(dir.join("state").join("sender_nonces.json"))
                .unwrap();
        AxsignProxy::new_with_operator_keys(keys, "uav-001", allowlist, nonces).unwrap()
    }

    fn device_signed_decoded(dir: &std::path::Path, nonce: u64, ts: i64) -> DecodedCommand {
        let mut keys =
            axkey::open_key_backend("softkey", dir.join("keys").join("keys.json")).unwrap();
        let sp = SignPayload {
            message: encode_mav_message(400, b"ARM"),
            nonce,
            device_id: "uav-001".into(),
            timestamp_unix: ts,
        };
        let sig = keys.sign(DEFAULT_KEY_ID, &sp.encode()).unwrap();
        let frame = MavlinkV2Codec
            .encode_envelope_frame(400, b"ARM", nonce, ts, &sig)
            .unwrap();
        MavlinkV2Codec.decode_frame(&frame).unwrap()
    }

    #[test]
    fn sec003_operator_signed_accepted_device_key_rejected() {
        let dir = tempdir().unwrap();
        let operator = operator_signer(7);
        let mut proxy = operator_proxy(dir.path(), std::slice::from_ref(&operator));
        let ts = 1_700_000_000;

        let frame = operator.sign_frame("uav-001", 400, b"ARM", 1, ts).unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(proxy.verify_decoded(&cmd).unwrap(), ProxyDecision::Accept);
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("replay"),
            "the operator nonce watermark must advance"
        );

        // The device identity key is no longer a command authority.
        let device_cmd = device_signed_decoded(dir.path(), 9, ts);
        assert_eq!(
            proxy.verify_decoded(&device_cmd).unwrap(),
            ProxyDecision::Reject("bad_signature"),
            "device-key-signed commands must be rejected in operator mode"
        );

        // An unlisted operator key is also rejected.
        let unknown = operator_signer(8);
        let frame = unknown.sign_frame("uav-001", 400, b"ARM", 2, ts).unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(
            proxy.verify_decoded(&cmd).unwrap(),
            ProxyDecision::Reject("bad_signature")
        );
    }

    #[test]
    fn sec003_per_sender_nonce_independent_and_survives_reopen() {
        let dir = tempdir().unwrap();
        let a = operator_signer(1);
        let b = operator_signer(2);
        let ts = 1_700_000_000;

        {
            let mut proxy = operator_proxy(dir.path(), &[a.clone(), b.clone()]);
            let frame_a = a.sign_frame("uav-001", 400, b"ARM", 5, ts).unwrap();
            let cmd_a = MavlinkV2Codec.decode_frame(&frame_a).unwrap();
            assert_eq!(proxy.verify_decoded(&cmd_a).unwrap(), ProxyDecision::Accept);
            assert_eq!(
                proxy.verify_decoded(&cmd_a).unwrap(),
                ProxyDecision::Reject("replay")
            );

            // B is unaffected by A's watermark and may start lower.
            let frame_b = b.sign_frame("uav-001", 400, b"ARM", 3, ts).unwrap();
            let cmd_b = MavlinkV2Codec.decode_frame(&frame_b).unwrap();
            assert_eq!(proxy.verify_decoded(&cmd_b).unwrap(), ProxyDecision::Accept);
            assert_eq!(proxy.sender_watermark("gs-1"), Some(5));
            assert_eq!(proxy.sender_watermark("gs-2"), Some(3));
        }

        // Restart: watermarks are reloaded from the durable store.
        let mut proxy = operator_proxy(dir.path(), &[a.clone(), b.clone()]);
        assert_eq!(proxy.sender_watermark("gs-1"), Some(5));
        let replay = a.sign_frame("uav-001", 400, b"ARM", 5, ts).unwrap();
        let replay = MavlinkV2Codec.decode_frame(&replay).unwrap();
        assert_eq!(
            proxy.verify_decoded(&replay).unwrap(),
            ProxyDecision::Reject("replay"),
            "replay after restart must stay rejected"
        );
        let next = a.sign_frame("uav-001", 400, b"ARM", 6, ts).unwrap();
        let next = MavlinkV2Codec.decode_frame(&next).unwrap();
        assert_eq!(proxy.verify_decoded(&next).unwrap(), ProxyDecision::Accept);
    }

    #[test]
    fn sec003_audit_records_the_sender() {
        struct CaptureAudit {
            payloads: Vec<serde_json::Value>,
        }
        impl AuditSink for CaptureAudit {
            fn append(
                &mut self,
                _category: EventCategory,
                payload: serde_json::Value,
            ) -> Result<u64> {
                self.payloads.push(payload);
                Ok(self.payloads.len() as u64)
            }
        }

        let dir = tempdir().unwrap();
        let operator = operator_signer(4);
        let mut proxy = operator_proxy(dir.path(), std::slice::from_ref(&operator));
        let ts = 1_700_000_000;
        let frame = operator.sign_frame("uav-001", 400, b"ARM", 1, ts).unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut audit = CaptureAudit {
            payloads: Vec::new(),
        };
        assert_eq!(
            proxy
                .process_decoded(&cmd, &frame, &mut audit, None, Some("10.0.0.9:5000"))
                .unwrap(),
            ProxyDecision::Accept
        );
        assert_eq!(audit.payloads[0]["sender"], "gs-1");
        assert_eq!(audit.payloads[0]["peer"], "10.0.0.9:5000");

        let unknown = operator_signer(5);
        let frame = unknown.sign_frame("uav-001", 400, b"ARM", 1, ts).unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(
            proxy
                .process_decoded(&cmd, &frame, &mut audit, None, None)
                .unwrap(),
            ProxyDecision::Reject("bad_signature")
        );
        assert_eq!(audit.payloads[1]["reason"], "bad_signature");
        assert!(
            audit.payloads[1]["sender"].is_null(),
            "an unmatched signature has no attributable sender"
        );
    }

    #[test]
    fn sec003_operator_mode_requires_a_nonempty_allowlist() {
        let dir = tempdir().unwrap();
        let keys =
            axkey::open_key_backend("softkey", dir.path().join("keys").join("keys.json")).unwrap();
        let nonces = axkey::SenderNonceStore::open_or_create(
            dir.path().join("state").join("sender_nonces.json"),
        )
        .unwrap();
        assert!(AxsignProxy::new_with_operator_keys(keys, "uav-001", vec![], nonces).is_err());
    }

    #[test]
    fn sec003_lab_mode_records_the_device_identity_sender() {
        use axiom_ports::EventStore;
        let (mut proxy, mut audit, dir) = setup();
        let signed = proxy.sign_command(400, b"ARM").unwrap();
        assert_eq!(
            proxy.process_with_audit(&signed, &mut audit).unwrap(),
            ProxyDecision::Accept
        );
        let events = axld::JsonlEventStore::open(dir.path().join("events"))
            .unwrap()
            .load_all()
            .unwrap();
        assert_eq!(
            events.last().unwrap().payload["sender"],
            serde_json::json!(DEFAULT_KEY_ID),
            "lab mode attributes the device identity key"
        );
    }

    // --- AXIOM-SEC-004: every ingress shares the reject-audit bound ---

    #[test]
    fn sec004_demo_ingress_audit_is_reject_bounded() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        struct CountingAudit {
            count: Arc<AtomicU64>,
        }
        impl AuditSink for CountingAudit {
            fn append(
                &mut self,
                _category: EventCategory,
                _payload: serde_json::Value,
            ) -> Result<u64> {
                Ok(self.count.fetch_add(1, Ordering::SeqCst) + 1)
            }
        }

        let count = Arc::new(AtomicU64::new(0));
        let mut audit = bounded_audit(Box::new(CountingAudit {
            count: count.clone(),
        }));
        // A burst well beyond the bucket must be suppressed (10/s refill cannot
        // admit 60 rejects in a tight loop).
        for _ in 0..(REJECT_AUDIT_CAPACITY + 50) {
            audit
                .append(EventCategory::CmdRejected, serde_json::json!({}))
                .unwrap();
        }
        assert!(
            audit.dropped() >= 25,
            "the demo ingress audit must bound reject bursts; dropped={}",
            audit.dropped()
        );
        assert!(
            count.load(Ordering::SeqCst) <= REJECT_AUDIT_CAPACITY as u64 + 5,
            "too many rejects reached the sink"
        );

        // Accepted commands are never limited.
        let before = count.load(Ordering::SeqCst);
        let accepted = REJECT_AUDIT_CAPACITY as u64 * 3;
        for _ in 0..accepted {
            audit
                .append(
                    EventCategory::CmdReceived,
                    serde_json::json!({"msg_id": 400}),
                )
                .unwrap();
        }
        assert_eq!(
            count.load(Ordering::SeqCst) - before,
            accepted,
            "accepted commands must never be rate-limited"
        );
    }
}
