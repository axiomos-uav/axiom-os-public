//! Audit sink that appends through the axld IPC socket.
//!
//! axsign must never open the audit store directly: axld is the single writer
//! of events and anchors. A failed append is fatal for the command path — the
//! caller propagates the error and never returns Accept after a silent audit
//! failure (fail closed).

use std::path::{Path, PathBuf};

use axiom_ipc::{request, AxldRequest, AxldResponse, AXLD_SOCKET};
use axiom_ports::AuditSink;
use axiom_types::{AxiomError, EventCategory, Result};

#[derive(Debug, Clone)]
pub struct IpcAuditSink {
    socket: PathBuf,
}

impl IpcAuditSink {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn with_default_socket() -> Self {
        Self::new(AXLD_SOCKET)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket
    }
}

impl AuditSink for IpcAuditSink {
    fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
        let category = serde_json::to_value(category)
            .map_err(|e| AxiomError::Other(e.to_string()))?
            .as_str()
            .ok_or_else(|| {
                AxiomError::Other("event category did not serialize to a string".into())
            })?
            .to_string();
        let response: AxldResponse =
            request(&self.socket, &AxldRequest::Append { category, payload }).map_err(|e| {
                AxiomError::Ipc(format!(
                    "audit append via axld ({}) failed: {e}",
                    self.socket.display()
                ))
            })?;
        match response {
            AxldResponse::Ok { seq: Some(seq), .. } => Ok(seq),
            AxldResponse::Ok { .. } => {
                Err(AxiomError::Ipc("axld returned no event sequence".into()))
            }
            AxldResponse::Err { message } => Err(AxiomError::Ipc(message)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use tempfile::tempdir;

    fn fake_axld(socket: &Path, response: AxldResponse) -> std::thread::JoinHandle<AxldRequest> {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let req: AxldRequest = axiom_ipc::read_msg(&mut stream).unwrap();
            axiom_ipc::write_msg(&mut stream, &response).unwrap();
            req
        })
    }

    #[test]
    fn append_sends_category_and_payload_over_ipc() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("axld.sock");
        let server = fake_axld(
            &socket,
            AxldResponse::Ok {
                seq: Some(42),
                event_count: None,
                last_root_hex: None,
                export_path: None,
            },
        );

        let mut sink = IpcAuditSink::new(&socket);
        let seq = sink
            .append(
                EventCategory::CmdReceived,
                serde_json::json!({"msg_id": 400, "nonce": 7}),
            )
            .unwrap();
        assert_eq!(seq, 42);

        match server.join().unwrap() {
            AxldRequest::Append { category, payload } => {
                assert_eq!(category, "cmd_received");
                assert_eq!(payload["msg_id"], 400);
                assert_eq!(payload["nonce"], 7);
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn append_errors_when_axld_is_unreachable() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("missing.sock");
        let mut sink = IpcAuditSink::new(&socket);
        let err = sink
            .append(
                EventCategory::CmdRejected,
                serde_json::json!({"reason": "x"}),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("axld"),
            "error must name the failed audit path: {err}"
        );
    }

    #[test]
    fn append_errors_when_axld_returns_err() {
        let dir = tempdir().unwrap();
        let socket = dir.path().join("axld.sock");
        let server = fake_axld(
            &socket,
            AxldResponse::Err {
                message: "disk full".into(),
            },
        );
        let mut sink = IpcAuditSink::new(&socket);
        assert!(sink
            .append(EventCategory::CmdReceived, serde_json::json!({}))
            .is_err());
        assert!(server.join().is_ok());
    }

    #[test]
    fn rejected_command_is_sent_as_cmd_rejected() {
        use crate::{AxsignProxy, MavCommand, ProxyDecision};

        let dir = tempdir().unwrap();
        let socket = dir.path().join("axld.sock");
        let server = fake_axld(
            &socket,
            AxldResponse::Ok {
                seq: Some(1),
                event_count: None,
                last_root_hex: None,
                export_path: None,
            },
        );
        let keys =
            axkey::open_key_backend("softkey", dir.path().join("keys").join("keys.json")).unwrap();
        let mut proxy = AxsignProxy::new(keys, "uav-001");
        let mut sink = IpcAuditSink::new(&socket);
        let unsigned = MavCommand {
            msg_id: 400,
            payload_hex: hex::encode(b"ARM"),
            nonce: None,
            sig_hex: None,
            ts: None,
        };
        assert_eq!(
            proxy.process_with_audit(&unsigned, &mut sink).unwrap(),
            ProxyDecision::Reject("unsigned")
        );
        match server.join().unwrap() {
            AxldRequest::Append { category, .. } => assert_eq!(category, "cmd_rejected"),
            other => panic!("unexpected request: {other:?}"),
        }
    }

    #[test]
    fn process_decoded_never_accepts_when_audit_is_unreachable() {
        use crate::{AxsignProxy, MavlinkV2Codec};

        let dir = tempdir().unwrap();
        let keys =
            axkey::open_key_backend("softkey", dir.path().join("keys").join("keys.json")).unwrap();
        let mut proxy = AxsignProxy::new(keys, "uav-001");
        let frame = proxy.sign_frame(400, b"ARM").unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        let mut sink = IpcAuditSink::new(dir.path().join("missing.sock"));
        assert!(
            proxy
                .process_decoded(&cmd, &frame, &mut sink, None, None)
                .is_err(),
            "an audit failure must propagate, never degrade to Accept"
        );
    }
}
