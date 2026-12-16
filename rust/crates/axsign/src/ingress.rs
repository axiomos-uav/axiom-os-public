//! CAN ingress decision core.
//!
//! `run_can_ingress` (binary) and the integration tests drive the same
//! fail-closed path: CAN-ID filter → segment reassembly → MAVLink envelope
//! decode → `AxsignProxy::process_decoded` (verify, nonce window, FC forward,
//! audit). Keeping it here prevents the two copies from drifting.

use axiom_ports::{AuditSink, FcTransport};
use axiom_types::Result;

use crate::can::{parse_canfd_frame, SegmentReassembler, DEFAULT_CAN_ID};
use crate::{AxsignProxy, MavlinkV2Codec, ProxyDecision};

/// Result of feeding one CAN frame to [`CanIngress`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanIngressOutcome {
    /// Not an EV command envelope (malformed frame, non-EV CAN ID, partial
    /// segment, or undecodable payload). Nothing forwarded or audited.
    Ignored,
    /// A complete envelope reached verification.
    Decided {
        msg_id: u32,
        decision: ProxyDecision,
    },
}

/// Stateful CAN ingress: one reassembler per interface.
#[derive(Debug, Default)]
pub struct CanIngress {
    reassembler: SegmentReassembler,
}

impl CanIngress {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one raw `struct canfd_frame` (CAN FD wire form). Malformed frames
    /// are ignored before any audit or forward.
    pub fn push_raw_frame(
        &mut self,
        raw: &[u8],
        proxy: &mut AxsignProxy,
        audit: &mut dyn AuditSink,
        fc: Option<&mut dyn FcTransport>,
        peer: &str,
    ) -> Result<CanIngressOutcome> {
        let Some((can_id, data)) = parse_canfd_frame(raw) else {
            tracing::debug!("malformed CAN FD frame dropped");
            return Ok(CanIngressOutcome::Ignored);
        };
        self.push_can_frame(can_id, data, proxy, audit, fc, peer)
    }

    /// Feed parsed CAN FD data with its CAN ID.
    pub fn push_can_frame(
        &mut self,
        can_id: u32,
        data: &[u8],
        proxy: &mut AxsignProxy,
        audit: &mut dyn AuditSink,
        fc: Option<&mut dyn FcTransport>,
        peer: &str,
    ) -> Result<CanIngressOutcome> {
        if can_id != DEFAULT_CAN_ID {
            tracing::debug!(can_id, "ignoring non-EV CAN frame");
            return Ok(CanIngressOutcome::Ignored);
        }
        let Some(frame) = self.reassembler.push(data) else {
            return Ok(CanIngressOutcome::Ignored);
        };
        let cmd = match MavlinkV2Codec.decode_frame(&frame) {
            Ok(cmd) => cmd,
            Err(e) => {
                tracing::debug!("malformed frame dropped: {e}");
                return Ok(CanIngressOutcome::Ignored);
            }
        };
        let decision = proxy.process_decoded(&cmd, &frame, audit, fc, Some(peer))?;
        Ok(CanIngressOutcome::Decided {
            msg_id: cmd.msg_id,
            decision,
        })
    }
}
