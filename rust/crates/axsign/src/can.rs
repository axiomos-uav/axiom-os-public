//! SocketCAN (CAN FD) transport for the EV profile (S-EV Cluster 3).
//!
//! A signed Axiom envelope is up to `MAX_FRAME_BYTES` (280 B; 86 B of
//! envelope overhead alone), while one classical CAN frame carries 8 B and
//! one CAN FD frame 64 B. `CanFcTransport` therefore *segments* an envelope
//! across CAN FD frames and the ingress path *reassembles* it:
//!
//! ```text
//! data[0] = session  data[1] = seq (0-based)  data[2] = total segments
//! data[3..] = up to 61 payload bytes
//! ```
//!
//! CAN preserves per-ID frame order on one bus, so reassembly is strictly
//! in-order: a gap, a new session, or an over-long assembly discards the
//! partial envelope (fail-closed — nothing reaches `axsign` verification
//! until a whole envelope is reassembled). Segmentation changes the wire
//! framing only; the reassembled bytes are the unchanged MAVLink v2 Axiom
//! envelope verified by [`crate::AxsignProxy`].
//!
//! Link layer note: bitrate is validated and recorded but not applied here.
//! Bringing a physical CAN link up (`ip link set can0 type can bitrate
//! 500000`) is bench provisioning; on `vcan` there is no bitrate. Claiming
//! to set it without netlink machinery would be dishonest — see the profile
//! spec's open bench decisions.

use std::ffi::CString;
use std::os::unix::io::FromRawFd;

use axiom_ports::FcTransport;
use axiom_types::{AxiomError, Result};
use socket2::Socket;

use crate::mavlink_v2::MAX_FRAME_BYTES;

/// Placeholder EV command CAN ID (partner-frozen before bench use).
pub const DEFAULT_CAN_ID: u32 = 0x321;

/// Topology guard (AXIOM-SEC-015): the CAN ingress and egress interfaces
/// must differ. On a single interface the egress socket's own frames can be
/// received by the ingress socket (CAN_RAW loopback), letting forwarded
/// envelopes re-enter verification.
pub fn validate_can_topology(ingress: &str, egress: Option<&str>) -> Result<()> {
    if let Some(egress) = egress {
        if ingress == egress {
            return Err(AxiomError::Config(format!(
                "CAN ingress and egress interfaces must differ (both {ingress:?});                  on one interface forwarded frames loop back into the ingress"
            )));
        }
    }
    Ok(())
}
/// CAN FD maximum data length.
pub const CAN_FD_MAX_DATA: usize = 64;
/// Segmentation header: [session, seq, total].
pub const SEG_HEADER_LEN: usize = 3;
/// Payload carried by one segment frame.
pub const SEG_PAYLOAD_MAX: usize = CAN_FD_MAX_DATA - SEG_HEADER_LEN;
/// `struct canfd_frame` on the wire: 8 B header + 64 B data.
const CANFD_FRAME_LEN: usize = 72;

/// One CAN FD frame produced by [`encode_segments`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanFdFrame {
    pub can_id: u32,
    pub data: Vec<u8>,
}

/// Split `frame` into CAN FD segment frames for `session`. Pure — testable
/// without a CAN interface. Rejects empty and oversized frames.
pub fn encode_segments(frame: &[u8], session: u8, can_id: u32) -> Result<Vec<CanFdFrame>> {
    if frame.is_empty() {
        return Err(AxiomError::Other("frame is empty".into()));
    }
    if frame.len() > MAX_FRAME_BYTES {
        return Err(AxiomError::Other("frame exceeds maximum size".into()));
    }
    let total = frame.len().div_ceil(SEG_PAYLOAD_MAX);
    let mut out = Vec::with_capacity(total);
    for (seq, chunk) in frame.chunks(SEG_PAYLOAD_MAX).enumerate() {
        let mut data = Vec::with_capacity(SEG_HEADER_LEN + chunk.len());
        data.push(session);
        data.push(u8::try_from(seq).map_err(|_| AxiomError::Other("too many segments".into()))?);
        data.push(u8::try_from(total).map_err(|_| AxiomError::Other("too many segments".into()))?);
        data.extend_from_slice(chunk);
        out.push(CanFdFrame { can_id, data });
    }
    Ok(out)
}

/// In-order segment reassembler for the CAN ingress path. See module docs.
#[derive(Debug, Default)]
pub struct SegmentReassembler {
    session: Option<u8>,
    total: u8,
    next_seq: u8,
    buf: Vec<u8>,
}

impl SegmentReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one received CAN frame's data. Returns the complete reassembled
    /// envelope when the final expected segment arrives.
    pub fn push(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let (session, seq, total, chunk) = if data.len() >= SEG_HEADER_LEN {
            (data[0], data[1], data[2], &data[SEG_HEADER_LEN..])
        } else {
            return None;
        };
        if total == 0 || seq >= total {
            self.reset();
            return None;
        }
        if self.session != Some(session) || total != self.total {
            // New session (or inconsistent total): discard any partial.
            self.session = Some(session);
            self.total = total;
            self.next_seq = 0;
            self.buf.clear();
        }
        if seq != self.next_seq {
            // Gap (or duplicate): in-order protocol discards the partial.
            self.reset();
            return None;
        }
        if self.buf.len() + chunk.len() > MAX_FRAME_BYTES {
            self.reset();
            return None;
        }
        self.buf.extend_from_slice(chunk);
        self.next_seq += 1;
        if self.next_seq == self.total {
            let done = std::mem::take(&mut self.buf);
            self.reset();
            Some(done)
        } else {
            None
        }
    }

    fn reset(&mut self) {
        self.session = None;
        self.total = 0;
        self.next_seq = 0;
        self.buf.clear();
    }
}

/// Serialize one CAN FD frame to `struct canfd_frame` bytes (72 B).
fn canfd_frame_bytes(can_id: u32, data: &[u8]) -> [u8; CANFD_FRAME_LEN] {
    debug_assert!(data.len() <= CAN_FD_MAX_DATA);
    let mut raw = [0u8; CANFD_FRAME_LEN];
    raw[0..4].copy_from_slice(&can_id.to_le_bytes());
    raw[4] = data.len() as u8;
    raw[8..8 + data.len()].copy_from_slice(data);
    raw
}

/// Parse `struct canfd_frame` bytes into `(can_id, data)`.
pub fn parse_canfd_frame(raw: &[u8]) -> Option<(u32, &[u8])> {
    if raw.len() < 8 {
        return None;
    }
    let can_id = u32::from_le_bytes(raw[0..4].try_into().ok()?);
    let len = usize::from(raw[4]);
    if len > CAN_FD_MAX_DATA || raw.len() < 8 + len {
        return None;
    }
    Some((can_id, &raw[8..8 + len]))
}

fn if_nametoindex(interface: &str) -> Result<i32> {
    let cname = CString::new(interface)
        .map_err(|_| AxiomError::Config("CAN interface name contains NUL".into()))?;
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(AxiomError::Config(format!(
            "unknown CAN interface: {interface}"
        )));
    }
    Ok(index as i32)
}

fn sockaddr_can(ifindex: i32) -> libc::sockaddr_can {
    let mut addr: libc::sockaddr_can = unsafe { std::mem::zeroed() };
    addr.can_family = libc::AF_CAN as libc::sa_family_t;
    addr.can_ifindex = ifindex;
    addr
}

/// Receive one `struct canfd_frame` (72 B) into `buf`; returns byte count.
pub fn recv_canfd_frame(
    socket: &Socket,
    buf: &mut [u8; CANFD_FRAME_LEN],
) -> std::io::Result<usize> {
    // SAFETY: socket2 0.5 recv takes MaybeUninit; the kernel initializes
    // exactly the `n` bytes it reports, and buf outlives the call.
    let uninit = unsafe {
        std::slice::from_raw_parts_mut(
            buf.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
            buf.len(),
        )
    };
    socket.recv(uninit)
}

/// Open a CAN_RAW socket bound to `interface` with CAN FD frames enabled.
///
/// socket2 0.5 has no `Domain::CAN`/`Type::RAW` constants nor a `SockAddr`
/// conversion for `sockaddr_can`, so creation/bind go through libc directly
/// and the owned fd is wrapped in `socket2::Socket` for read timeouts/send.
pub fn open_can_socket(interface: &str) -> Result<Socket> {
    open_can_socket_inner(interface, false)
}

/// Ingress socket with a kernel-side `CAN_RAW_FILTER` for the single
/// accepted ID installed (AXIOM-SEC-015): other IDs never reach the
/// reassembler. Note the inherent limit: any node on the bus can send
/// 0x321 frames to reset a partial envelope — CAN frames carry no
/// per-sender identity to scope the reassembler by.
pub fn open_can_ingress_socket(interface: &str) -> Result<Socket> {
    open_can_socket_inner(interface, true)
}

fn open_can_socket_inner(interface: &str, install_filter: bool) -> Result<Socket> {
    let ifindex = if_nametoindex(interface)?;
    let fd = unsafe { libc::socket(libc::AF_CAN, libc::SOCK_RAW, libc::CAN_RAW) };
    if fd < 0 {
        return Err(AxiomError::Io(std::io::Error::last_os_error()));
    }
    let close_on_err = |e: AxiomError| {
        unsafe { libc::close(fd) };
        e
    };
    let fd_on: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_CAN_RAW,
            libc::CAN_RAW_FD_FRAMES,
            &fd_on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of_val(&fd_on) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(close_on_err(
            AxiomError::Io(std::io::Error::last_os_error()),
        ));
    }
    if install_filter {
        let filter = libc::can_filter {
            can_id: DEFAULT_CAN_ID as libc::canid_t,
            can_mask: 0x7FF, // CAN_SFF_MASK: standard 11-bit ID only
        };
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_CAN_RAW,
                libc::CAN_RAW_FILTER,
                &filter as *const libc::can_filter as *const libc::c_void,
                std::mem::size_of_val(&filter) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(close_on_err(
                AxiomError::Io(std::io::Error::last_os_error()),
            ));
        }
    }
    let addr = sockaddr_can(ifindex);
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_can as *const libc::sockaddr,
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(close_on_err(
            AxiomError::Io(std::io::Error::last_os_error()),
        ));
    }
    // SAFETY: fd is a fresh, owned CAN_RAW socket from libc::socket above.
    let socket = unsafe { Socket::from_raw_fd(fd) };
    socket.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    Ok(socket)
}

/// CAN FD flight-controller/VPU writer. Mirror of `UdpFcTransport`: one
/// accepted envelope per `send_frame`, segmented over CAN FD frames.
pub struct CanFcTransport {
    socket: Socket,
    can_id: u32,
    bitrate: u32,
    session: u8,
}

impl CanFcTransport {
    pub fn connect(interface: &str, bitrate: u32) -> Result<Self> {
        if bitrate == 0 {
            return Err(AxiomError::Config("CAN bitrate must be > 0".into()));
        }
        Ok(Self {
            socket: open_can_socket(interface)?,
            can_id: DEFAULT_CAN_ID,
            bitrate,
            session: 0,
        })
    }

    /// Bitrate recorded at connect time (link bring-up is provisioning;
    /// see module docs).
    pub fn bitrate(&self) -> u32 {
        self.bitrate
    }

    #[cfg(test)]
    fn from_socket(socket: Socket) -> Self {
        Self {
            socket,
            can_id: DEFAULT_CAN_ID,
            bitrate: 500_000,
            session: 0,
        }
    }
}

impl FcTransport for CanFcTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(AxiomError::Other("frame exceeds maximum size".into()));
        }
        for segment in encode_segments(frame, self.session, self.can_id)? {
            let raw = canfd_frame_bytes(segment.can_id, &segment.data);
            socket2::Socket::send(&self.socket, &raw)?;
        }
        self.session = self.session.wrapping_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socketpair_transport() -> (CanFcTransport, Socket) {
        // socket2 0.5 has no Socket::pair; libc socketpair + fd wrap.
        let mut fds = [0; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: fds are a fresh owned socketpair.
        let tx = unsafe { Socket::from_raw_fd(fds[0]) };
        let rx = unsafe { Socket::from_raw_fd(fds[1]) };
        (CanFcTransport::from_socket(tx), rx)
    }

    #[test]
    fn can_fc_transport_rejects_oversized_frame() {
        let (mut fc, _rx) = socketpair_transport();
        let raw = vec![0u8; MAX_FRAME_BYTES + 1];
        assert!(fc.send_frame(&raw).is_err());
    }

    #[test]
    fn can_fc_transport_sends_segmented_can_fd_frames() {
        // loopback pair (socketpair stands in for vcan0, which may be absent
        // on the host): a 280 B envelope arrives as 5 CAN FD segments and
        // reassembles byte-identical.
        let (mut fc, rx) = socketpair_transport();
        let frame: Vec<u8> = (0u32..280).map(|i| (i % 251) as u8).collect();
        fc.send_frame(&frame).unwrap();

        let mut reassembler = SegmentReassembler::new();
        let mut assembled = None;
        let mut buf = [0u8; CANFD_FRAME_LEN];
        for _ in 0..5 {
            let n = recv_canfd_frame(&rx, &mut buf).unwrap();
            let (can_id, data) = parse_canfd_frame(&buf[..n]).unwrap();
            assert_eq!(can_id, DEFAULT_CAN_ID);
            assert!(data.len() <= CAN_FD_MAX_DATA);
            if let Some(done) = reassembler.push(data) {
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.unwrap(), frame);
    }

    #[test]
    fn encode_segments_rejects_empty_and_oversized() {
        assert!(encode_segments(&[], 0, DEFAULT_CAN_ID).is_err());
        assert!(encode_segments(&vec![0u8; MAX_FRAME_BYTES + 1], 0, DEFAULT_CAN_ID).is_err());
        let segments = encode_segments(&vec![7u8; MAX_FRAME_BYTES], 9, DEFAULT_CAN_ID).unwrap();
        assert_eq!(segments.len(), 5);
        assert!(segments.iter().all(|s| s.data.len() <= CAN_FD_MAX_DATA));
        assert_eq!(segments[0].data[0], 9);
        assert_eq!(segments[0].data[2], 5);
    }

    #[test]
    fn reassembler_discards_partial_on_gap_and_new_session() {
        let segments = encode_segments(b"hello axiomev", 1, DEFAULT_CAN_ID).unwrap();
        assert_eq!(segments.len(), 1);
        let mut r = SegmentReassembler::new();
        assert_eq!(r.push(&segments[0].data).unwrap(), b"hello axiomev");

        let big: Vec<u8> = (0u32..200).map(|i| i as u8).collect();
        let segments = encode_segments(&big, 2, DEFAULT_CAN_ID).unwrap();
        // skip seq 0 -> gap -> nothing assembled
        assert!(r.push(&segments[1].data).is_none());
        let mut assembled = None;
        for segment in &segments {
            if let Some(done) = r.push(&segment.data) {
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.unwrap(), big);
    }

    #[test]
    fn connect_rejects_zero_bitrate_and_unknown_interface() {
        assert!(CanFcTransport::connect("vcan0", 0).is_err());
        assert!(CanFcTransport::connect("axiom-no-such-if0", 500_000).is_err());
    }

    // --- AXIOM-SEC-015: topology guard ---

    #[test]
    fn sec015_same_ingress_and_egress_rejected() {
        let err = validate_can_topology("vcan0", Some("vcan0")).unwrap_err();
        assert!(err.to_string().contains("must differ"), "{err}");
    }

    #[test]
    fn sec015_distinct_or_absent_egress_accepted() {
        assert!(validate_can_topology("vcan0", Some("vcan1")).is_ok());
        assert!(validate_can_topology("vcan0", None).is_ok());
    }
}
