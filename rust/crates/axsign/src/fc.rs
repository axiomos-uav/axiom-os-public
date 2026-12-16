//! FC transport adapters — bounded frame writers behind the `FcTransport` port.

use std::net::UdpSocket;

use axiom_ports::FcTransport;
use axiom_types::{AxiomError, Result};

use crate::mavlink_v2::MAX_FRAME_BYTES;

/// UDP flight-controller writer. One datagram per accepted frame.
pub struct UdpFcTransport {
    socket: UdpSocket,
}

impl UdpFcTransport {
    pub fn connect(addr: &str) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(addr)?;
        Ok(Self { socket })
    }
}

impl FcTransport for UdpFcTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(AxiomError::Other("frame exceeds maximum size".into()));
        }
        self.socket.send(frame)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_fc_transport_rejects_oversized_frame() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = rx.local_addr().unwrap();
        let mut fc = UdpFcTransport::connect(&addr.to_string()).unwrap();
        let raw = vec![0u8; MAX_FRAME_BYTES + 1];
        assert!(fc.send_frame(&raw).is_err());
    }
}
