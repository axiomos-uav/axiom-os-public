//! MAVLink v2 binary codec + JSON test codec.

use axiom_ports::{DecodedCommand, MavCodec};
use axiom_types::{AxiomError, Result};
use serde_json::Value;

pub const MAVLINK_STX_V2: u8 = 0xFD;

/// JSON-line codec used by host tests and TCP MVP.
pub struct JsonMavCodec;

impl MavCodec for JsonMavCodec {
    fn decode_line(&self, line: &str) -> Result<DecodedCommand> {
        let v: Value = serde_json::from_str(line).map_err(|e| AxiomError::Other(e.to_string()))?;
        let msg_id = v["msg_id"].as_u64().unwrap_or(0) as u32;
        let payload = hex::decode(v["payload_hex"].as_str().unwrap_or(""))
            .map_err(|e| AxiomError::Crypto(e.to_string()))?;
        let nonce = v.get("nonce").and_then(|x| x.as_u64());
        let sig = v
            .get("sig_hex")
            .and_then(|x| x.as_str())
            .and_then(|s| hex::decode(s).ok());
        let ts = v.get("ts").and_then(|x| x.as_i64());
        Ok(DecodedCommand {
            msg_id,
            payload,
            nonce,
            sig,
            ts,
        })
    }

    fn encode_wire(&self, cmd: &DecodedCommand) -> Result<Vec<u8>> {
        let v = serde_json::json!({
            "msg_id": cmd.msg_id,
            "payload_hex": hex::encode(&cmd.payload),
            "nonce": cmd.nonce,
            "sig_hex": cmd.sig.as_ref().map(hex::encode),
            "ts": cmd.ts,
        });
        Ok(format!("{v}\n").into_bytes())
    }
}

/// Minimal MAVLink v2 frame parser (STX + len + msgid + payload). Signature in trailing bytes.
pub struct MavlinkV2Codec;

/// Axiom signed-command envelope rides as the payload of this MAVLink message id.
pub const AXIOM_MSG_ID_ENVELOPE: u32 = 400;
pub const AXIOM_ENVELOPE_CRC_EXTRA: u8 = 0x41;
pub const MAX_FRAME_BYTES: usize = 280;
/// inner_msgid(4) + payload_len(2) + nonce(8) + ts(8) + sig(64) = 86.
pub const ENVELOPE_OVERHEAD: usize = 86;
pub const MAX_ENVELOPE_PAYLOAD: usize = 255 - ENVELOPE_OVERHEAD;

/// CRC-16/X.25: reflected poly 0x8408, init 0xFFFF, xorout 0xFFFF ("123456789" -> 0x906E).
pub(crate) fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF
}

fn frame_crc(payload_and_header: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(payload_and_header.len() + 1);
    data.extend_from_slice(payload_and_header);
    data.push(AXIOM_ENVELOPE_CRC_EXTRA);
    crc16_x25(&data)
}

impl MavlinkV2Codec {
    /// Build a full MAVLink v2 frame carrying the Axiom signed envelope.
    pub fn encode_envelope_frame(
        &self,
        msg_id: u32,
        payload: &[u8],
        nonce: u64,
        ts: i64,
        sig: &[u8; 64],
    ) -> Result<Vec<u8>> {
        if payload.len() > MAX_ENVELOPE_PAYLOAD {
            return Err(AxiomError::Other(format!(
                "envelope payload {} exceeds {}",
                payload.len(),
                MAX_ENVELOPE_PAYLOAD
            )));
        }
        let mut env = Vec::with_capacity(ENVELOPE_OVERHEAD + payload.len());
        env.extend_from_slice(&msg_id.to_le_bytes());
        env.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        env.extend_from_slice(payload);
        env.extend_from_slice(&nonce.to_le_bytes());
        env.extend_from_slice(&ts.to_le_bytes());
        env.extend_from_slice(sig);

        let mut f = Vec::with_capacity(10 + env.len() + 2);
        f.push(MAVLINK_STX_V2);
        f.push(env.len() as u8);
        f.push(0); // incompat_flags: 0 — native MAVLink MAC signatures are unsupported
        f.push(0); // compat_flags
        f.push(0); // seq
        f.push(1); // sysid
        f.push(1); // compid
        f.extend_from_slice(&AXIOM_MSG_ID_ENVELOPE.to_le_bytes()[..3]);
        f.extend_from_slice(&env);
        let crc = frame_crc(&f[1..]);
        f.extend_from_slice(&crc.to_le_bytes());
        Ok(f)
    }

    /// Parse and validate one full MAVLink v2 Axiom envelope frame.
    pub fn decode_frame(&self, raw: &[u8]) -> Result<DecodedCommand> {
        if raw.len() > MAX_FRAME_BYTES {
            return Err(AxiomError::Other("frame exceeds maximum size".into()));
        }
        if raw.len() < 12 {
            return Err(AxiomError::Other("truncated mavlink frame".into()));
        }
        if raw[0] != MAVLINK_STX_V2 {
            return Err(AxiomError::Other("not mavlink v2 frame".into()));
        }
        if raw[2] != 0 {
            return Err(AxiomError::Other("unsupported incompat_flags".into()));
        }
        let outer_msgid = u32::from_le_bytes([raw[7], raw[8], raw[9], 0]);
        if outer_msgid != AXIOM_MSG_ID_ENVELOPE {
            return Err(AxiomError::Other("not an axiom envelope frame".into()));
        }
        let plen = raw[1] as usize;
        if raw.len() != 10 + plen + 2 {
            return Err(AxiomError::Other("mavlink length mismatch".into()));
        }
        let expected_crc = frame_crc(&raw[1..raw.len() - 2]);
        if expected_crc != u16::from_le_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) {
            return Err(AxiomError::Other("mavlink crc mismatch".into()));
        }

        let env = &raw[10..10 + plen];
        if env.len() < ENVELOPE_OVERHEAD {
            return Err(AxiomError::Other("truncated axiom envelope".into()));
        }
        let msg_id = u32::from_le_bytes([env[0], env[1], env[2], env[3]]);
        let inner_len = u16::from_le_bytes([env[4], env[5]]) as usize;
        if env.len() != ENVELOPE_OVERHEAD + inner_len {
            return Err(AxiomError::Other("axiom envelope length mismatch".into()));
        }
        let payload = env[6..6 + inner_len].to_vec();
        let nonce = u64::from_le_bytes(env[env.len() - 80..env.len() - 72].try_into().unwrap());
        let ts = i64::from_le_bytes(env[env.len() - 72..env.len() - 64].try_into().unwrap());
        let sig = env[env.len() - 64..].to_vec();
        Ok(DecodedCommand {
            msg_id,
            payload,
            nonce: Some(nonce),
            sig: Some(sig),
            ts: Some(ts),
        })
    }
}

impl MavCodec for MavlinkV2Codec {
    fn decode_line(&self, line: &str) -> Result<DecodedCommand> {
        // Accept hex-encoded binary frames on a line for host tests
        let raw = hex::decode(line.trim()).map_err(|e| AxiomError::Crypto(e.to_string()))?;
        self.decode_frame(&raw)
    }

    fn encode_wire(&self, cmd: &DecodedCommand) -> Result<Vec<u8>> {
        let nonce = cmd
            .nonce
            .ok_or_else(|| AxiomError::Other("unsigned command".into()))?;
        let ts = cmd
            .ts
            .ok_or_else(|| AxiomError::Other("unsigned command".into()))?;
        let sig = cmd
            .sig
            .as_deref()
            .ok_or_else(|| AxiomError::Other("unsigned command".into()))?;
        let sig: [u8; 64] = sig
            .try_into()
            .map_err(|_| AxiomError::Other("bad signature length".into()))?;
        self.encode_envelope_frame(cmd.msg_id, &cmd.payload, nonce, ts, &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sig() -> [u8; 64] {
        let mut sig = [0u8; 64];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = (i as u8) | 0x80;
        }
        sig
    }

    #[test]
    fn crc16_x25_matches_standard_check_value() {
        assert_eq!(crc16_x25(b"123456789"), 0x906E);
    }

    #[test]
    fn crc16_x25_frame_vector() {
        let data = [
            0x0a, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x90, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0x41,
        ];
        assert_eq!(crc16_x25(&data), 0xAD90);
    }

    #[test]
    fn envelope_frame_roundtrip() {
        let codec = MavlinkV2Codec;
        let frame = codec
            .encode_envelope_frame(400, b"ARM", 7, 1_760_000_000, &test_sig())
            .unwrap();
        let cmd = codec.decode_frame(&frame).unwrap();
        assert_eq!(cmd.msg_id, 400);
        assert_eq!(cmd.payload, b"ARM");
        assert_eq!(cmd.nonce, Some(7));
        assert_eq!(cmd.ts, Some(1_760_000_000));
        assert_eq!(cmd.sig.as_deref(), Some(&test_sig()[..]));
    }

    #[test]
    fn envelope_payload_boundary() {
        let codec = MavlinkV2Codec;
        let at_limit = vec![0xA5u8; MAX_ENVELOPE_PAYLOAD];
        let frame = codec
            .encode_envelope_frame(400, &at_limit, 1, 1, &test_sig())
            .unwrap();
        assert_eq!(codec.decode_frame(&frame).unwrap().payload, at_limit);
        let over_limit = vec![0xA5u8; MAX_ENVELOPE_PAYLOAD + 1];
        assert!(codec
            .encode_envelope_frame(400, &over_limit, 1, 1, &test_sig())
            .is_err());
    }

    #[test]
    fn decode_rejects_truncated_frame() {
        let codec = MavlinkV2Codec;
        let frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        assert!(codec.decode_frame(&frame[..7]).is_err());
    }

    #[test]
    fn decode_rejects_length_mismatch() {
        let codec = MavlinkV2Codec;
        let mut frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        frame[1] = frame[1].wrapping_add(1);
        assert!(codec.decode_frame(&frame).is_err());
    }

    #[test]
    fn decode_rejects_incompat_flags() {
        let codec = MavlinkV2Codec;
        let mut frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        frame[2] = 0x01;
        assert!(codec.decode_frame(&frame).is_err());
    }

    #[test]
    fn decode_rejects_oversized_frame() {
        let codec = MavlinkV2Codec;
        let raw = vec![0u8; MAX_FRAME_BYTES + 1];
        assert!(codec.decode_frame(&raw).is_err());
    }

    #[test]
    fn decode_rejects_bad_crc() {
        let codec = MavlinkV2Codec;
        let mut frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 0xFF;
        assert!(codec.decode_frame(&frame).is_err());
    }

    #[test]
    fn decode_rejects_short_envelope() {
        let codec = MavlinkV2Codec;
        let mut frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        // Shrink the declared frame length so the envelope fields are truncated
        // while the length byte stays internally consistent.
        let truncated_len = 10 + 4 + 2 + 3 + 8;
        frame[1] = (truncated_len - 10) as u8;
        let cut = 10 + (truncated_len - 10) + 2;
        assert!(codec.decode_frame(&frame[..cut]).is_err());
    }

    #[test]
    fn decode_rejects_wrong_outer_msgid() {
        let codec = MavlinkV2Codec;
        let mut frame = codec
            .encode_envelope_frame(400, b"ARM", 1, 1, &test_sig())
            .unwrap();
        // Attacker recomputes the CRC after changing the outer message id:
        // CRC is transport integrity, not authenticity.
        frame[7] = 0x8F; // 399 little-endian, low byte
        let crc = frame_crc(&frame[1..frame.len() - 2]);
        let n = frame.len();
        frame[n - 2] = crc as u8;
        frame[n - 1] = (crc >> 8) as u8;
        assert!(codec.decode_frame(&frame).is_err());
    }

    #[test]
    fn mavlink_v2_roundtrip_hex_line() {
        let codec = MavlinkV2Codec;
        let frame = codec
            .encode_envelope_frame(400, b"ARM", 3, 42, &test_sig())
            .unwrap();
        let line = hex::encode(&frame);
        let cmd = codec.decode_line(&line).unwrap();
        assert_eq!(cmd.msg_id, 400);
        assert_eq!(cmd.payload, b"ARM");
        assert_eq!(cmd.nonce, Some(3));
    }
}
