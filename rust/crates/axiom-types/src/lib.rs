//! Shared types for Axiom OS Trust Services.

use std::fmt;

use jiff::{tz::TimeZone, Timestamp as JiffTimestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const SIGNATURE_LEN: usize = 64;
pub const PUBKEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum AxiomError {
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid nonce: expected > {expected}, got {got}")]
    Replay { expected: u64, got: u64 },
    #[error("key revoked: {0}")]
    Revoked(String),
    #[error("verification failed")]
    VerifyFailed,
    #[error("unauthorized / unsigned command")]
    Unsigned,
    #[error("ota rejected: {0}")]
    OtaRejected(String),
    #[error("config: {0}")]
    Config(String),
    #[error("ipc: {0}")]
    Ipc(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, AxiomError>;

/// Event categories from AXIOM-SPEC-001.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Boot,
    FirmwareUpdate,
    CmdReceived,
    CmdRejected,
    OtaAttempt,
    OtaApplied,
    OtaRegistered,
    KeyRotation,
    Sensor,
    SecurityAlert,
    Anchor,
    // EV profile (S-EV Cluster 4; wire names used by the EV event export).
    ConfirmBoot,
    EvUpdateApply,
    #[serde(rename = "charge_session_start")]
    ChargeStart,
    #[serde(rename = "charge_session_stop")]
    ChargeStop,
    DiagnosticAccess,
    FaultLogged,
    #[serde(rename = "safe_state_entered")]
    SafeStateEnter,
    #[serde(rename = "safe_state_exited")]
    SafeStateExit,
}

/// UTC timestamp with chrono-compatible RFC3339 encoding.
///
/// `Event::signing_bytes` serializes the timestamp, so the wire form must stay
/// byte-identical to the previous `chrono::DateTime<Utc>` output: no fraction
/// for whole seconds, otherwise 3/6/9 digits, always `Z`. `jiff`'s default
/// `Display` trims trailing zeros (`.120` -> `.12`), which would invalidate
/// signatures over historical events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(JiffTimestamp);

impl Timestamp {
    pub fn now() -> Self {
        Self(JiffTimestamp::now())
    }

    /// Seconds since the Unix epoch.
    ///
    /// Note: for pre-epoch fractional instants this truncates toward zero
    /// (jiff semantics), unlike chrono's `timestamp()`, which floors. The
    /// only on-device callers pass `now()`, so this never differs in practice.
    pub fn as_second(self) -> i64 {
        self.0.as_second()
    }

    /// UTC calendar day (`YYYY-MM-DD`) used for daily event log files.
    pub fn day_utc(self) -> String {
        let z = self.0.to_zoned_datetime(TimeZone::UTC);
        format!(
            "{:04}-{:02}-{:02}",
            z.date().year(),
            z.date().month(),
            z.date().day()
        )
    }

    fn rfc3339(self) -> String {
        let z = self.0.to_zoned_datetime(TimeZone::UTC);
        let year = z.date().year();
        let mut out = if (0..=9999).contains(&year) {
            format!("{year:04}")
        } else {
            format!("{year:+05}")
        };
        out.push_str(&format!(
            "-{:02}-{:02}T{:02}:{:02}:{:02}",
            z.date().month(),
            z.date().day(),
            z.time().hour(),
            z.time().minute(),
            z.time().second()
        ));
        // Match chrono's `SecondsFormat::AutoSi`. The zoned civil time is used
        // (not `Timestamp::subsec_nanosecond`, which is signed pre-epoch).
        let nano = z.time().subsec_nanosecond();
        if nano != 0 {
            if nano % 1_000_000 == 0 {
                out.push_str(&format!(".{:03}", nano / 1_000_000));
            } else if nano % 1_000 == 0 {
                out.push_str(&format!(".{:06}", nano / 1_000));
            } else {
                out.push_str(&format!(".{nano:09}"));
            }
        }
        out.push('Z');
        out
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rfc3339())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.rfc3339())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let ts = value
            .parse::<JiffTimestamp>()
            .map_err(serde::de::Error::custom)?;
        Ok(Self(ts))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: Timestamp,
    pub category: EventCategory,
    pub device_id: String,
    pub seq: u64,
    pub payload: serde_json::Value,
    #[serde(default)]
    pub signature_hex: Option<String>,
}

impl Event {
    pub fn new(
        category: EventCategory,
        device_id: impl Into<String>,
        seq: u64,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            ts: Timestamp::now(),
            category,
            device_id: device_id.into(),
            seq,
            payload,
            signature_hex: None,
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            &self.ts,
            self.category,
            &self.device_id,
            self.seq,
            &self.payload,
        ))
        .map_err(|e| AxiomError::Other(e.to_string()))
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| AxiomError::Other(e.to_string()))
    }

    pub fn sha256(&self) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(&self.canonical_bytes()?);
        Ok(h.finalize().into())
    }
}

/// Signing payload: m ‖ n ‖ D ‖ t  (length-prefixed fields).
#[derive(Debug, Clone)]
pub struct SignPayload {
    pub message: Vec<u8>,
    pub nonce: u64,
    pub device_id: String,
    pub timestamp_unix: i64,
}

impl SignPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_lp(&mut out, &self.message);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        write_lp(&mut out, self.device_id.as_bytes());
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out
    }
}

fn write_lp(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleAnchor {
    pub batch_index: u64,
    pub root_hex: String,
    pub prev_link_hex: String,
    pub event_count: u64,
    pub signature_hex: String,
    pub ts: Timestamp,
}

/// RFC 6962-style binary Merkle tree over leaf hashes.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return Sha256::digest([]).into();
    }
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|l| {
            let mut h = Sha256::new();
            h.update([0x00]);
            h.update(l);
            h.finalize().into()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() == 2 { chunk[1] } else { left };
            let mut h = Sha256::new();
            h.update([0x01]);
            h.update(left);
            h.update(right);
            next.push(h.finalize().into());
        }
        level = next;
    }
    level[0]
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_deterministic() {
        let a = sha256_bytes(b"a");
        let b = sha256_bytes(b"b");
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[a, b]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    #[test]
    fn sign_payload_encodes() {
        let p = SignPayload {
            message: b"arm".to_vec(),
            nonce: 1,
            device_id: "dev1".into(),
            timestamp_unix: 100,
        };
        assert!(p.encode().len() > 8);
    }

    fn ts(input: &str) -> Timestamp {
        serde_json::from_str(&serde_json::to_string(input).unwrap()).unwrap()
    }

    #[test]
    fn timestamp_matches_chrono_rfc3339() {
        // chrono's SecondsFormat::AutoSi: 0/3/6/9 fractional digits.
        for (input, expected) in [
            ("2026-10-28T12:00:09Z", "2026-10-28T12:00:09Z"),
            ("2026-10-28T12:00:09.000Z", "2026-10-28T12:00:09Z"),
            ("2026-10-28T12:00:09.100Z", "2026-10-28T12:00:09.100Z"),
            ("2026-10-28T12:00:09.120Z", "2026-10-28T12:00:09.120Z"),
            ("2026-10-28T12:00:09.123456Z", "2026-10-28T12:00:09.123456Z"),
            (
                "2026-10-28T12:00:09.123456789Z",
                "2026-10-28T12:00:09.123456789Z",
            ),
            (
                "2026-10-28T12:00:09.123456789+00:00",
                "2026-10-28T12:00:09.123456789Z",
            ),
        ] {
            assert_eq!(ts(input).to_string(), expected);
        }
    }

    #[test]
    fn timestamp_pre_epoch_format_and_seconds() {
        // String form matches chrono exactly, including pre-epoch.
        let frac = ts("1969-12-31T23:59:59.500Z");
        assert_eq!(frac.to_string(), "1969-12-31T23:59:59.500Z");
        // jiff truncates toward zero; chrono's timestamp() floors (-1 here).
        assert_eq!(frac.as_second(), 0);
        // Whole-second pre-epoch values agree with chrono.
        assert_eq!(ts("1969-12-31T23:59:59Z").as_second(), -1);
    }

    #[test]
    fn timestamp_day_utc() {
        assert_eq!(ts("2026-10-28T00:00:00Z").day_utc(), "2026-10-28");
    }

    #[test]
    fn event_signing_bytes_use_rfc3339_timestamp() {
        let mut event = Event::new(EventCategory::Boot, "v", 0, serde_json::json!({}));
        event.ts = ts("2026-10-28T12:00:09.120Z");
        let bytes = event.signing_bytes().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("[\"2026-10-28T12:00:09.120Z\","), "{text}");
    }
}
