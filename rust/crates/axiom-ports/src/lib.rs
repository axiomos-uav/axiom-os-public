//! Ports (DIP) — domain depends on these traits; adapters live in feature crates.

use axiom_types::{Event, EventCategory, MerkleAnchor, Result, PUBKEY_LEN, SIGNATURE_LEN};

/// Strategy: crypto / HSM operations (softkey, TPM, TrustZone).
///
/// `sign`/`verify` take `&mut self` so file-backed backends can observe
/// revocation/rotation made by another process (see SoftKeyBackend reload).
pub trait KeyBackend: Send + Sync {
    fn sign(&mut self, key_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]>;
    fn verify(&mut self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<bool>;
    fn public_key(&self, key_id: &str) -> Result<[u8; PUBKEY_LEN]>;
    fn fingerprint(&self, key_id: &str) -> Result<String>;
    fn next_nonce(&mut self, key_id: &str) -> Result<u64>;
    fn check_and_advance_nonce(&mut self, key_id: &str, nonce: u64) -> Result<()>;
}

/// Audit event sink (fail-closed consumers must not Accept on sink error).
pub trait AuditSink: Send {
    fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64>;
}

/// Repository: durable event log.
pub trait EventStore: Send {
    fn append_event(&mut self, event: &Event) -> Result<()>;
    fn load_all(&self) -> Result<Vec<Event>>;
    fn next_seq_hint(&self) -> Result<u64>;
}

/// Ledger anchoring (local / IOTA / Hyperledger).
pub trait AnchorBackend: Send {
    fn anchor(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String>;
}

/// OTA allowlist / on-chain registry.
pub trait AllowlistBackend: Send {
    fn contains(&self, hash_hex: &str) -> Result<bool>;
    /// Firmware version registered for `hash_hex`, if the hash is allowlisted.
    /// `confirm_boot` requires this to match the booted version so a
    /// registration for one release cannot advance the floor to another.
    fn registered_version(&self, hash_hex: &str) -> Result<Option<u32>>;
    fn register(&mut self, hash_hex: &str, version: u32) -> Result<()>;
}

/// MAVLink (or test JSON) command codec.
pub trait MavCodec: Send {
    fn decode_line(&self, line: &str) -> Result<DecodedCommand>;
    fn encode_wire(&self, cmd: &DecodedCommand) -> Result<Vec<u8>>;
}

/// Bounded writer to the flight controller (UDP now, UART on metal).
pub trait FcTransport: Send {
    fn send_frame(&mut self, frame: &[u8]) -> Result<()>;
}

#[derive(Debug, Clone)]
pub struct DecodedCommand {
    pub msg_id: u32,
    pub payload: Vec<u8>,
    pub nonce: Option<u64>,
    pub sig: Option<Vec<u8>>,
    pub ts: Option<i64>,
}
