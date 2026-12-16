//! Operator (ground-station) command authority — AXIOM-SEC-003.
//!
//! Commands are verified against a provisioned allowlist of operator public
//! keys instead of the device's own identity key. The signed payload is
//! unchanged (`SignPayload`, device_id stays the target device), so there is no
//! wire-format change: the receiver simply no longer accepts signatures it
//! could only obtain by holding the device seed.
//!
//! The device key stays the identity/audit key. Operator-mode start is refused
//! without an allowlist; the legacy device-key path is an explicit lab flag and
//! is refused whenever `AXIOM_ALLOW_SOFTKEY=0`.

use std::fs;
use std::path::Path;

use axiom_types::{AxiomError, Result, SignPayload};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;

use crate::mavlink_v2::MavlinkV2Codec;

/// Hard cap on allowlist entries: verification is a linear try-until-match.
pub const MAX_OPERATOR_KEYS: usize = 8;

/// Largest allowlist file accepted (bytes): an allowlist is a few hundred
/// bytes; anything bigger is a configuration error, not a key list.
pub const MAX_ALLOWLIST_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorKey {
    pub id: String,
    pub pubkey: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct OperatorKeyEntry {
    id: String,
    pubkey_hex: String,
}

/// Parse an allowlist JSON array of `{"id": "...", "pubkey_hex": "..."}`.
///
/// Malformed input, an empty list, more than [`MAX_OPERATOR_KEYS`] entries,
/// duplicate ids, invalid ids, or invalid Ed25519 points all fail closed.
pub fn parse_operator_key_allowlist(json: &str) -> Result<Vec<OperatorKey>> {
    let entries: Vec<OperatorKeyEntry> = serde_json::from_str(json).map_err(|e| {
        AxiomError::Config(format!("operator key allowlist is not valid JSON: {e}"))
    })?;
    let keys = entries
        .into_iter()
        .map(|entry| {
            axkey::validate_sender_id(&entry.id)?;
            let bytes = hex::decode(entry.pubkey_hex.trim()).map_err(|e| {
                AxiomError::Config(format!("operator key {:?} pubkey_hex: {e}", entry.id))
            })?;
            let pubkey = axkey::validate_public_key(&bytes).map_err(|e| {
                AxiomError::Config(format!("operator key {:?} pubkey: {e}", entry.id))
            })?;
            Ok(OperatorKey {
                id: entry.id,
                pubkey,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    validate_operator_key_list(&keys)?;
    Ok(keys)
}

/// Load and parse an allowlist file. A missing or oversized file is an error.
pub fn load_operator_key_allowlist(path: impl AsRef<Path>) -> Result<Vec<OperatorKey>> {
    let path = path.as_ref();
    let meta = fs::symlink_metadata(path).map_err(|e| {
        AxiomError::Config(format!(
            "operator key allowlist {} is unavailable: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AxiomError::Config(format!(
            "operator key allowlist {} must be a regular, non-symlink file",
            path.display()
        )));
    }
    if meta.len() > MAX_ALLOWLIST_BYTES {
        return Err(AxiomError::Config(format!(
            "operator key allowlist {} exceeds {MAX_ALLOWLIST_BYTES} bytes",
            path.display()
        )));
    }
    let json = fs::read_to_string(path)?;
    parse_operator_key_allowlist(&json)
}

/// Re-validate an already-constructed key list (used by the proxy constructor
/// so callers that build the list in code cannot bypass the invariants).
pub fn validate_operator_key_list(keys: &[OperatorKey]) -> Result<()> {
    if keys.is_empty() {
        return Err(AxiomError::Config(
            "operator key allowlist must contain at least one key".into(),
        ));
    }
    if keys.len() > MAX_OPERATOR_KEYS {
        return Err(AxiomError::Config(format!(
            "operator key allowlist has {} entries; maximum is {MAX_OPERATOR_KEYS}",
            keys.len()
        )));
    }
    for (index, key) in keys.iter().enumerate() {
        axkey::validate_sender_id(&key.id)?;
        axkey::validate_public_key(&key.pubkey)
            .map_err(|e| AxiomError::Config(format!("operator key {:?} pubkey: {e}", key.id)))?;
        if keys[..index].iter().any(|other| other.id == key.id) {
            return Err(AxiomError::Config(format!(
                "duplicate operator key id {:?}",
                key.id
            )));
        }
    }
    Ok(())
}

/// Which key authority the daemon will use to accept commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandAuthority {
    /// Legacy lab mode: commands signed by the device identity key.
    DeviceKey,
    /// Production posture: commands verified against the operator allowlist.
    Operator,
}

/// Startup policy for command authority.
///
/// Operator keys always win (and may not be combined with the lab flag). With
/// no allowlist, a softkey-banned host refuses to start; otherwise the explicit
/// lab flag is required.
pub fn resolve_command_authority(
    has_operator_keys: bool,
    allow_device_key_commands: bool,
    softkey_banned: bool,
) -> Result<CommandAuthority> {
    if has_operator_keys {
        if allow_device_key_commands {
            return Err(AxiomError::Config(
                "--allow-device-key-commands cannot be combined with --operator-keys".into(),
            ));
        }
        return Ok(CommandAuthority::Operator);
    }
    if softkey_banned {
        return Err(AxiomError::Config(
            "AXIOM_ALLOW_SOFTKEY=0: device-key commands are banned; provision --operator-keys"
                .into(),
        ));
    }
    if allow_device_key_commands {
        Ok(CommandAuthority::DeviceKey)
    } else {
        Err(AxiomError::Config(
            "refusing device-key command authority; pass --operator-keys <path> (prod) or \
             --allow-device-key-commands (lab)"
                .into(),
        ))
    }
}

/// Offline operator signing key (the operator host's counterpart to the
/// device's `axsign --sign-frame`).
///
/// The seed is read from a 0600 regular file; it never comes from the device
/// store. Nonce sequencing is the operator's responsibility (offline signer):
/// the receiver still enforces the per-sender window.
#[derive(Clone)]
pub struct OperatorSigner {
    signing_key: SigningKey,
}

impl OperatorSigner {
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self> {
        let bytes = hex::decode(seed_hex.trim())
            .map_err(|e| AxiomError::Config(format!("operator seed is not hex: {e}")))?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| {
            AxiomError::Config("operator seed must be exactly 32 bytes of hex".into())
        })?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn from_seed_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let meta = fs::symlink_metadata(path).map_err(|e| {
            AxiomError::Config(format!(
                "operator seed file {} is unavailable: {e}",
                path.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AxiomError::Config(format!(
                "operator seed file {} must be a regular, non-symlink file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(AxiomError::Config(format!(
                    "operator seed file {} must be mode 0600",
                    path.display()
                )));
            }
        }
        let seed = fs::read_to_string(path)?;
        Self::from_seed_hex(&seed)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn operator_key(&self, id: impl Into<String>) -> Result<OperatorKey> {
        let id = id.into();
        axkey::validate_sender_id(&id)?;
        Ok(OperatorKey {
            id,
            pubkey: self.public_key(),
        })
    }

    /// Sign one command envelope for `device_id` at an operator-chosen nonce.
    pub fn sign_frame(
        &self,
        device_id: &str,
        msg_id: u32,
        payload: &[u8],
        nonce: u64,
        timestamp_unix: i64,
    ) -> Result<Vec<u8>> {
        let sign_payload = SignPayload {
            message: crate::encode_mav_message(msg_id, payload),
            nonce,
            device_id: device_id.to_string(),
            timestamp_unix,
        };
        let signature = self.signing_key.sign(&sign_payload.encode()).to_bytes();
        MavlinkV2Codec.encode_envelope_frame(msg_id, payload, nonce, timestamp_unix, &signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, seed: u8) -> String {
        let signer = OperatorSigner::from_seed_hex(&hex::encode([seed; 32])).unwrap();
        format!(
            r#"{{"id":"{id}","pubkey_hex":"{}"}}"#,
            hex::encode(signer.public_key())
        )
    }

    #[test]
    fn parses_a_valid_allowlist() {
        let json = format!("[{}]", entry("ground-station-1", 7));
        let keys = parse_operator_key_allowlist(&json).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].id, "ground-station-1");
    }

    #[test]
    fn rejects_empty_and_oversized_allowlists() {
        assert!(parse_operator_key_allowlist("[]").is_err());
        let entries: Vec<String> = (0..MAX_OPERATOR_KEYS + 1)
            .map(|i| entry(&format!("gs-{i}"), (i + 1) as u8))
            .collect();
        let json = format!("[{}]", entries.join(","));
        let err = parse_operator_key_allowlist(&json).unwrap_err();
        assert!(
            err.to_string().contains("maximum"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_duplicate_ids_and_malformed_entries() {
        let json = format!("[{},{}]", entry("gs-1", 1), entry("gs-1", 2));
        let err = parse_operator_key_allowlist(&json).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");

        for bad in [
            r#"[{"id":"gs-1","pubkey_hex":"zz"}]"#,
            r#"[{"id":"gs-1","pubkey_hex":"00"}]"#,
            r#"[{"id":"gs 1","pubkey_hex":"00"}]"#,
            r#"[{"id":"gs-1"}]"#,
            "not json",
        ] {
            assert!(
                parse_operator_key_allowlist(bad).is_err(),
                "allowlist {bad} must fail closed"
            );
        }
    }

    #[test]
    fn rejects_invalid_ed25519_point() {
        // y = 2 has no square-root x on Curve25519 (non-residue), so this is
        // not a valid compressed Ed25519 point.
        let bad_pubkey = format!("02{}", "00".repeat(31));
        let bad = format!(r#"[{{"id":"gs-1","pubkey_hex":"{bad_pubkey}"}}]"#);
        assert!(parse_operator_key_allowlist(&bad).is_err());
    }

    #[test]
    fn command_authority_policy_truth_table() {
        assert_eq!(
            resolve_command_authority(true, false, true).unwrap(),
            CommandAuthority::Operator
        );
        assert_eq!(
            resolve_command_authority(true, false, false).unwrap(),
            CommandAuthority::Operator
        );
        assert!(resolve_command_authority(true, true, false).is_err());
        assert_eq!(
            resolve_command_authority(false, true, false).unwrap(),
            CommandAuthority::DeviceKey
        );
        assert!(
            resolve_command_authority(false, true, true).is_err(),
            "a softkey-banned host must never accept device-key commands"
        );
        assert!(resolve_command_authority(false, false, false).is_err());
        assert!(resolve_command_authority(false, false, true).is_err());
    }

    #[test]
    fn operator_signer_roundtrips_through_the_frame_codec() {
        let signer = OperatorSigner::from_seed_hex(&hex::encode([9u8; 32])).unwrap();
        let frame = signer
            .sign_frame("uav-001", 400, b"ARM", 3, 1_700_000_000)
            .unwrap();
        let cmd = MavlinkV2Codec.decode_frame(&frame).unwrap();
        assert_eq!(cmd.msg_id, 400);
        assert_eq!(cmd.payload, b"ARM");
        assert_eq!(cmd.nonce, Some(3));
        assert_eq!(cmd.ts, Some(1_700_000_000));
        assert!(axkey::SoftKeyBackend::verify_raw(
            &signer.public_key(),
            &SignPayload {
                message: crate::encode_mav_message(400, b"ARM"),
                nonce: 3,
                device_id: "uav-001".into(),
                timestamp_unix: 1_700_000_000,
            }
            .encode(),
            &cmd.sig.unwrap()
        )
        .unwrap());
    }

    #[test]
    fn operator_seed_file_requires_private_permissions() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator.seed");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(hex::encode([5u8; 32]).as_bytes()).unwrap();
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(OperatorSigner::from_seed_file(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(OperatorSigner::from_seed_file(&path).is_ok());
    }
}
