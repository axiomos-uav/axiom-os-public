//! Per-key operation ACL for the axkey IPC socket (AXIOM-SEC-012).
//!
//! The daemon identifies clients by `SO_PEERCRED` peer UID. Signing under
//! `anchor_signing` is restricted to the anchor-sign UID list (the axld
//! identity in production); signing under any other key and nonce advance
//! are restricted to the device-sign UID list (the axsign identity).
//! Verify/public-key/fingerprint are public operations: they disclose no
//! signing capability and remain available to any local peer that can open
//! the socket (socket permissions are the outer gate).
//!
//! An empty list means "allow all" (lab mode): the daemon logs a warning at
//! startup when both lists are empty. Production drop-ins set both lists
//! and the image recipe fatals if they are missing (SEC-012).

use axiom_types::{AxiomError, Result};

use crate::ANCHOR_KEY_ID;

/// One key operation a client can ask the daemon to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOp {
    Sign,
    Verify,
    NextNonce,
    CheckNonce,
    PublicKey,
    Fingerprint,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AclConfig {
    /// Peer UIDs allowed to `Sign` under `anchor_signing` (axld).
    pub anchor_sign_uids: Vec<u32>,
    /// Peer UIDs allowed to `Sign` under any other key and to advance
    /// nonces (axsign).
    pub device_sign_uids: Vec<u32>,
}

impl AclConfig {
    /// Lab mode: neither list configured (allow everything, warn at startup).
    pub fn is_allow_all(&self) -> bool {
        self.anchor_sign_uids.is_empty() && self.device_sign_uids.is_empty()
    }

    /// Decide whether `peer_uid` may perform `op` for `key_id`.
    pub fn authorize(&self, peer_uid: u32, op: KeyOp, key_id: &str) -> Result<()> {
        let (allowed, what): (bool, &str) = match op {
            KeyOp::Verify | KeyOp::PublicKey | KeyOp::Fingerprint => (true, ""),
            KeyOp::Sign if key_id == ANCHOR_KEY_ID => (
                self.anchor_sign_uids.is_empty() || self.anchor_sign_uids.contains(&peer_uid),
                "sign under anchor_signing",
            ),
            KeyOp::Sign | KeyOp::NextNonce | KeyOp::CheckNonce => (
                self.device_sign_uids.is_empty() || self.device_sign_uids.contains(&peer_uid),
                "sign/nonce under a device key",
            ),
        };
        if allowed {
            Ok(())
        } else {
            Err(AxiomError::Config(format!(
                "axkey ACL: peer uid {peer_uid} may not {what} (key {key_id})"
            )))
        }
    }
}

/// Parse a comma-separated UID list (`""` = empty). Whitespace tolerated.
pub fn parse_uid_list(raw: Option<&str>) -> Result<Vec<u32>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let uid: u32 = part.parse().map_err(|_| {
            AxiomError::Config(format!("axkey ACL: bad uid {part:?} in list {raw:?}"))
        })?;
        out.push(uid);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> AclConfig {
        AclConfig {
            anchor_sign_uids: vec![1000],
            device_sign_uids: vec![1001, 1002],
        }
    }

    #[test]
    fn sec012_anchor_sign_only_for_anchor_uid() {
        let acl = cfg();
        assert!(acl.authorize(1000, KeyOp::Sign, ANCHOR_KEY_ID).is_ok());
        // The axsign identity must not sign anchors: the oracle is closed.
        assert!(acl.authorize(1001, KeyOp::Sign, ANCHOR_KEY_ID).is_err());
        assert!(acl.authorize(0, KeyOp::Sign, ANCHOR_KEY_ID).is_err());
    }

    #[test]
    fn sec012_device_sign_and_nonce_only_for_device_uids() {
        let acl = cfg();
        for op in [KeyOp::Sign, KeyOp::NextNonce, KeyOp::CheckNonce] {
            assert!(
                acl.authorize(1002, op, crate::DEFAULT_KEY_ID).is_ok(),
                "{op:?}"
            );
            assert!(
                acl.authorize(1000, op, crate::DEFAULT_KEY_ID).is_err(),
                "{op:?}"
            );
        }
    }

    #[test]
    fn sec012_public_ops_open_to_any_peer() {
        let acl = cfg();
        for op in [KeyOp::Verify, KeyOp::PublicKey, KeyOp::Fingerprint] {
            assert!(acl.authorize(9999, op, ANCHOR_KEY_ID).is_ok(), "{op:?}");
            assert!(
                acl.authorize(9999, op, crate::DEFAULT_KEY_ID).is_ok(),
                "{op:?}"
            );
        }
    }

    #[test]
    fn sec012_empty_lists_are_lab_allow_all() {
        let acl = AclConfig::default();
        assert!(acl.is_allow_all());
        assert!(acl.authorize(4242, KeyOp::Sign, ANCHOR_KEY_ID).is_ok());
        assert!(!cfg().is_allow_all());
    }

    #[test]
    fn sec012_uid_list_parsing() {
        assert_eq!(parse_uid_list(None).unwrap(), Vec::<u32>::new());
        assert_eq!(parse_uid_list(Some("")).unwrap(), Vec::<u32>::new());
        assert_eq!(
            parse_uid_list(Some("0, 1000 ,7")).unwrap(),
            vec![0, 1000, 7]
        );
        assert!(parse_uid_list(Some("1000,nope")).is_err());
        assert!(parse_uid_list(Some("-1")).is_err());
    }
}
