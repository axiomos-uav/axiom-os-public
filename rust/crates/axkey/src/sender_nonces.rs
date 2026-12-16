//! Durable per-sender nonce watermarks for command authorities that are not
//! device key-store entries (operator/ground-station keys, AXIOM-SEC-003).
//!
//! The device key store only tracks nonces for key ids it owns. Operator
//! public keys are provisioned as an allowlist, so their replay watermarks are
//! kept here: one monotonic `rx` value per sender id, persisted durable-first
//! before a command is accepted.
//!
//! Semantics match [`crate::SoftKeyBackend::check_and_advance_nonce`]: accept
//! `rx < nonce <= rx + DEFAULT_NONCE_WINDOW`, reject older values as replays,
//! reject values beyond the window. File restore still defeats this (GAP-P2-02,
//! hardware counter required) — this is a host/sim durability property only.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use axiom_types::{AxiomError, Result};
use serde::{Deserialize, Serialize};

use crate::softkey::{write_private_file, DEFAULT_NONCE_WINDOW};

/// Longest accepted sender id (audit payloads and JSON keys stay bounded).
pub const MAX_SENDER_ID_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SenderNonceFile {
    #[serde(default)]
    senders: HashMap<String, u64>,
}

/// File-backed per-sender receive watermarks.
#[derive(Debug, Clone)]
pub struct SenderNonceStore {
    path: PathBuf,
    watermarks: HashMap<String, u64>,
}

impl SenderNonceStore {
    /// Load the watermark file, or start empty when it does not exist yet.
    /// A missing file is normal (first boot); a corrupt or symlinked file is
    /// an error so a damaged watermark never silently resets to zero.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let watermarks = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(AxiomError::Config(format!(
                        "sender nonce store {} must be a regular, non-symlink file",
                        path.display()
                    )));
                }
                let data = fs::read_to_string(&path)?;
                serde_json::from_str::<SenderNonceFile>(&data)
                    .map_err(|e| {
                        AxiomError::Config(format!(
                            "corrupt sender nonce store {}: {e}",
                            path.display()
                        ))
                    })?
                    .senders
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => return Err(error.into()),
        };
        Ok(Self { path, watermarks })
    }

    /// Current watermark for `sender` (0 when the sender has never been seen).
    pub fn watermark(&self, sender: &str) -> u64 {
        self.watermarks.get(sender).copied().unwrap_or(0)
    }

    /// Accept `nonce` for `sender` and persist the advanced watermark before
    /// returning `Ok`. A persistence failure rolls the in-memory watermark
    /// back, so a nonce is never accepted without being durable.
    pub fn check_and_advance(&mut self, sender: &str, nonce: u64) -> Result<()> {
        validate_sender_id(sender)?;
        let previous = self.watermarks.get(sender).copied();
        let rx = previous.unwrap_or(0);
        if nonce <= rx {
            return Err(AxiomError::Replay {
                expected: rx,
                got: nonce,
            });
        }
        let max = rx.saturating_add(DEFAULT_NONCE_WINDOW);
        if nonce > max {
            return Err(AxiomError::Config(format!(
                "nonce beyond window: rx={rx} window={DEFAULT_NONCE_WINDOW} got={nonce}"
            )));
        }
        self.watermarks.insert(sender.to_string(), nonce);
        if let Err(error) = self.persist() {
            match previous {
                Some(value) => {
                    self.watermarks.insert(sender.to_string(), value);
                }
                None => {
                    self.watermarks.remove(sender);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        let file = SenderNonceFile {
            senders: self.watermarks.clone(),
        };
        let bytes = serde_json::to_vec(&file).map_err(|e| AxiomError::Other(e.to_string()))?;
        write_private_file(&self.path, &bytes)
    }
}

/// Sender ids become JSON keys and audit fields; reject empty/oversized ids and
/// control characters so an allowlist entry cannot smuggle log content.
pub fn validate_sender_id(sender: &str) -> Result<()> {
    if sender.is_empty() {
        return Err(AxiomError::Config("sender id must not be empty".into()));
    }
    if sender.len() > MAX_SENDER_ID_LEN {
        return Err(AxiomError::Config(format!(
            "sender id exceeds {MAX_SENDER_ID_LEN} bytes"
        )));
    }
    if !sender
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@'))
    {
        return Err(AxiomError::Config(format!(
            "sender id {sender:?} contains unsupported characters"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn store(dir: &Path) -> SenderNonceStore {
        SenderNonceStore::open_or_create(dir.join("state").join("sender_nonces.json")).unwrap()
    }

    #[test]
    fn watermark_survives_reopen_and_replay_is_rejected() {
        let dir = tempdir().unwrap();
        {
            let mut store = store(dir.path());
            store.check_and_advance("gs-1", 7).unwrap();
            assert_eq!(store.watermark("gs-1"), 7);
        }
        let mut reopened = store(dir.path());
        assert_eq!(reopened.watermark("gs-1"), 7);
        assert!(matches!(
            reopened.check_and_advance("gs-1", 7),
            Err(AxiomError::Replay { .. })
        ));
        reopened.check_and_advance("gs-1", 8).unwrap();
    }

    #[test]
    fn senders_have_independent_watermarks() {
        let dir = tempdir().unwrap();
        let mut store = store(dir.path());
        store.check_and_advance("gs-a", 5).unwrap();
        store.check_and_advance("gs-b", 2).unwrap();
        assert_eq!(store.watermark("gs-a"), 5);
        assert_eq!(store.watermark("gs-b"), 2);
        assert!(matches!(
            store.check_and_advance("gs-a", 5),
            Err(AxiomError::Replay { .. })
        ));
        store.check_and_advance("gs-b", 3).unwrap();
    }

    #[test]
    fn corrupt_store_fails_closed() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state").join("sender_nonces.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{ not json").unwrap();
        let err = SenderNonceStore::open_or_create(&path).unwrap_err();
        assert!(
            err.to_string().contains("corrupt sender nonce store"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn persist_failure_does_not_advance_the_watermark() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state").join("sender_nonces.json");
        let mut store = SenderNonceStore::open_or_create(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let parent = path.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            fs::set_permissions(parent, fs::Permissions::from_mode(0o500)).unwrap();
            let result = store.check_and_advance("gs-1", 3);
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(result.is_err(), "persist into a read-only dir must fail");
        }
        assert_eq!(
            store.watermark("gs-1"),
            0,
            "a failed persist must not accept the nonce in memory"
        );
    }

    #[test]
    fn zero_and_out_of_window_nonces_are_rejected() {
        let dir = tempdir().unwrap();
        let mut store = store(dir.path());
        assert!(matches!(
            store.check_and_advance("gs-1", 0),
            Err(AxiomError::Replay { .. })
        ));
        let too_far = DEFAULT_NONCE_WINDOW + 1;
        let err = store.check_and_advance("gs-1", too_far).unwrap_err();
        assert!(
            err.to_string().contains("nonce beyond window"),
            "unexpected error: {err}"
        );
        assert_eq!(store.watermark("gs-1"), 0);
    }

    #[test]
    fn invalid_sender_ids_are_rejected() {
        let dir = tempdir().unwrap();
        let mut store = store(dir.path());
        for bad in ["", "gs 1", "gs\n1", &"x".repeat(MAX_SENDER_ID_LEN + 1)] {
            assert!(
                store.check_and_advance(bad, 1).is_err(),
                "sender id {bad:?} must be rejected"
            );
        }
        assert_eq!(store.watermark(""), 0);
    }
}
