//! IOTA Shimmer AnchorBackend — outbox durable; live submit when AXIOM_IOTA_LIVE=1 (Gate C).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use axiom_ports::AnchorBackend;
use axiom_types::{AxiomError, MerkleAnchor, Result};

/// Submit a Merkle root to Shimmer (or a test double). Returns opaque block/message id.
pub trait IotaSubmit: Send {
    fn submit_root(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String>;
}

pub struct IotaShimmerAdapter {
    /// Outbox of pending / submitted roots
    outbox: PathBuf,
    endpoint: String,
    submitter: Option<Box<dyn IotaSubmit>>,
}

impl IotaShimmerAdapter {
    pub fn new(outbox: impl AsRef<Path>, endpoint: impl Into<String>) -> Result<Self> {
        Self::with_submitter(outbox, endpoint, None)
    }

    pub fn with_submitter(
        outbox: impl AsRef<Path>,
        endpoint: impl Into<String>,
        submitter: Option<Box<dyn IotaSubmit>>,
    ) -> Result<Self> {
        let outbox = outbox.as_ref().to_path_buf();
        if let Some(p) = outbox.parent() {
            std::fs::create_dir_all(p)?;
        }
        Ok(Self {
            outbox,
            endpoint: endpoint.into(),
            submitter,
        })
    }

    pub fn outbox_path(&self) -> &Path {
        &self.outbox
    }

    fn live_enabled() -> bool {
        std::env::var("AXIOM_IOTA_LIVE").ok().as_deref() == Some("1")
    }

    /// Gate C: real SDK / injectable submit. Without submitter, live mode fails closed.
    fn submit_live(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String> {
        let Some(sub) = self.submitter.as_mut() else {
            return Err(AxiomError::Config(
                "AXIOM_IOTA_LIVE=1 but IOTA SDK submit not linked — wire iota-sdk and retry (Gate C M1.2)"
                    .into(),
            ));
        };
        let id = sub.submit_root(root, meta)?;
        Ok(format!("iota-shimmer:block:{id}"))
    }
}

impl AnchorBackend for IotaShimmerAdapter {
    fn anchor(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String> {
        let (status, ref_id) = if Self::live_enabled() {
            let id = self.submit_live(root, meta)?;
            ("submitted", id)
        } else {
            (
                "queued",
                format!("iota-shimmer:queued:{}", meta.batch_index),
            )
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.outbox)?;
        let entry = serde_json::json!({
            "network": "shimmer-testnet",
            "endpoint": self.endpoint,
            "root_hex": hex::encode(root),
            "batch_index": meta.batch_index,
            "signature_hex": meta.signature_hex,
            "status": status,
            "ref": ref_id,
        });
        writeln!(f, "{entry}")?;
        Ok(ref_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_types::{MerkleAnchor, Timestamp};
    use std::sync::Mutex;
    use tempfile::tempdir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct MockSubmit {
        id: String,
    }

    impl IotaSubmit for MockSubmit {
        fn submit_root(&mut self, _root: &[u8; 32], _meta: &MerkleAnchor) -> Result<String> {
            Ok(self.id.clone())
        }
    }

    fn sample_meta(batch_index: u64) -> MerkleAnchor {
        MerkleAnchor {
            batch_index,
            root_hex: "aa".repeat(32),
            prev_link_hex: "bb".repeat(32),
            event_count: 1,
            signature_hex: "cc".repeat(64),
            ts: Timestamp::now(),
        }
    }

    #[test]
    fn iota_live_fails_closed() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempdir().unwrap();
        std::env::set_var("AXIOM_IOTA_LIVE", "1");
        let mut a =
            IotaShimmerAdapter::new(dir.path().join("outbox.jsonl"), "https://example").unwrap();
        let err = a.anchor(&[0u8; 32], &sample_meta(0)).unwrap_err();
        std::env::remove_var("AXIOM_IOTA_LIVE");
        assert!(err.to_string().contains("IOTA SDK") || err.to_string().contains("not linked"));
        assert!(
            !dir.path().join("outbox.jsonl").exists()
                || !std::fs::read_to_string(dir.path().join("outbox.jsonl"))
                    .unwrap_or_default()
                    .contains("submitted")
        );
    }

    #[test]
    fn iota_live_with_mock_submits() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempdir().unwrap();
        let outbox = dir.path().join("outbox.jsonl");
        std::env::set_var("AXIOM_IOTA_LIVE", "1");
        let mut a = IotaShimmerAdapter::with_submitter(
            &outbox,
            "https://example",
            Some(Box::new(MockSubmit {
                id: "deadbeef".into(),
            })),
        )
        .unwrap();
        let id = a.anchor(&[0u8; 32], &sample_meta(0)).unwrap();
        std::env::remove_var("AXIOM_IOTA_LIVE");
        assert_eq!(id, "iota-shimmer:block:deadbeef");
        let body = std::fs::read_to_string(&outbox).unwrap();
        assert!(body.contains("\"status\":\"submitted\""));
        assert!(body.contains("iota-shimmer:block:deadbeef"));
    }

    #[test]
    fn iota_outbox_queues_without_live() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_IOTA_LIVE");
        let dir = tempdir().unwrap();
        let mut a =
            IotaShimmerAdapter::new(dir.path().join("outbox.jsonl"), "https://example").unwrap();
        let id = a.anchor(&[1u8; 32], &sample_meta(3)).unwrap();
        assert!(id.contains("queued"));
        let body = std::fs::read_to_string(dir.path().join("outbox.jsonl")).unwrap();
        assert!(body.contains("queued"));
    }
}
