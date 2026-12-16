//! Hyperledger Fabric air-gapped AnchorBackend stub (Phase D2).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use axiom_ports::AnchorBackend;
use axiom_types::{MerkleAnchor, Result};

pub struct HyperledgerAirgapAdapter {
    outbox: PathBuf,
    channel: String,
}

impl HyperledgerAirgapAdapter {
    pub fn new(outbox: impl AsRef<Path>, channel: impl Into<String>) -> Result<Self> {
        let outbox = outbox.as_ref().to_path_buf();
        if let Some(p) = outbox.parent() {
            std::fs::create_dir_all(p)?;
        }
        Ok(Self {
            outbox,
            channel: channel.into(),
        })
    }
}

impl AnchorBackend for HyperledgerAirgapAdapter {
    fn anchor(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.outbox)?;
        let entry = serde_json::json!({
            "ledger": "hyperledger-fabric",
            "mode": "airgap",
            "channel": self.channel,
            "root_hex": hex::encode(root),
            "batch_index": meta.batch_index,
            "status": "queued_for_sneakernet",
        });
        writeln!(f, "{entry}")?;
        Ok(format!("hlf-airgap:queued:{}", meta.batch_index))
    }
}
