//! Local append-only ledger adapter.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use axiom_ports::AnchorBackend;
use axiom_types::{MerkleAnchor, Result};

pub struct LocalLedger {
    path: PathBuf,
}

impl LocalLedger {
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        Ok(Self { path })
    }
}

impl AnchorBackend for LocalLedger {
    fn anchor(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let entry = serde_json::json!({
            "root_hex": hex::encode(root),
            "batch_index": meta.batch_index,
            "prev_link_hex": meta.prev_link_hex,
            "ts": meta.ts,
            "signature_hex": meta.signature_hex,
        });
        writeln!(f, "{entry}")?;
        Ok(format!("local:{}", meta.batch_index))
    }
}
