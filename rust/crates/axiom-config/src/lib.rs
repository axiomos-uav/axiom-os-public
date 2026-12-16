//! Runtime-safe config (paths, intervals). Key backend selected at process start.

use std::path::{Path, PathBuf};

use axiom_types::{AxiomError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxiomRuntimeConfig {
    pub device_id: String,
    pub key_store: PathBuf,
    pub events_dir: PathBuf,
    pub buffer_dir: PathBuf,
    pub anchors_path: PathBuf,
    pub ledger_path: PathBuf,
    pub allowlist_path: PathBuf,
    pub ota_slots_dir: PathBuf,
    pub axkey_socket: PathBuf,
    pub axld_socket: PathBuf,
    pub axota_socket: PathBuf,
    pub batch_size: usize,
    pub axsign_listen: String,
    /// softkey | tpm2 (tpm2 requires feature)
    pub key_backend: String,
}

impl Default for AxiomRuntimeConfig {
    fn default() -> Self {
        Self {
            device_id: "axiom-dev".into(),
            key_store: PathBuf::from("/data/axiom/keys/softkey.json"),
            events_dir: PathBuf::from("/var/log/axiom/events"),
            buffer_dir: PathBuf::from("/data/axld/buffer"),
            anchors_path: PathBuf::from("/data/axld/anchors.jsonl"),
            ledger_path: PathBuf::from("/data/axld/local_ledger.jsonl"),
            allowlist_path: PathBuf::from("/data/axiom/ota/allowlist.json"),
            ota_slots_dir: PathBuf::from("/data/axiom/ota/slots"),
            axkey_socket: PathBuf::from("/run/axiom/axkey.sock"),
            axld_socket: PathBuf::from("/run/axiom/axld.sock"),
            axota_socket: PathBuf::from("/run/axiom/axota.sock"),
            batch_size: 8,
            axsign_listen: "0.0.0.0:14550".into(),
            key_backend: "softkey".into(),
        }
    }
}

impl AxiomRuntimeConfig {
    pub fn load_optional(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| AxiomError::Config(e.to_string()))
    }

    pub fn with_env_overrides(mut self) -> Self {
        if let Ok(v) = std::env::var("AXIOM_DEVICE_ID") {
            self.device_id = v;
        }
        if let Ok(v) = std::env::var("AXIOM_KEY_STORE") {
            self.key_store = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("AXIOM_KEY_BACKEND") {
            self.key_backend = v;
        }
        if let Ok(v) = std::env::var("AXIOM_EVENTS_DIR") {
            self.events_dir = PathBuf::from(v);
        }
        self
    }
}

/// Init tracing from RUST_LOG (default info).
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}
