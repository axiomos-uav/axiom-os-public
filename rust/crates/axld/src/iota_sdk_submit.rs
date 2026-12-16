//! Real Shimmer submit via iota-sdk (feature `iota-live`).

#![cfg(feature = "iota-live")]

use axiom_types::{AxiomError, MerkleAnchor, Result};
use iota_sdk::client::secret::mnemonic::MnemonicSecretManager;
use iota_sdk::client::secret::SecretManager;
use iota_sdk::client::Client;

use crate::iota::IotaSubmit;

/// iota-sdk client that posts Merkle roots as Tagged Data on Shimmer testnet.
pub struct SdkIotaSubmit {
    endpoint: String,
    secret_manager: SecretManager,
}

impl SdkIotaSubmit {
    /// Build submitter from a configured wallet mnemonic. Never submit a live block without it.
    pub fn from_endpoint(endpoint: impl Into<String>) -> Result<Self> {
        let mnemonic = std::env::var("AXIOM_IOTA_MNEMONIC").map_err(|_| {
            AxiomError::Config("AXIOM_IOTA_MNEMONIC required for live IOTA submission".into())
        })?;
        let mnemonic = mnemonic.trim();
        let words = mnemonic.split_whitespace().count();
        if !matches!(words, 12 | 15 | 18 | 21 | 24) {
            return Err(AxiomError::Config(format!(
                "AXIOM_IOTA_MNEMONIC invalid: expected 12/15/18/21/24 words, got {words}"
            )));
        }
        let manager = MnemonicSecretManager::try_from_mnemonic(mnemonic.to_owned())
            .map_err(|e| AxiomError::Config(format!("AXIOM_IOTA_MNEMONIC invalid: {e}")))?;
        Ok(Self {
            endpoint: endpoint.into(),
            secret_manager: SecretManager::Mnemonic(manager),
        })
    }
}

impl IotaSubmit for SdkIotaSubmit {
    fn submit_root(&mut self, root: &[u8; 32], meta: &MerkleAnchor) -> Result<String> {
        let endpoint = self.endpoint.clone();
        let secret_manager = &self.secret_manager;
        let data = serde_json::to_vec(&serde_json::json!({
            "root_hex": hex::encode(root),
            "batch_index": meta.batch_index,
            "signature_hex": meta.signature_hex,
        }))
        .map_err(|e| AxiomError::Other(e.to_string()))?;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AxiomError::Other(format!("tokio runtime: {e}")))?;

        rt.block_on(async move {
            let client = Client::builder()
                .with_node(&endpoint)
                .map_err(|e| AxiomError::Config(format!("IOTA node URL: {e}")))?
                .with_ignore_node_health()
                .finish()
                .await
                .map_err(|e| AxiomError::Other(format!("IOTA client: {e}")))?;

            let block = client
                .build_block()
                .with_tag(b"AXIOM.MERKLE".to_vec())
                .with_data(data)
                .with_secret_manager(secret_manager)
                .finish()
                .await
                .map_err(|e| AxiomError::Other(format!("IOTA submit: {e}")))?;

            Ok(block.id().to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_mnemonic_fails_closed() {
        std::env::set_var("AXIOM_IOTA_MNEMONIC", "not-a-valid-bip39-phrase");
        let res = SdkIotaSubmit::from_endpoint("https://api.testnet.shimmer.network");
        std::env::remove_var("AXIOM_IOTA_MNEMONIC");
        let err = match res {
            Ok(_) => panic!("expected Config error for garbage mnemonic"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("AXIOM_IOTA_MNEMONIC")
                || err.to_string().contains("invalid")
                || err.to_string().contains("mnemonic"),
            "{err}"
        );
    }
}
