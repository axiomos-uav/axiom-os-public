//! Axiom key management — adapters behind `KeyBackend`.

mod acl;
mod ipc_backend;
mod sender_nonces;
mod softkey;
#[cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]
mod tpm2;
#[cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]
pub use tpm2::Tpm2KeyBackend;

pub use acl::{parse_uid_list, AclConfig, KeyOp};
pub use ipc_backend::IpcKeyBackend;
pub use sender_nonces::{validate_sender_id, SenderNonceStore, MAX_SENDER_ID_LEN};
pub use softkey::{
    validate_public_key, SoftKeyBackend, ANCHOR_KEY_ID, DEFAULT_KEY_ID, DEFAULT_NONCE_WINDOW,
    OTA_KEY_ID,
};

use std::path::{Path, PathBuf};

use axiom_ports::KeyBackend;
use axiom_types::{AxiomError, Result};

const DEFAULT_SOFTKEY_STORE: &str = "/data/axiom/keys/softkey.json";

/// Resolve backend: non-empty CLI wins, else `AXIOM_KEY_BACKEND`, else `softkey`.
pub fn resolve_backend_name(cli_backend: Option<&str>) -> String {
    if let Some(b) = cli_backend {
        if !b.is_empty() {
            return b.to_string();
        }
    }
    std::env::var("AXIOM_KEY_BACKEND").unwrap_or_else(|_| "softkey".into())
}

/// Resolve key store path: CLI path if given, else `AXIOM_KEY_STORE`, else softkey default.
pub fn resolve_store_path(cli_store: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_store {
        return p.to_path_buf();
    }
    std::env::var_os("AXIOM_KEY_STORE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOFTKEY_STORE))
}

/// Emergency key mutation (rotate/revoke) on ban-enforced hosts (GAP-P2-05):
/// allowed iff the operator passed `--emergency-key-ops`, or softkey is not
/// env-banned. Opens ONLY rotate/revoke — signing/serving paths stay banned.
pub fn emergency_key_ops_allowed(emergency_flag: bool, allow_softkey_env: Option<&str>) -> bool {
    emergency_flag || allow_softkey_env != Some("0")
}

/// Check the current environment for emergency key mutations.
pub fn check_emergency_key_ops(emergency_flag: bool) -> Result<()> {
    let env = std::env::var("AXIOM_ALLOW_SOFTKEY").ok();
    if emergency_key_ops_allowed(emergency_flag, env.as_deref()) {
        Ok(())
    } else {
        Err(AxiomError::Config(
            "softkey banned; pass --emergency-key-ops for emergency rotate/revoke".into(),
        ))
    }
}

/// Factory: open the configured key backend (softkey default; tpm2 behind feature).
/// Softkey refused when `AXIOM_ALLOW_SOFTKEY=0` (Gate C prod images).
pub fn open_key_backend(
    backend: &str,
    store_path: impl AsRef<Path>,
) -> Result<Box<dyn KeyBackend>> {
    match backend {
        #[cfg(not(feature = "no-softkey"))]
        "softkey" | "" => {
            if std::env::var("AXIOM_ALLOW_SOFTKEY").ok().as_deref() == Some("0") {
                return Err(AxiomError::Config(
                    "softkey banned (AXIOM_ALLOW_SOFTKEY=0) — use tpm2 / TrustZone (Gate C)".into(),
                ));
            }
            Ok(Box::new(SoftKeyBackend::open(store_path)?))
        }
        #[cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]
        "tpm2" => Ok(Box::new(tpm2::Tpm2KeyBackend::open(store_path)?)),
        #[cfg(not(any(feature = "tpm2", feature = "tpm2-esapi")))]
        "tpm2" => Err(AxiomError::Config(
            "tpm2 backend not compiled (build with --features tpm2)".into(),
        )),
        other => Err(AxiomError::Config(format!("unknown key backend {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::tempdir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn softkey_banned_when_allow_zero() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_ALLOW_SOFTKEY", "0");
        let dir = tempdir().unwrap();
        let res = open_key_backend("softkey", dir.path().join("keys").join("k.json"));
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        match res {
            Err(e) => assert!(e.to_string().contains("softkey banned")),
            Ok(_) => panic!("expected softkey ban"),
        }
    }

    #[cfg(feature = "no-softkey")]
    #[test]
    fn sec013_no_softkey_feature_refuses_softkey_factory() {
        let dir = tempdir().unwrap();
        let res = open_key_backend("softkey", dir.path().join("keys").join("k.json"));
        assert!(
            res.is_err(),
            "softkey factory arm must not exist under no-softkey"
        );
    }

    #[test]
    fn emergency_key_ops_truth_table() {
        // (emergency_flag, env) -> allowed
        assert!(emergency_key_ops_allowed(true, Some("0")));
        assert!(emergency_key_ops_allowed(true, Some("1")));
        assert!(emergency_key_ops_allowed(true, None));
        assert!(!emergency_key_ops_allowed(false, Some("0")));
        assert!(emergency_key_ops_allowed(false, Some("1")));
        assert!(emergency_key_ops_allowed(false, None));
        // The concrete check reads the env and errors only when banned.
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_ALLOW_SOFTKEY", "0");
        assert!(check_emergency_key_ops(false).is_err());
        assert!(check_emergency_key_ops(true).is_ok());
        std::env::set_var("AXIOM_ALLOW_SOFTKEY", "1");
        assert!(check_emergency_key_ops(false).is_ok());
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        assert!(check_emergency_key_ops(false).is_ok());
    }

    #[test]
    fn resolve_backend_prefers_cli_over_env() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_KEY_BACKEND", "tpm2");
        assert_eq!(resolve_backend_name(Some("softkey")), "softkey");
        std::env::remove_var("AXIOM_KEY_BACKEND");
    }

    #[test]
    fn resolve_backend_uses_env_when_cli_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_KEY_BACKEND", "tpm2");
        assert_eq!(resolve_backend_name(None), "tpm2");
        std::env::remove_var("AXIOM_KEY_BACKEND");
    }

    #[test]
    fn resolve_store_prefers_cli_over_env() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_KEY_STORE", "/env/store.json");
        assert_eq!(
            resolve_store_path(Some(Path::new("/cli/store.json"))),
            PathBuf::from("/cli/store.json")
        );
        std::env::remove_var("AXIOM_KEY_STORE");
    }

    #[test]
    fn resolve_store_uses_env_when_cli_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_KEY_STORE", "/env/store.json");
        assert_eq!(resolve_store_path(None), PathBuf::from("/env/store.json"));
        std::env::remove_var("AXIOM_KEY_STORE");
    }
}
