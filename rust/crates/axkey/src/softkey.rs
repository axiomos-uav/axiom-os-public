//! Softkey backend — development only. Production uses TPM 2.0 / OP-TEE.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use axiom_types::{AxiomError, Result, PUBKEY_LEN, SIGNATURE_LEN};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_KEY_ID: &str = "device_identity";
pub const ANCHOR_KEY_ID: &str = "anchor_signing";
pub const OTA_KEY_ID: &str = "ota_verify";

/// Max inbound nonce ahead of `rx_nonce` (lossy-link gap tolerance). Not HW rollback protection.
pub const DEFAULT_NONCE_WINDOW: u64 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SoftKeyRecord {
    /// 32-byte seed, hex
    seed_hex: String,
    /// Outbound signing counter (next_nonce)
    nonce: u64,
    /// Inbound verify watermark (check_and_advance_nonce)
    #[serde(default)]
    rx_nonce: u64,
    /// Key generation within the base id (0 = legacy unversioned record).
    #[serde(default)]
    version: u64,
    /// Empty = active; "revoked" refuses sign/verify/nonce (public key stays exportable).
    #[serde(default)]
    status: String,
}

impl SoftKeyRecord {
    fn is_revoked(&self) -> bool {
        self.status == "revoked"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SoftKeyStore {
    keys: HashMap<String, SoftKeyRecord>,
}

/// Durable nonce watermark for an ephemeral (TPM-unsealed) store.
///
/// Ephemeral stores keep seed material only in RAM, but the replay window and
/// the outbound counter must survive a daemon restart. Only the monotonic
/// counters are written to the sidecar; the sealed payload stays read-only.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NonceSidecar {
    keys: HashMap<String, NonceSidecarRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NonceSidecarRecord {
    #[serde(default)]
    nonce: u64,
    #[serde(default)]
    rx_nonce: u64,
}

pub struct SoftKeyBackend {
    path: PathBuf,
    store: SoftKeyStore,
    /// When true, nonce updates stay in RAM (TPM-unsealed keys must not touch disk).
    ephemeral: bool,
    /// Durable nonce file for ephemeral stores (`<sealed>.nonce`). When set,
    /// nonce counters are persisted there before an operation returns Ok.
    nonce_sidecar: Option<PathBuf>,
    /// Last observed (mtime, len) of the store file, for live revocation/rotation.
    cached_meta: Option<(std::time::SystemTime, u64)>,
}

impl SoftKeyBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let store = if path.exists() {
            validate_private_store(&path)?;
            let data = fs::read_to_string(&path)?;
            serde_json::from_str(&data).map_err(|e| AxiomError::Config(e.to_string()))?
        } else {
            SoftKeyStore::default()
        };
        let mut backend = Self {
            path,
            store,
            ephemeral: false,
            nonce_sidecar: None,
            cached_meta: None,
        };
        // Ensure default keys exist
        for id in [DEFAULT_KEY_ID, ANCHOR_KEY_ID, OTA_KEY_ID] {
            if !backend.store.keys.contains_key(id) {
                backend.generate(id)?;
            }
        }
        backend.cached_meta = if backend.path.exists() {
            let meta = fs::symlink_metadata(&backend.path)?;
            Some((meta.modified()?, meta.len()))
        } else {
            None
        };
        Ok(backend)
    }

    /// Load the store for inspection only: private permissions are validated,
    /// the file is read, and no default key material is ever generated. Errors
    /// when the store file is absent, so read-only consumers never create one.
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Err(AxiomError::Config(format!(
                "no key store at {}",
                path.display()
            )));
        }
        validate_private_store(&path)?;
        let data = fs::read_to_string(&path)?;
        let store: SoftKeyStore =
            serde_json::from_str(&data).map_err(|e| AxiomError::Config(e.to_string()))?;
        let meta = fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            store,
            ephemeral: false,
            nonce_sidecar: None,
            cached_meta: Some((meta.modified()?, meta.len())),
        })
    }

    /// Load an ephemeral (TPM-unsealed) store and attach a durable nonce
    /// sidecar. Missing sidecar = initialise from the sealed counters; corrupt
    /// or unreadable sidecar = fail closed (never silently reset to zero).
    #[cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]
    pub(crate) fn from_json_volatile_with_nonce_sidecar(
        json: &str,
        sidecar: &Path,
    ) -> Result<Self> {
        let store: SoftKeyStore =
            serde_json::from_str(json).map_err(|e| AxiomError::Config(e.to_string()))?;
        let mut backend = Self {
            path: PathBuf::new(),
            store,
            ephemeral: true,
            nonce_sidecar: Some(sidecar.to_path_buf()),
            cached_meta: None,
        };
        backend.load_or_init_nonce_sidecar()?;
        Ok(backend)
    }

    /// Merge the durable sidecar into the in-memory store, taking the max of
    /// sidecar and sealed counters per key. Creates the sidecar from sealed
    /// values when it does not exist yet.
    #[cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]
    fn load_or_init_nonce_sidecar(&mut self) -> Result<()> {
        let path = match self.nonce_sidecar.clone() {
            Some(path) => path,
            None => return Ok(()),
        };
        if !path.exists() {
            let sidecar = NonceSidecar {
                keys: self
                    .store
                    .keys
                    .iter()
                    .map(|(id, rec)| {
                        (
                            id.clone(),
                            NonceSidecarRecord {
                                nonce: rec.nonce,
                                rx_nonce: rec.rx_nonce,
                            },
                        )
                    })
                    .collect(),
            };
            let data = serde_json::to_string_pretty(&sidecar)
                .map_err(|e| AxiomError::Other(e.to_string()))?;
            return write_private_file(&path, data.as_bytes());
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AxiomError::Config(
                "nonce sidecar must be a regular, non-symlink file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(AxiomError::Config(
                    "nonce sidecar permissions are too broad; require mode 0600".into(),
                ));
            }
        }
        let data = fs::read_to_string(&path)?;
        let sidecar: NonceSidecar = serde_json::from_str(&data)
            .map_err(|e| AxiomError::Config(format!("nonce sidecar corrupt: {e}")))?;
        for (id, counters) in sidecar.keys {
            let rec = self.store.keys.get_mut(&id).ok_or_else(|| {
                AxiomError::Config(format!("nonce sidecar references unknown key {id}"))
            })?;
            rec.nonce = rec.nonce.max(counters.nonce);
            rec.rx_nonce = rec.rx_nonce.max(counters.rx_nonce);
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<()> {
        if self.ephemeral {
            // TPM-unsealed seeds must never reach disk; persist only the
            // monotonic counters needed to stop cross-restart replay.
            let Some(sidecar_path) = self.nonce_sidecar.clone() else {
                return Ok(());
            };
            let sidecar = NonceSidecar {
                keys: self
                    .store
                    .keys
                    .iter()
                    .map(|(id, rec)| {
                        (
                            id.clone(),
                            NonceSidecarRecord {
                                nonce: rec.nonce,
                                rx_nonce: rec.rx_nonce,
                            },
                        )
                    })
                    .collect(),
            };
            let data = serde_json::to_string_pretty(&sidecar)
                .map_err(|e| AxiomError::Other(e.to_string()))?;
            return write_private_file(&sidecar_path, data.as_bytes());
        }
        let data = serde_json::to_string_pretty(&self.store)
            .map_err(|e| AxiomError::Other(e.to_string()))?;
        write_private_file(&self.path, data.as_bytes())?;
        // Refresh the (mtime, len) cache from the file we just wrote so the
        // next operation does not re-read our own write. Fail closed: if the
        // freshly written store cannot be stat'ed, surface the error instead
        // of serving a stale cache.
        let meta = fs::symlink_metadata(&self.path)?;
        self.cached_meta = Some((meta.modified()?, meta.len()));
        Ok(())
    }

    pub fn generate(&mut self, key_id: &str) -> Result<[u8; PUBKEY_LEN]> {
        self.generate_versioned(key_id, 0)
    }

    pub fn generate_versioned(&mut self, key_id: &str, version: u64) -> Result<[u8; PUBKEY_LEN]> {
        // `SigningKey::from_bytes` on CSPRNG-filled entropy is exactly what
        // dalek's `generate` does internally, but entropy failure surfaces as
        // an error here instead of a panic. Never fall back to weak entropy.
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).map_err(|e| AxiomError::Crypto(format!("entropy: {e}")))?;
        let signing = SigningKey::from_bytes(&entropy);
        let seed = signing.to_bytes();
        self.store.keys.insert(
            key_id.to_string(),
            SoftKeyRecord {
                seed_hex: hex::encode(seed),
                nonce: 0,
                rx_nonce: 0,
                version,
                status: String::new(),
            },
        );
        self.persist()?;
        Ok(signing.verifying_key().to_bytes())
    }

    /// Rotate a key: generate the next version under `{base}.v{N}` without
    /// touching the existing record, so historical public keys stay exportable
    /// and previously signed material stays verifiable under the old id.
    pub fn rotate(&mut self, key_id: &str) -> Result<(String, [u8; PUBKEY_LEN])> {
        let base = match key_id.rfind(".v") {
            Some(pos) if key_id[pos + 2..].bytes().all(|b| b.is_ascii_digit()) => &key_id[..pos],
            _ => key_id,
        };
        let mut max_version = 0u64;
        for (id, rec) in &self.store.keys {
            let id_base = match id.rfind(".v") {
                Some(pos) if id[pos + 2..].bytes().all(|b| b.is_ascii_digit()) => &id[..pos],
                _ => id.as_str(),
            };
            if id_base == base {
                max_version = max_version.max(rec.version);
            }
        }
        let new_id = format!("{base}.v{}", max_version + 1);
        let pubkey = self.generate_versioned(&new_id, max_version + 1)?;
        Ok((new_id, pubkey))
    }

    /// Revoke a key: future sign/verify/nonce operations under this id fail
    /// closed. The record (and its public key) stays for enrollment/audit.
    pub fn revoke(&mut self, key_id: &str) -> Result<()> {
        let rec = self
            .store
            .keys
            .get_mut(key_id)
            .ok_or_else(|| AxiomError::Config(format!("unknown key_id {key_id}")))?;
        rec.status = "revoked".into();
        self.persist()?;
        Ok(())
    }

    /// Enrollment-audit view: (id, version, status, fingerprint) per record,
    /// including revoked keys and rotated generations.
    pub fn list_records(&self) -> Vec<(String, u64, String, String)> {
        let mut records: Vec<_> = self
            .store
            .keys
            .iter()
            .map(|(id, rec)| {
                let fp = self.fingerprint(id).unwrap_or_default();
                (id.clone(), rec.version, rec.status.clone(), fp)
            })
            .collect();
        records.sort_by(|a, b| a.0.cmp(&b.0));
        records
    }

    fn revoked_err(key_id: &str) -> AxiomError {
        AxiomError::Revoked(key_id.to_string())
    }

    fn signing_key(&self, key_id: &str) -> Result<SigningKey> {
        let rec = self
            .store
            .keys
            .get(key_id)
            .ok_or_else(|| AxiomError::Config(format!("unknown key_id {key_id}")))?;
        let bytes = hex::decode(&rec.seed_hex).map_err(|e| AxiomError::Crypto(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AxiomError::Crypto("bad seed length".into()))?;
        Ok(SigningKey::from_bytes(&arr))
    }

    pub fn public_key(&self, key_id: &str) -> Result<[u8; PUBKEY_LEN]> {
        Ok(self.signing_key(key_id)?.verifying_key().to_bytes())
    }

    pub fn fingerprint(&self, key_id: &str) -> Result<String> {
        let pk = self.public_key(key_id)?;
        let mut h = Sha256::new();
        h.update(pk);
        Ok(hex::encode(&h.finalize()[..8]))
    }

    /// Re-read the store if the file changed since we last saw it, so a revoke
    /// or rotate from another process takes effect without reopening. Fail
    /// closed: unreadable or permission-invalidated stores error, never serve
    /// stale key state.
    fn reload_if_changed(&mut self) -> Result<()> {
        if self.ephemeral {
            return Ok(());
        }
        // `symlink_metadata` is the only stat needed: NotFound is the deletion
        // case. Fail closed — serving stale in-memory keys after deletion would
        // let the next persist resurrect the file (revoked keys return).
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(AxiomError::Config(format!(
                    "key store file deleted: {}",
                    self.path.display()
                )));
            }
            Err(e) => return Err(e.into()),
        };
        let current = (meta.modified()?, meta.len());
        if self.cached_meta == Some(current) {
            // Cache hit on (mtime, len): a chmod-only weakening changes
            // neither, so the file itself must still be validated from the
            // metadata we already have (no extra stats).
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AxiomError::Config(
                    "key store must be a regular, non-symlink file".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(AxiomError::Config(
                        "key store permissions are too broad; require mode 0600".into(),
                    ));
                }
            }
            return Ok(());
        }
        validate_private_store(&self.path)?;
        let data = fs::read_to_string(&self.path)?;
        self.store = serde_json::from_str(&data).map_err(|e| AxiomError::Config(e.to_string()))?;
        self.cached_meta = Some(current);
        Ok(())
    }

    pub fn sign(&mut self, key_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        self.reload_if_changed()?;
        if self
            .store
            .keys
            .get(key_id)
            .map(SoftKeyRecord::is_revoked)
            .unwrap_or(false)
        {
            return Err(Self::revoked_err(key_id));
        }
        let sk = self.signing_key(key_id)?;
        let sig = sk.sign(payload);
        Ok(sig.to_bytes())
    }

    pub fn verify(&mut self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<bool> {
        self.reload_if_changed()?;
        if self
            .store
            .keys
            .get(key_id)
            .map(SoftKeyRecord::is_revoked)
            .unwrap_or(false)
        {
            return Err(Self::revoked_err(key_id));
        }
        let vk = self.signing_key(key_id)?.verifying_key();
        let sig_arr: [u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| AxiomError::Crypto("bad signature length".into()))?;
        let sig = Signature::from_bytes(&sig_arr);
        // verify_strict (AXIOM-SEC-017): also rejects non-canonical S and
        // small-order A/R components that plain verify may accept.
        Ok(vk.verify_strict(payload, &sig).is_ok())
    }

    pub fn verify_raw(pubkey: &[u8], payload: &[u8], signature: &[u8]) -> Result<bool> {
        let pk = validate_public_key(pubkey)?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(|e| AxiomError::Crypto(e.to_string()))?;
        let sig_arr: [u8; SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| AxiomError::Crypto("bad signature length".into()))?;
        let sig = Signature::from_bytes(&sig_arr);
        Ok(vk.verify_strict(payload, &sig).is_ok())
    }

    /// Monotonic nonce: returns next value and persists. If persistence
    /// fails, the in-memory counter is rolled back so a value is never
    /// returned without first being durable.
    pub fn next_nonce(&mut self, key_id: &str) -> Result<u64> {
        self.reload_if_changed()?;
        let (previous, next) = {
            let rec = self
                .store
                .keys
                .get_mut(key_id)
                .ok_or_else(|| AxiomError::Config(format!("unknown key_id {key_id}")))?;
            if rec.is_revoked() {
                return Err(Self::revoked_err(key_id));
            }
            let previous = rec.nonce;
            rec.nonce = rec.nonce.saturating_add(1);
            (previous, rec.nonce)
        };
        if let Err(error) = self.persist() {
            if let Some(rec) = self.store.keys.get_mut(key_id) {
                rec.nonce = previous;
            }
            return Err(error);
        }
        Ok(next)
    }

    /// Accept inbound nonce if `rx_nonce < nonce <= rx_nonce + DEFAULT_NONCE_WINDOW`.
    /// Advances the watermark durable-first; persistence failure leaves the
    /// in-memory watermark unchanged. File restore still defeats this (needs HW counter).
    pub fn check_and_advance_nonce(&mut self, key_id: &str, nonce: u64) -> Result<()> {
        self.reload_if_changed()?;
        let previous = {
            let rec = self
                .store
                .keys
                .get_mut(key_id)
                .ok_or_else(|| AxiomError::Config(format!("unknown key_id {key_id}")))?;
            if rec.is_revoked() {
                return Err(Self::revoked_err(key_id));
            }
            if nonce <= rec.rx_nonce {
                return Err(AxiomError::Replay {
                    expected: rec.rx_nonce,
                    got: nonce,
                });
            }
            let max = rec.rx_nonce.saturating_add(DEFAULT_NONCE_WINDOW);
            if nonce > max {
                return Err(AxiomError::Config(format!(
                    "nonce beyond window: rx={} window={} got={}",
                    rec.rx_nonce, DEFAULT_NONCE_WINDOW, nonce
                )));
            }
            let previous = rec.rx_nonce;
            rec.rx_nonce = nonce;
            previous
        };
        if let Err(error) = self.persist() {
            if let Some(rec) = self.store.keys.get_mut(key_id) {
                rec.rx_nonce = previous;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Current outbound nonce. Reloads a store changed by another process
    /// first, so callers never observe a stale counter after rotation,
    /// revocation, or an external write.
    pub fn current_nonce(&mut self, key_id: &str) -> Result<u64> {
        self.reload_if_changed()?;
        Ok(self
            .store
            .keys
            .get(key_id)
            .ok_or_else(|| AxiomError::Config(format!("unknown key_id {key_id}")))?
            .nonce)
    }
}

fn validate_private_store(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AxiomError::Config(
            "key store must be a regular, non-symlink file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(AxiomError::Config(
                "key store permissions are too broad; require mode 0600".into(),
            ));
        }
        let parent = private_parent(path);
        let parent_metadata = fs::symlink_metadata(parent)?;
        if parent_metadata.file_type().is_symlink()
            || !parent_metadata.is_dir()
            || parent_metadata.permissions().mode() & 0o077 != 0
        {
            return Err(AxiomError::Config(
                "key store directory must be private; require mode 0700".into(),
            ));
        }
    }
    Ok(())
}

/// Parse and validate a 32-byte Ed25519 public key (compressed point).
///
/// Used by callers that verify against provisioned public keys (operator
/// allowlists, second-host verification) so malformed entries fail at load
/// time rather than inside the command path.
pub fn validate_public_key(pubkey: &[u8]) -> Result<[u8; PUBKEY_LEN]> {
    let pk: [u8; PUBKEY_LEN] = pubkey
        .try_into()
        .map_err(|_| AxiomError::Crypto("bad pubkey length".into()))?;
    VerifyingKey::from_bytes(&pk).map_err(|e| AxiomError::Crypto(e.to_string()))?;
    Ok(pk)
}

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = private_parent(path);
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let parent_metadata = fs::symlink_metadata(parent)?;
        if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
            return Err(AxiomError::Config(
                "private file parent must be a real directory".into(),
            ));
        }
        if parent_metadata.permissions().mode() & 0o077 != 0 {
            if parent_existed {
                return Err(AxiomError::Config(
                    "private file directory permissions are too broad; require mode 0700".into(),
                ));
            }
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let file_name = path
            .file_name()
            .ok_or_else(|| AxiomError::Config("private file path has no file name".into()))?;
        let mut last_error = None;
        for _ in 0..8 {
            let temp_name = format!(
                ".{}.{}.{}.tmp",
                file_name.to_string_lossy(),
                std::process::id(),
                rand::random::<u64>()
            );
            let temp_path = parent.join(temp_name);
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path);
            let mut file = match opened {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
            drop(file);
            if let Err(error) = write_result {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
            if let Err(error) = fs::rename(&temp_path, path) {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
            File::open(parent)?.sync_all()?;
            return Ok(());
        }
        Err(last_error
            .unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "temporary key file collision",
                )
            })
            .into())
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

fn private_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

impl axiom_ports::KeyBackend for SoftKeyBackend {
    fn sign(&mut self, key_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        SoftKeyBackend::sign(self, key_id, payload)
    }

    fn verify(&mut self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<bool> {
        SoftKeyBackend::verify(self, key_id, payload, signature)
    }

    fn public_key(&self, key_id: &str) -> Result<[u8; PUBKEY_LEN]> {
        SoftKeyBackend::public_key(self, key_id)
    }

    fn fingerprint(&self, key_id: &str) -> Result<String> {
        SoftKeyBackend::fingerprint(self, key_id)
    }

    fn next_nonce(&mut self, key_id: &str) -> Result<u64> {
        SoftKeyBackend::next_nonce(self, key_id)
    }

    fn check_and_advance_nonce(&mut self, key_id: &str, nonce: u64) -> Result<()> {
        SoftKeyBackend::check_and_advance_nonce(self, key_id, nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_ports::KeyBackend;
    use axiom_types::SignPayload;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    fn store_path(root: &Path) -> PathBuf {
        root.join("keys").join("keys.json")
    }

    #[cfg(unix)]
    #[test]
    fn softkey_store_is_created_private() {
        let dir = tempdir().unwrap();
        let store_dir = dir.path().join("keys");
        let store_path = store_dir.join("keys.json");

        SoftKeyBackend::open(&store_path).unwrap();

        assert_eq!(
            std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&store_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn softkey_rejects_group_or_world_readable_store() {
        let dir = tempdir().unwrap();
        let store_path = store_path(dir.path());
        SoftKeyBackend::open(&store_path).unwrap();
        std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let result = SoftKeyBackend::open(&store_path);

        assert!(result.is_err(), "insecure key-store mode must be rejected");
    }

    #[test]
    fn sign_verify_roundtrip() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let payload = b"hello axiom";
        let sig = KeyBackend::sign(&mut backend, DEFAULT_KEY_ID, payload).unwrap();
        assert!(KeyBackend::verify(&mut backend, DEFAULT_KEY_ID, payload, &sig).unwrap());
        let mut bad = payload.to_vec();
        bad[0] ^= 0xff;
        assert!(!KeyBackend::verify(&mut backend, DEFAULT_KEY_ID, &bad, &sig).unwrap());
    }

    #[test]
    fn nonce_monotonic_rejects_replay() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let n1 = KeyBackend::next_nonce(&mut backend, DEFAULT_KEY_ID).unwrap();
        assert_eq!(n1, 1);
        KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 5).unwrap();
        assert!(KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 5).is_err());
        assert!(KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 3).is_err());
        KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 6).unwrap();
    }

    #[test]
    fn current_nonce_reloads_external_update() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut writer = SoftKeyBackend::open(&path).unwrap();
        // Second backend caches the store as it is now (nonce 0).
        let mut reader = SoftKeyBackend::open(&path).unwrap();
        KeyBackend::next_nonce(&mut writer, DEFAULT_KEY_ID).unwrap();

        // Simulate a later external write with a clearly different length so
        // the (mtime, len) cache must miss even on coarse-timestamp filesystems.
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        raw["keys"][DEFAULT_KEY_ID]["nonce"] = serde_json::json!(424242);
        fs::write(&path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

        assert_eq!(
            reader.current_nonce(DEFAULT_KEY_ID).unwrap(),
            424242,
            "current_nonce must reload the store before reading"
        );
    }

    #[test]
    fn nonce_window_accepts_within_and_rejects_beyond() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        // rx=0: accept rx+1
        KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 1).unwrap();
        // accept at far edge of window from current rx
        let edge = 1 + DEFAULT_NONCE_WINDOW;
        KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, edge).unwrap();
        // replay of watermark
        assert!(KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, edge).is_err());
        // too far ahead
        assert!(KeyBackend::check_and_advance_nonce(
            &mut backend,
            DEFAULT_KEY_ID,
            edge + DEFAULT_NONCE_WINDOW + 1
        )
        .is_err());
        // next sequential still ok
        KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, edge + 1).unwrap();
    }

    #[test]
    fn euf_style_sign_payload() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let nonce = KeyBackend::next_nonce(&mut backend, DEFAULT_KEY_ID).unwrap();
        let sp = SignPayload {
            message: b"MAVLINK_ARM".to_vec(),
            nonce,
            device_id: "uav-001".into(),
            timestamp_unix: 1_700_000_000,
        };
        let encoded = sp.encode();
        let sig = KeyBackend::sign(&mut backend, DEFAULT_KEY_ID, &encoded).unwrap();
        assert!(KeyBackend::verify(&mut backend, DEFAULT_KEY_ID, &encoded, &sig).unwrap());
        let mut tampered = sp.clone();
        tampered.message = b"MAVLINK_DISARM".to_vec();
        assert!(
            !KeyBackend::verify(&mut backend, DEFAULT_KEY_ID, &tampered.encode(), &sig).unwrap()
        );
    }

    #[test]
    fn key_rotation_preserves_old_public_key() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let old_pub = KeyBackend::public_key(&backend, ANCHOR_KEY_ID).unwrap();
        let old_nonce = KeyBackend::next_nonce(&mut backend, ANCHOR_KEY_ID).unwrap();
        let old_sp = SignPayload {
            message: b"anchor-batch-1".to_vec(),
            nonce: old_nonce,
            device_id: "uav-001".into(),
            timestamp_unix: 1_700_000_000,
        };
        let old_sig = KeyBackend::sign(&mut backend, ANCHOR_KEY_ID, &old_sp.encode()).unwrap();

        let (new_id, new_pub) = backend.rotate(ANCHOR_KEY_ID).unwrap();
        assert_ne!(new_id, ANCHOR_KEY_ID);
        assert_ne!(old_pub, new_pub);

        // The active key signs new material; old material still verifies with
        // the archived (pre-rotation) public key.
        KeyBackend::next_nonce(&mut backend, &new_id).unwrap();
        let new_sig = KeyBackend::sign(&mut backend, &new_id, &old_sp.encode()).unwrap();
        assert!(KeyBackend::verify(&mut backend, &new_id, &old_sp.encode(), &new_sig).unwrap());
        assert!(
            KeyBackend::verify(&mut backend, ANCHOR_KEY_ID, &old_sp.encode(), &old_sig).unwrap()
        );
        // Public-key export for enrollment still distinguishes the generations.
        assert_eq!(KeyBackend::public_key(&backend, &new_id).unwrap(), new_pub);
        assert_eq!(
            KeyBackend::public_key(&backend, ANCHOR_KEY_ID).unwrap(),
            old_pub
        );
    }

    #[test]
    fn revoked_key_cannot_sign() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        backend.revoke(ANCHOR_KEY_ID).unwrap();
        assert!(matches!(
            KeyBackend::next_nonce(&mut backend, ANCHOR_KEY_ID),
            Err(AxiomError::Revoked(_))
        ));
        assert!(matches!(
            KeyBackend::sign(&mut backend, ANCHOR_KEY_ID, b"x"),
            Err(AxiomError::Revoked(_))
        ));
        // Revocation also blocks inbound verification under the revoked key;
        // public-key export keeps working for enrollment records.
        let pub_key = KeyBackend::public_key(&backend, ANCHOR_KEY_ID).unwrap();
        assert_eq!(pub_key.len(), PUBKEY_LEN);
        assert!(KeyBackend::verify(&mut backend, ANCHOR_KEY_ID, b"x", &[0u8; 64]).is_err());
    }

    #[test]
    fn legacy_store_without_new_fields_loads() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        // Pre-rotation record shape: only the original three fields. Seed is
        // the RFC 8032 test vector key.
        std::fs::write(
            &path,
            r#"{"keys": {"anchor_signing": {"seed_hex": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "nonce": 3, "rx_nonce": 1}}}"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let mut backend = SoftKeyBackend::open(&path).unwrap();
        let sig = KeyBackend::sign(&mut backend, ANCHOR_KEY_ID, b"legacy-material").unwrap();
        assert!(KeyBackend::verify(&mut backend, ANCHOR_KEY_ID, b"legacy-material", &sig).unwrap());
        // Legacy record maps to version 0 (unversioned) and active status.
        let nonce = KeyBackend::next_nonce(&mut backend, ANCHOR_KEY_ID).unwrap();
        assert_eq!(nonce, 4); // continues the persisted outbound counter
        let (rotated_id, _) = backend.rotate(ANCHOR_KEY_ID).unwrap();
        assert_eq!(rotated_id, "anchor_signing.v1");
    }

    #[test]
    fn revocation_visible_to_running_consumer() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut a = SoftKeyBackend::open(&path).unwrap();
        let mut b = SoftKeyBackend::open(&path).unwrap();
        b.revoke(ANCHOR_KEY_ID).unwrap();
        // A never reopens: the next signing-relevant operation must observe
        // the revocation from the store file, not its stale in-memory copy.
        assert!(matches!(
            KeyBackend::sign(&mut a, ANCHOR_KEY_ID, b"x"),
            Err(AxiomError::Revoked(_))
        ));
        assert!(matches!(
            KeyBackend::next_nonce(&mut a, ANCHOR_KEY_ID),
            Err(AxiomError::Revoked(_))
        ));
    }

    #[test]
    fn rotation_visible_to_running_consumer() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut a = SoftKeyBackend::open(&path).unwrap();
        let mut b = SoftKeyBackend::open(&path).unwrap();
        let (new_id, _) = b.rotate(ANCHOR_KEY_ID).unwrap();
        // A sees the rotated generation without reopening.
        let sig = KeyBackend::sign(&mut a, &new_id, b"post-rotation").unwrap();
        assert!(KeyBackend::verify(&mut a, &new_id, b"post-rotation", &sig).unwrap());
    }

    #[test]
    fn persist_refreshes_cache_meta() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut backend = SoftKeyBackend::open(&path).unwrap();
        // next_nonce persists; the cache must then match the freshly written
        // file so the next operation does not re-read our own write.
        KeyBackend::next_nonce(&mut backend, DEFAULT_KEY_ID).unwrap();
        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            backend.cached_meta,
            Some((meta.modified().unwrap(), meta.len())),
            "persist must refresh cached_meta to the store file it just wrote"
        );
    }

    #[test]
    fn deleted_store_fails_closed() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut backend = SoftKeyBackend::open(&path).unwrap();
        assert!(path.exists());
        fs::remove_file(&path).unwrap();

        // A deleted store must fail closed, not serve stale in-memory keys —
        // otherwise the next persist resurrects the file (revoked keys return).
        assert!(
            KeyBackend::sign(&mut backend, DEFAULT_KEY_ID, b"x").is_err(),
            "signing against a deleted store must fail closed"
        );
        assert!(
            !path.exists(),
            "failed operation must not resurrect the deleted store"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reload_cache_hit_validates_file_permissions() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        let mut backend = SoftKeyBackend::open(&path).unwrap();
        // chmod only: mtime and len are unchanged, so the next operation takes
        // the cache-hit early return — it must still fail closed on weak perms
        // (a fresh open() would refuse this store).
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            KeyBackend::next_nonce(&mut backend, DEFAULT_KEY_ID).is_err(),
            "cache hit must not bypass file-permission validation"
        );
    }

    #[test]
    fn open_readonly_never_creates_keys() {
        let dir = tempdir().unwrap();
        let path = store_path(dir.path());
        // Missing store: read-only inspection must fail and create nothing.
        assert!(SoftKeyBackend::open_readonly(&path).is_err());
        assert!(
            !path.exists(),
            "read-only inspection must not create a key store"
        );

        // Existing store: read-only inspection lists records and leaves the
        // store file (mtime, len) untouched.
        let mut writer = SoftKeyBackend::open(&path).unwrap();
        writer.revoke(ANCHOR_KEY_ID).unwrap();
        let before = fs::symlink_metadata(&path).unwrap();
        let before_meta = (before.modified().unwrap(), before.len());

        let ro = SoftKeyBackend::open_readonly(&path).unwrap();
        assert!(
            !ro.list_records().is_empty(),
            "read-only inspection must surface the existing records"
        );
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            before_meta,
            (after.modified().unwrap(), after.len()),
            "read-only inspection must not modify the store file"
        );
    }

    #[test]
    fn list_records_includes_revoked_and_versions() {
        let dir = tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let (new_id, new_pub) = backend.rotate(ANCHOR_KEY_ID).unwrap();
        backend.revoke(ANCHOR_KEY_ID).unwrap();

        let records = backend.list_records();
        let anchor_v0 = records
            .iter()
            .find(|(id, _, _, _)| id == ANCHOR_KEY_ID)
            .expect("revoked anchor_signing must be listed");
        assert_eq!(anchor_v0.1, 0);
        assert_eq!(anchor_v0.2, "revoked");
        let anchor_v1 = records
            .iter()
            .find(|(id, _, _, _)| id == &new_id)
            .expect("rotated anchor_signing.v1 must be listed");
        assert_eq!(anchor_v1.1, 1);
        assert_eq!(anchor_v1.2, "");
        assert_eq!(anchor_v1.3, backend.fingerprint(&new_id).unwrap());
        // Fingerprint binds the record to its public key (enrollment identity).
        let expect_fp = {
            let mut h = Sha256::new();
            h.update(new_pub);
            hex::encode(&h.finalize()[..8])
        };
        assert_eq!(anchor_v1.3, expect_fp);
    }

    // --- AXIOM-SEC-017: strict verification rejects non-canonical S ---

    #[test]
    fn sec017_verify_raw_rejects_noncanonical_s() {
        // Group order L (little-endian): S + L is a malleated signature over
        // the same message that a cofactored/plain check can accept;
        // verify_strict must refuse it because S' >= L is non-canonical.
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let dir = tempfile::tempdir().unwrap();
        let mut backend = SoftKeyBackend::open(store_path(dir.path())).unwrap();
        let payload = b"strictness";
        let sig = backend.sign(DEFAULT_KEY_ID, payload).unwrap();
        let pk = backend.public_key(DEFAULT_KEY_ID).unwrap();
        assert!(SoftKeyBackend::verify_raw(&pk, payload, &sig).unwrap());

        let mut malleated = sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = malleated[32 + i] as u16 + L_LE[i] as u16 + carry;
            malleated[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_ne!(malleated, sig);
        assert!(
            !SoftKeyBackend::verify_raw(&pk, payload, &malleated).unwrap(),
            "non-canonical S must be rejected"
        );
        // The KeyBackend::verify path (strict now) agrees on both.
        assert!(backend.verify(DEFAULT_KEY_ID, payload, &sig).unwrap());
        assert!(!backend.verify(DEFAULT_KEY_ID, payload, &malleated).unwrap());
    }
}
