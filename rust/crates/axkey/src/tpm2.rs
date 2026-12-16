//! TPM 2.0 sealed softkey store — Ed25519 stays in software after unseal.
//!
//! Lab/CI: set `AXIOM_TPM_SIM=1` and `AXIOM_TPM_SIM_SECRET` (64 hex chars = 32 bytes).
//! **Not for production.** Production uses a real TPM (`/dev/tpmrm0`) and ESAPI seal/load/unseal.
#![cfg(any(feature = "tpm2", feature = "tpm2-esapi"))]

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(feature = "tpm2")]
use aes_gcm::aead::{Aead, KeyInit};
#[cfg(feature = "tpm2")]
use aes_gcm::{Aes256Gcm, Nonce};
use axiom_ports::KeyBackend;
use axiom_types::{AxiomError, Result, PUBKEY_LEN, SIGNATURE_LEN};

use crate::softkey::SoftKeyBackend;

#[cfg(feature = "tpm2")]
const MAGIC_SIM: &[u8; 6] = b"AXSIM1";
#[cfg(feature = "tpm2-esapi")]
const MAGIC_TPM: &[u8; 6] = b"AXTPM1";
const TPM_DEVICE: &str = "/dev/tpmrm0";
#[cfg(feature = "tpm2")]
const GCM_NONCE_LEN: usize = 12;

pub struct Tpm2KeyBackend {
    inner: SoftKeyBackend,
}

impl Tpm2KeyBackend {
    pub fn open(sealed_path: impl AsRef<Path>) -> Result<Self> {
        let sealed_path = sealed_path.as_ref();
        #[cfg(feature = "tpm2-esapi")]
        let plaintext = {
            if !tpm_device_available() {
                return Err(AxiomError::Config(format!(
                    "TPM device missing ({TPM_DEVICE})"
                )));
            }
            tpm_unseal(sealed_path)?
        };
        #[cfg(all(feature = "tpm2", not(feature = "tpm2-esapi")))]
        let plaintext = if tpm_sim_enabled() {
            sim_unseal(sealed_path)?
        } else {
            return Err(AxiomError::Config(format!(
                "TPM hardware requires tpm2-esapi; attach {TPM_DEVICE}"
            )));
        };
        let json = std::str::from_utf8(&plaintext)
            .map_err(|e| AxiomError::Crypto(format!("sealed payload not UTF-8: {e}")))?;
        let inner = SoftKeyBackend::from_json_volatile_with_nonce_sidecar(
            json,
            &nonce_sidecar_path(sealed_path),
        )?;
        Ok(Self { inner })
    }

    /// Seal existing softkey JSON to `sealed_path` (lab provision).
    pub fn provision_from_softkey(softkey_path: &Path, sealed_path: &Path) -> Result<()> {
        let json = fs::read_to_string(softkey_path)?;
        let _parsed: serde_json::Value =
            serde_json::from_str(&json).map_err(|e| AxiomError::Config(e.to_string()))?;
        #[cfg(feature = "tpm2-esapi")]
        {
            if !tpm_device_available() {
                return Err(AxiomError::Config(format!(
                    "TPM device missing ({TPM_DEVICE})"
                )));
            }
            tpm_seal(sealed_path, json.as_bytes())?;
        }
        #[cfg(all(feature = "tpm2", not(feature = "tpm2-esapi")))]
        {
            if !tpm_sim_enabled() {
                return Err(AxiomError::Config(format!(
                    "TPM hardware requires tpm2-esapi; attach {TPM_DEVICE}"
                )));
            }
            sim_seal(sealed_path, json.as_bytes())?;
        }
        Ok(())
    }
}

/// Sidecar path for the durable nonce watermark: `<sealed>.nonce`.
fn nonce_sidecar_path(sealed_path: &Path) -> PathBuf {
    let mut path = sealed_path.as_os_str().to_owned();
    path.push(".nonce");
    PathBuf::from(path)
}

impl KeyBackend for Tpm2KeyBackend {
    fn sign(&mut self, key_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        self.inner.sign(key_id, payload)
    }

    fn verify(&mut self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<bool> {
        self.inner.verify(key_id, payload, signature)
    }

    fn public_key(&self, key_id: &str) -> Result<[u8; PUBKEY_LEN]> {
        self.inner.public_key(key_id)
    }

    fn fingerprint(&self, key_id: &str) -> Result<String> {
        self.inner.fingerprint(key_id)
    }

    fn next_nonce(&mut self, key_id: &str) -> Result<u64> {
        self.inner.next_nonce(key_id)
    }

    fn check_and_advance_nonce(&mut self, key_id: &str, nonce: u64) -> Result<()> {
        self.inner.check_and_advance_nonce(key_id, nonce)
    }
}

#[cfg(feature = "tpm2")]
fn tpm_sim_enabled() -> bool {
    std::env::var("AXIOM_TPM_SIM").ok().as_deref() == Some("1")
}

#[cfg(feature = "tpm2-esapi")]
fn tpm_device_available() -> bool {
    Path::new(TPM_DEVICE).exists()
}

#[cfg(feature = "tpm2")]
fn sim_secret_key() -> Result<[u8; 32]> {
    let hex_secret = std::env::var("AXIOM_TPM_SIM_SECRET").map_err(|_| {
        AxiomError::Config("AXIOM_TPM_SIM=1 requires AXIOM_TPM_SIM_SECRET (64 hex chars)".into())
    })?;
    let bytes = hex::decode(hex_secret.trim())
        .map_err(|e| AxiomError::Config(format!("AXIOM_TPM_SIM_SECRET invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| AxiomError::Config("AXIOM_TPM_SIM_SECRET must be 32 bytes (64 hex)".into()))
}

#[cfg(feature = "tpm2")]
fn sim_seal(path: &Path, plaintext: &[u8]) -> Result<()> {
    let key = sim_secret_key()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| AxiomError::Crypto(format!("AES key: {e}")))?;
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| AxiomError::Crypto(format!("AES-GCM seal: {e}")))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = Vec::with_capacity(MAGIC_SIM.len() + GCM_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC_SIM);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    crate::softkey::write_private_file(path, &out)?;
    Ok(())
}

#[cfg(feature = "tpm2")]
fn sim_unseal(path: &Path) -> Result<Vec<u8>> {
    let blob = fs::read(path)?;
    if blob.len() < MAGIC_SIM.len() + GCM_NONCE_LEN + 16 {
        return Err(AxiomError::Crypto("sealed blob too short (sim)".into()));
    }
    if &blob[..MAGIC_SIM.len()] != MAGIC_SIM {
        return Err(AxiomError::Crypto(
            "sealed blob magic mismatch (expected sim)".into(),
        ));
    }
    let key = sim_secret_key()?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| AxiomError::Crypto(format!("AES key: {e}")))?;
    let nonce = Nonce::from_slice(&blob[MAGIC_SIM.len()..MAGIC_SIM.len() + GCM_NONCE_LEN]);
    let ct = &blob[MAGIC_SIM.len() + GCM_NONCE_LEN..];
    cipher
        .decrypt(nonce, ct)
        .map_err(|e| AxiomError::Crypto(format!("AES-GCM unseal: {e}")))
}

#[cfg(feature = "tpm2-esapi")]
#[cfg(feature = "tpm2-esapi")]
fn append_u32_be(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

#[cfg(feature = "tpm2-esapi")]
fn read_u32_be(data: &[u8], off: &mut usize) -> Result<usize> {
    if *off + 4 > data.len() {
        return Err(AxiomError::Crypto("truncated TPM sealed blob".into()));
    }
    let len = u32::from_be_bytes(data[*off..*off + 4].try_into().unwrap()) as usize;
    *off += 4;
    Ok(len)
}

#[cfg(feature = "tpm2-esapi")]
fn tpm_seal(path: &Path, plaintext: &[u8]) -> Result<()> {
    use tss_esapi::{
        interface_types::key_bits::RsaKeyBits, structures::SensitiveData, traits::Marshall, utils,
    };

    let mut ctx = tpm_esapi_context()?;
    start_auth_session(&mut ctx)?;

    let parent_pub = utils::create_restricted_decryption_rsa_public(
        tss_esapi::abstraction::cipher::Cipher::aes_256_cfb()
            .try_into()
            .map_err(|e| AxiomError::Crypto(format!("symmetric cipher: {e}")))?,
        RsaKeyBits::Rsa2048,
        Default::default(),
    )
    .map_err(|e| AxiomError::Crypto(format!("parent public: {e}")))?;

    let primary = ctx
        .create_primary(
            tss_esapi::interface_types::resource_handles::Hierarchy::Owner,
            parent_pub,
            None,
            None,
            None,
            None,
        )
        .map_err(|e| AxiomError::Crypto(format!("TPM create_primary: {e}")))?;

    let parent_ctx = ctx
        .context_save(primary.key_handle.into())
        .map_err(|e| AxiomError::Crypto(format!("TPM context_save parent: {e}")))?;

    let seal_pub = seal_object_public()?;
    let sensitive = SensitiveData::try_from(plaintext)
        .map_err(|e| AxiomError::Crypto(format!("TPM sensitive data: {e}")))?;

    let sealed = ctx
        .create(
            primary.key_handle,
            seal_pub,
            None,
            Some(sensitive),
            None,
            None,
        )
        .map_err(|e| AxiomError::Crypto(format!("TPM create sealed object: {e}")))?;

    let parent_ctx_bytes = serde_json::to_vec(&parent_ctx)
        .map_err(|e| AxiomError::Crypto(format!("serialize parent ctx: {e}")))?;
    let seal_priv_bytes = sealed.out_private.value().to_vec();
    let seal_pub_bytes = sealed
        .out_public
        .marshall()
        .map_err(|e| AxiomError::Crypto(format!("marshall seal public: {e}")))?;

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC_TPM);
    append_u32_be(&mut out, parent_ctx_bytes.len());
    out.extend_from_slice(&parent_ctx_bytes);
    append_u32_be(&mut out, seal_priv_bytes.len());
    out.extend_from_slice(&seal_priv_bytes);
    append_u32_be(&mut out, seal_pub_bytes.len());
    out.extend_from_slice(&seal_pub_bytes);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    crate::softkey::write_private_file(path, &out)?;
    Ok(())
}

#[cfg(feature = "tpm2-esapi")]
fn tpm_unseal(path: &Path) -> Result<Vec<u8>> {
    use tss_esapi::{
        handles::ObjectHandle,
        structures::{Private, Public, SensitiveData},
        traits::UnMarshall,
        utils::TpmsContext,
    };

    let blob = fs::read(path)?;
    if blob.len() < MAGIC_TPM.len() + 12 {
        return Err(AxiomError::Crypto("sealed blob too short (tpm)".into()));
    }
    if &blob[..MAGIC_TPM.len()] != MAGIC_TPM {
        return Err(AxiomError::Crypto(
            "sealed blob magic mismatch (expected tpm)".into(),
        ));
    }

    let mut off = MAGIC_TPM.len();
    let parent_len = read_u32_be(&blob, &mut off)?;
    let parent_end = off
        .checked_add(parent_len)
        .ok_or_else(|| AxiomError::Crypto("TPM blob length overflow".into()))?;
    if parent_end > blob.len() {
        return Err(AxiomError::Crypto(
            "truncated parent ctx in TPM blob".into(),
        ));
    }
    let parent_ctx_bytes = &blob[off..parent_end];
    off = parent_end;

    let seal_priv_len = read_u32_be(&blob, &mut off)?;
    let seal_priv_end = off
        .checked_add(seal_priv_len)
        .ok_or_else(|| AxiomError::Crypto("TPM blob length overflow".into()))?;
    if seal_priv_end > blob.len() {
        return Err(AxiomError::Crypto(
            "truncated seal private in TPM blob".into(),
        ));
    }
    let seal_priv_bytes = &blob[off..seal_priv_end];
    off = seal_priv_end;

    let seal_pub_len = read_u32_be(&blob, &mut off)?;
    let seal_pub_end = off
        .checked_add(seal_pub_len)
        .ok_or_else(|| AxiomError::Crypto("TPM blob length overflow".into()))?;
    if seal_pub_end > blob.len() {
        return Err(AxiomError::Crypto(
            "truncated seal public in TPM blob".into(),
        ));
    }
    let seal_pub_bytes = &blob[off..seal_pub_end];

    let parent_ctx: TpmsContext = serde_json::from_slice(parent_ctx_bytes)
        .map_err(|e| AxiomError::Crypto(format!("deserialize parent ctx: {e}")))?;
    let seal_private = Private::try_from(seal_priv_bytes)
        .map_err(|e| AxiomError::Crypto(format!("parse seal private: {e}")))?;
    let seal_public = Public::unmarshall(seal_pub_bytes)
        .map_err(|e| AxiomError::Crypto(format!("unmarshall seal public: {e}")))?;

    let mut ctx = tpm_esapi_context()?;
    start_auth_session(&mut ctx)?;

    let parent_handle: ObjectHandle = ctx
        .context_load(parent_ctx)
        .map_err(|e| AxiomError::Crypto(format!("TPM context_load parent: {e}")))?;

    let sealed_handle = ctx
        .load(parent_handle.into(), seal_private, seal_public)
        .map_err(|e| AxiomError::Crypto(format!("TPM load sealed object: {e}")))?;

    let data: SensitiveData = ctx
        .unseal(sealed_handle.into())
        .map_err(|e| AxiomError::Crypto(format!("TPM unseal: {e}")))?;

    Ok(data.value().to_vec())
}

#[cfg(feature = "tpm2-esapi")]
fn seal_object_public() -> Result<tss_esapi::structures::Public> {
    use tss_esapi::{
        attributes::ObjectAttributesBuilder,
        interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm},
        structures::{KeyedHashScheme, PublicBuilder, PublicKeyedHashParameters},
    };

    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(true)
        .build()
        .map_err(|e| AxiomError::Crypto(format!("seal object attrs: {e}")))?;

    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(tss_esapi::structures::Digest::default())
        .build()
        .map_err(|e| AxiomError::Crypto(format!("seal object public: {e}")))
}

#[cfg(feature = "tpm2-esapi")]
fn tpm_esapi_context() -> Result<tss_esapi::Context> {
    use std::str::FromStr as _;
    use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};

    let tcti = match TctiNameConf::from_environment_variable() {
        Ok(c) => c,
        Err(_) => TctiNameConf::Device(
            DeviceConfig::from_str(TPM_DEVICE)
                .map_err(|e| AxiomError::Crypto(format!("TCTI device config: {e}")))?,
        ),
    };
    tss_esapi::Context::new(tcti).map_err(|e| {
        AxiomError::Crypto(format!(
            "TPM ESAPI context (need {TPM_DEVICE} or TSS TCTI env): {e}"
        ))
    })
}

#[cfg(feature = "tpm2-esapi")]
fn start_auth_session(ctx: &mut tss_esapi::Context) -> Result<()> {
    use tss_esapi::{
        attributes::SessionAttributesBuilder, constants::SessionType,
        interface_types::algorithm::HashingAlgorithm, structures::SymmetricDefinition,
    };

    let session = ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_256_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| AxiomError::Crypto(format!("TPM start_auth_session: {e}")))?
        .ok_or_else(|| AxiomError::Crypto("TPM auth session unavailable".into()))?;

    let (session_attributes, session_attributes_mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    ctx.tr_sess_set_attributes(session, session_attributes, session_attributes_mask)
        .map_err(|e| AxiomError::Crypto(format!("TPM session attributes: {e}")))?;
    ctx.set_sessions((Some(session), None, None));
    Ok(())
}

#[cfg(all(test, feature = "tpm2"))]
mod tests {
    use super::*;
    use crate::softkey::DEFAULT_KEY_ID;
    use axiom_ports::KeyBackend;
    use std::sync::Mutex;
    use tempfile::tempdir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn tpm_sim_roundtrip_sign() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_TPM_SIM", "1");
        std::env::set_var(
            "AXIOM_TPM_SIM_SECRET",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        );

        let dir = tempdir().unwrap();
        let softkey = dir.path().join("keys").join("softkey.json");
        let sealed = dir.path().join("keys").join("sealed.bin");

        let _sk = SoftKeyBackend::open(&softkey).unwrap();
        Tpm2KeyBackend::provision_from_softkey(&softkey, &sealed).unwrap();

        let mut backend = Tpm2KeyBackend::open(&sealed).unwrap();
        let payload = b"gate-c tpm2 sim";
        let sig = KeyBackend::sign(&mut backend, DEFAULT_KEY_ID, payload).unwrap();
        assert!(KeyBackend::verify(&mut backend, DEFAULT_KEY_ID, payload, &sig).unwrap());

        std::env::remove_var("AXIOM_TPM_SIM");
        std::env::remove_var("AXIOM_TPM_SIM_SECRET");
    }

    #[test]
    fn tpm_fail_closed_without_sim() {
        if Path::new(TPM_DEVICE).exists() && cfg!(feature = "tpm2-esapi") {
            return;
        }

        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_TPM_SIM");
        std::env::remove_var("AXIOM_TPM_SIM_SECRET");

        let dir = tempdir().unwrap();
        let softkey = dir.path().join("keys").join("softkey.json");
        let sealed = dir.path().join("missing-parent/sealed.bin");
        let _sk = SoftKeyBackend::open(&softkey).unwrap();

        let prov_err = Tpm2KeyBackend::provision_from_softkey(&softkey, &sealed).unwrap_err();
        let prov_msg = prov_err.to_string();
        assert!(
            prov_msg.contains("TPM") || prov_msg.contains("sim"),
            "provision error should mention TPM or sim: {prov_msg}"
        );

        let open_err = match Tpm2KeyBackend::open(&sealed) {
            Err(e) => e,
            Ok(_) => panic!("open without sim should fail-closed"),
        };
        let open_msg = open_err.to_string();
        assert!(
            open_msg.contains("TPM") || open_msg.contains("sim"),
            "open error should mention TPM or sim: {open_msg}"
        );
    }

    const SIM_SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// Run `f` with the simulator environment configured, then restore it even
    /// when the assertion fails.
    fn with_sim<T>(f: impl FnOnce() -> T) -> T {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_TPM_SIM", "1");
        std::env::set_var("AXIOM_TPM_SIM_SECRET", SIM_SECRET);
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                std::env::remove_var("AXIOM_TPM_SIM");
                std::env::remove_var("AXIOM_TPM_SIM_SECRET");
            }
        }
        let _reset = Reset;
        f()
    }

    fn provision_sealed(dir: &Path) -> PathBuf {
        let softkey = dir.join("keys").join("softkey.json");
        let sealed = dir.join("keys").join("tpm-sealed.bin");
        drop(SoftKeyBackend::open(&softkey).unwrap());
        Tpm2KeyBackend::provision_from_softkey(&softkey, &sealed).unwrap();
        sealed
    }

    #[test]
    fn tpm_replay_after_reopen_rejected() {
        with_sim(|| {
            let dir = tempdir().unwrap();
            let sealed = provision_sealed(dir.path());

            let mut first = Tpm2KeyBackend::open(&sealed).unwrap();
            KeyBackend::check_and_advance_nonce(&mut first, DEFAULT_KEY_ID, 5).unwrap();
            assert!(
                KeyBackend::check_and_advance_nonce(&mut first, DEFAULT_KEY_ID, 5).is_err(),
                "replay must be rejected in-process"
            );
            drop(first); // daemon restart / reboot

            let mut second = Tpm2KeyBackend::open(&sealed).unwrap();
            assert!(
                KeyBackend::check_and_advance_nonce(&mut second, DEFAULT_KEY_ID, 5).is_err(),
                "nonce 5 must stay rejected after reopen (durable watermark)"
            );
            KeyBackend::check_and_advance_nonce(&mut second, DEFAULT_KEY_ID, 6).unwrap();
        });
    }

    #[test]
    fn tpm_outbound_nonce_continues_across_reopen() {
        with_sim(|| {
            let dir = tempdir().unwrap();
            let sealed = provision_sealed(dir.path());

            let mut first = Tpm2KeyBackend::open(&sealed).unwrap();
            assert_eq!(
                KeyBackend::next_nonce(&mut first, DEFAULT_KEY_ID).unwrap(),
                1
            );
            drop(first);

            let mut second = Tpm2KeyBackend::open(&sealed).unwrap();
            assert_eq!(
                KeyBackend::next_nonce(&mut second, DEFAULT_KEY_ID).unwrap(),
                2
            );
        });
    }

    #[test]
    fn tpm_corrupt_nonce_sidecar_fails_closed() {
        with_sim(|| {
            let dir = tempdir().unwrap();
            let sealed = provision_sealed(dir.path());
            let mut first = Tpm2KeyBackend::open(&sealed).unwrap();
            KeyBackend::check_and_advance_nonce(&mut first, DEFAULT_KEY_ID, 5).unwrap();
            drop(first);

            let sidecar = nonce_sidecar_path(&sealed);
            std::fs::write(&sidecar, b"not-json").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert!(
                Tpm2KeyBackend::open(&sealed).is_err(),
                "corrupt nonce sidecar must fail closed, never reset to zero"
            );
        });
    }

    #[test]
    fn tpm_persist_failure_does_not_advance_watermark() {
        with_sim(|| {
            let dir = tempdir().unwrap();
            let sealed = provision_sealed(dir.path());
            let mut backend = Tpm2KeyBackend::open(&sealed).unwrap();
            KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 5).unwrap();

            // Make the sidecar parent un-writable by replacing it with a file.
            let parent = sealed.parent().unwrap().to_path_buf();
            std::fs::remove_dir_all(&parent).unwrap();
            std::fs::write(&parent, b"not-a-directory").unwrap();
            assert!(
                KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 6).is_err(),
                "persist failure must surface"
            );

            std::fs::remove_file(&parent).unwrap();
            std::fs::create_dir(&parent).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            // The failed advance must not have moved the in-memory watermark.
            KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 6).unwrap();
            assert!(
                KeyBackend::check_and_advance_nonce(&mut backend, DEFAULT_KEY_ID, 5).is_err(),
                "watermark must be 6 after the retry"
            );
        });
    }
}
