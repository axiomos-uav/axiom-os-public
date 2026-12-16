//! `IpcKeyBackend` — a [`KeyBackend`] client that talks to the axkey daemon
//! over its Unix socket (AXIOM-SEC-012).
//!
//! After SEC-012 the axkey daemon is the only process that opens the key
//! store (softkey file or TPM). axsign and axld hold no key material and no
//! store path: they construct this client with the daemon socket path and
//! every sign/verify/nonce operation crosses the socket, where the daemon
//! enforces its per-key peer-UID ACL (`crate::acl`).

use std::path::{Path, PathBuf};

use axiom_ipc::{request, AxkeyRequest, AxkeyResponse, AXKEY_SOCKET};
use axiom_ports::KeyBackend;
use axiom_types::{AxiomError, Result, PUBKEY_LEN, SIGNATURE_LEN};

#[derive(Debug, Clone, Default)]
struct Resp {
    signature_hex: Option<String>,
    pubkey_hex: Option<String>,
    fingerprint: Option<String>,
    nonce: Option<u64>,
    valid: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct IpcKeyBackend {
    socket: PathBuf,
}

impl IpcKeyBackend {
    pub fn new(socket: impl AsRef<Path>) -> Self {
        Self {
            socket: socket.as_ref().to_path_buf(),
        }
    }

    pub fn with_default_socket() -> Self {
        Self::new(AXKEY_SOCKET)
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    fn call(&self, req: AxkeyRequest) -> Result<Resp> {
        let resp: AxkeyResponse = request(&self.socket, &req)?;
        match resp {
            AxkeyResponse::Err { message } => Err(AxiomError::Ipc(message)),
            AxkeyResponse::Ok {
                signature_hex,
                pubkey_hex,
                fingerprint,
                nonce,
                valid,
            } => Ok(Resp {
                signature_hex,
                pubkey_hex,
                fingerprint,
                nonce,
                valid,
            }),
        }
    }
}

/// Rebuild the typed nonce errors the in-process backends return, from the
/// daemon's error string, so callers matching on `AxiomError::Replay` /
/// "nonce beyond window" keep identical behaviour over IPC.
fn map_nonce_error(message: &str) -> AxiomError {
    if let Some(rest) = message.strip_prefix("invalid nonce:") {
        let mut numbers = rest
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u64>().ok());
        if let (Some(expected), Some(got)) = (numbers.next(), numbers.next()) {
            return AxiomError::Replay { expected, got };
        }
    }
    if message.contains("nonce beyond window") {
        return AxiomError::Config(message.to_string());
    }
    AxiomError::Ipc(message.to_string())
}

impl KeyBackend for IpcKeyBackend {
    fn sign(&mut self, key_id: &str, payload: &[u8]) -> Result<[u8; SIGNATURE_LEN]> {
        let resp = self.call(AxkeyRequest::Sign {
            payload_hex: axiom_ipc::hex_encode(payload),
            key_id: key_id.to_string(),
        })?;
        let sig_hex = resp
            .signature_hex
            .ok_or_else(|| AxiomError::Ipc("axkey daemon returned no signature".into()))?;
        let bytes = axiom_ipc::hex_decode(&sig_hex)?;
        bytes
            .try_into()
            .map_err(|_| AxiomError::Ipc("axkey daemon returned a malformed signature".into()))
    }

    fn verify(&mut self, key_id: &str, payload: &[u8], signature: &[u8]) -> Result<bool> {
        let resp = self.call(AxkeyRequest::Verify {
            payload_hex: axiom_ipc::hex_encode(payload),
            signature_hex: axiom_ipc::hex_encode(signature),
            key_id: key_id.to_string(),
        })?;
        Ok(resp.valid.unwrap_or(false))
    }

    fn public_key(&self, key_id: &str) -> Result<[u8; PUBKEY_LEN]> {
        let resp = self.call(AxkeyRequest::PublicKey {
            key_id: key_id.to_string(),
        })?;
        let pk_hex = resp
            .pubkey_hex
            .ok_or_else(|| AxiomError::Ipc("axkey daemon returned no public key".into()))?;
        let bytes = axiom_ipc::hex_decode(&pk_hex)?;
        bytes
            .try_into()
            .map_err(|_| AxiomError::Ipc("axkey daemon returned a malformed public key".into()))
    }

    fn fingerprint(&self, key_id: &str) -> Result<String> {
        let resp = self.call(AxkeyRequest::Fingerprint {
            key_id: key_id.to_string(),
        })?;
        resp.fingerprint
            .ok_or_else(|| AxiomError::Ipc("axkey daemon returned no fingerprint".into()))
    }

    fn next_nonce(&mut self, key_id: &str) -> Result<u64> {
        let resp = self.call(AxkeyRequest::NextNonce {
            key_id: key_id.to_string(),
        })?;
        resp.nonce
            .ok_or_else(|| AxiomError::Ipc("axkey daemon returned no nonce".into()))
    }

    fn check_and_advance_nonce(&mut self, key_id: &str, nonce: u64) -> Result<()> {
        let resp: AxkeyResponse = request(
            &self.socket,
            &AxkeyRequest::CheckNonce {
                key_id: key_id.to_string(),
                nonce,
            },
        )?;
        match resp {
            AxkeyResponse::Ok {
                valid: Some(true), ..
            } => Ok(()),
            AxkeyResponse::Ok { .. } => Err(AxiomError::Ipc(
                "axkey daemon did not confirm nonce advance".into(),
            )),
            AxkeyResponse::Err { message } => Err(map_nonce_error(&message)),
        }
    }
}
