//! Length-prefixed JSON over Unix domain sockets.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use axiom_types::{AxiomError, Result};
use serde::{Deserialize, Serialize};

pub const AXKEY_SOCKET: &str = "/run/axiom/axkey.sock";
pub const AXLD_SOCKET: &str = "/run/axiom/axld.sock";
pub const AXOTA_SOCKET: &str = "/run/axiom/axota.sock";
pub const DEFAULT_IPC_MESSAGE_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AxkeyRequest {
    Sign {
        /// hex-encoded payload bytes
        payload_hex: String,
        key_id: String,
    },
    Verify {
        payload_hex: String,
        signature_hex: String,
        key_id: String,
    },
    NextNonce {
        key_id: String,
    },
    CheckNonce {
        key_id: String,
        nonce: u64,
    },
    PublicKey {
        key_id: String,
    },
    Fingerprint {
        key_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AxkeyResponse {
    Ok {
        #[serde(default)]
        signature_hex: Option<String>,
        #[serde(default)]
        pubkey_hex: Option<String>,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        nonce: Option<u64>,
        #[serde(default)]
        valid: Option<bool>,
    },
    Err {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AxldRequest {
    Append {
        category: String,
        payload: serde_json::Value,
    },
    Status,
    Export,
    Flush,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AxldResponse {
    Ok {
        #[serde(default)]
        seq: Option<u64>,
        #[serde(default)]
        event_count: Option<u64>,
        #[serde(default)]
        last_root_hex: Option<String>,
        #[serde(default)]
        export_path: Option<String>,
    },
    Err {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AxotaRequest {
    Check {
        bundle_path: String,
    },
    Apply {
        bundle_path: String,
    },
    Status,
    /// Legacy raw-hash registration. The daemon no longer accepts it: it
    /// answers `register_requires_manifest` (registration must carry a signed
    /// release manifest). Kept so old clients get a precise rejection instead
    /// of an unknown-op decode error.
    Register {
        hash_hex: String,
    },
    /// Authorized registration: the manifest JSON (an `OtaManifest`) is
    /// signature-verified against the provisioned manufacturer key by the
    /// daemon, and only its attested digest is allowlisted.
    RegisterManifest {
        manifest_json: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AxotaResponse {
    Ok {
        #[serde(default)]
        accepted: Option<bool>,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        active_slot: Option<String>,
    },
    Err {
        message: String,
    },
}

pub fn write_msg<T: Serialize>(stream: &mut UnixStream, msg: &T) -> Result<()> {
    let bytes = serde_json::to_vec(msg).map_err(|e| AxiomError::Ipc(e.to_string()))?;
    let len = checked_outgoing_frame_len(bytes.len())?.to_le_bytes();
    stream.write_all(&len)?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

pub fn read_msg<T: for<'de> Deserialize<'de>>(stream: &mut UnixStream) -> Result<T> {
    read_msg_limited(stream, DEFAULT_IPC_MESSAGE_LIMIT)
}

pub fn read_msg_limited<T: for<'de> Deserialize<'de>>(
    stream: &mut UnixStream,
    max_bytes: usize,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = checked_frame_len(len_buf, max_bytes)?;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| AxiomError::Ipc(e.to_string()))
}

fn checked_frame_len(len_buf: [u8; 4], max_bytes: usize) -> Result<usize> {
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_bytes {
        return Err(AxiomError::Ipc("message too large".into()));
    }
    Ok(len)
}

fn checked_outgoing_frame_len(len: usize) -> Result<u32> {
    if len > DEFAULT_IPC_MESSAGE_LIMIT || len > u32::MAX as usize {
        return Err(AxiomError::Ipc("message too large".into()));
    }
    Ok(len as u32)
}

pub fn request<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
    path: &Path,
    req: &Req,
) -> Result<Resp> {
    let mut stream = UnixStream::connect(path)
        .map_err(|e| AxiomError::Ipc(format!("connect {}: {e}", path.display())))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    write_msg(&mut stream, req)?;
    read_msg(&mut stream)
}

pub fn bind_socket(path: &Path) -> Result<UnixListener> {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path).map_err(|e| AxiomError::Ipc(e.to_string()))?;
    // AXIOM-SEC-012: daemons run as dedicated users sharing the `axiom`
    // group; a socket created under UMask=0077 would be owner-only and
    // unreachable to peer daemons. Group-accessible 0660 keeps the socket
    // closed to everyone else.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    }
    Ok(listener)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| AxiomError::Ipc(e.to_string()))
}

pub fn hex_encode(b: &[u8]) -> String {
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_ipc_frame_rejected_before_body_read() {
        let header = ((DEFAULT_IPC_MESSAGE_LIMIT as u32) + 1).to_le_bytes();
        let err = checked_frame_len(header, DEFAULT_IPC_MESSAGE_LIMIT).unwrap_err();
        assert!(err.to_string().contains("message too large"));
    }

    #[test]
    fn oversized_ipc_write_rejected() {
        assert!(checked_outgoing_frame_len(DEFAULT_IPC_MESSAGE_LIMIT + 1).is_err());
        assert!(checked_outgoing_frame_len(DEFAULT_IPC_MESSAGE_LIMIT).is_ok());
    }

    #[test]
    fn axota_register_ops_wire_format() {
        // The legacy op tag is unchanged so old clients still decode; the new
        // manifest op follows the same snake_case scheme.
        let legacy = serde_json::to_value(AxotaRequest::Register {
            hash_hex: "ab".into(),
        })
        .unwrap();
        assert_eq!(legacy["op"], "register");
        let manifest = serde_json::to_value(AxotaRequest::RegisterManifest {
            manifest_json: "{}".into(),
        })
        .unwrap();
        assert_eq!(manifest["op"], "register_manifest");
        assert_eq!(manifest["manifest_json"], "{}");
    }
}
