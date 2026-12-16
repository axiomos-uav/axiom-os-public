//! Async facade over the blocking `axiom-ipc` client.
//!
//! `axiom-ipc` uses blocking `std::os::unix::net::UnixStream` calls with a 2 s
//! read/write timeout. Each call is dispatched to `tokio::task::spawn_blocking`
//! so axum's async worker threads never block on a daemon.

use std::path::PathBuf;

use axiom_ipc::{
    request, AxkeyRequest, AxkeyResponse, AxldRequest, AxldResponse, AxotaRequest, AxotaResponse,
};
use axiom_types::{AxiomError, Result};
use serde::{de::DeserializeOwned, Serialize};

/// Client for the Axiom trust-service Unix sockets.
///
/// The socket directory is the only configuration: the well-known socket file
/// names match [`axiom_ipc::AXKEY_SOCKET`], [`axiom_ipc::AXLD_SOCKET`] and
/// [`axiom_ipc::AXOTA_SOCKET`] (`/run/axiom/*.sock` in production).
#[derive(Debug, Clone)]
pub struct IpcClient {
    socket_dir: PathBuf,
}

impl IpcClient {
    pub fn new(socket_dir: &str) -> Self {
        Self {
            socket_dir: socket_dir.into(),
        }
    }

    /// Directory holding the trust-service sockets.
    pub fn socket_dir(&self) -> &std::path::Path {
        &self.socket_dir
    }

    pub async fn axkey_request(&self, req: AxkeyRequest) -> Result<AxkeyResponse> {
        self.call("axkey.sock", req).await
    }

    pub async fn axld_request(&self, req: AxldRequest) -> Result<AxldResponse> {
        self.call("axld.sock", req).await
    }

    pub async fn axota_request(&self, req: AxotaRequest) -> Result<AxotaResponse> {
        self.call("axota.sock", req).await
    }

    async fn call<Req, Resp>(&self, socket_name: &str, req: Req) -> Result<Resp>
    where
        Req: Serialize + Send + 'static,
        Resp: DeserializeOwned + Send + 'static,
    {
        let path = self.socket_dir.join(socket_name);
        tokio::task::spawn_blocking(move || request(&path, &req))
            .await
            .map_err(|e| AxiomError::Other(format!("ipc worker join failed: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_paths_match_ipc_constants() {
        let client = IpcClient::new("/run/axiom");
        assert_eq!(
            client.socket_dir().join("axkey.sock"),
            std::path::PathBuf::from(axiom_ipc::AXKEY_SOCKET)
        );
        assert_eq!(
            client.socket_dir().join("axld.sock"),
            std::path::PathBuf::from(axiom_ipc::AXLD_SOCKET)
        );
        assert_eq!(
            client.socket_dir().join("axota.sock"),
            std::path::PathBuf::from(axiom_ipc::AXOTA_SOCKET)
        );
    }
}
