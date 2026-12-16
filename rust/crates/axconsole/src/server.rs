//! axum server construction and lifecycle.

use std::io;
use std::net::ToSocketAddrs;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};

use crate::ipc_client::IpcClient;

/// Environment opt-in required to bind a non-loopback address.
const ALLOW_NONLOOPBACK_ENV: &str = "AXCONSOLE_ALLOW_NONLOOPBACK";

/// Build the application router. Socket directory is the only state.
pub fn router(socket_dir: &str) -> Router {
    Router::new()
        .route("/health", get(crate::routes::health))
        .route("/device/status", get(crate::routes::device::status))
        .route("/chain/status", get(crate::routes::chain::status))
        .route("/chain/export", get(crate::routes::chain::export))
        .route("/ota/status", get(crate::routes::ota::status))
        // The IPC frame limit is the real bound on a manifest; applying it at
        // the HTTP edge yields a 413 instead of an oversized write that would
        // surface as a misleading 502 from the daemon.
        .route(
            "/ota/register",
            post(crate::routes::ota::register)
                .layer(DefaultBodyLimit::max(axiom_ipc::DEFAULT_IPC_MESSAGE_LIMIT)),
        )
        .route("/ota/check", post(crate::routes::ota::check))
        .route("/key/fingerprint", get(crate::routes::key::fingerprint))
        .with_state(IpcClient::new(socket_dir))
}

/// Refuse non-loopback listeners unless the operator explicitly opts in.
///
/// The trust daemons authenticate IPC peers only through Unix-socket file
/// permissions, so a network-reachable console inherits their authority. It is
/// intended to sit behind an authenticating proxy on loopback or on the device
/// host; it must never be exposed directly by accident.
fn ensure_loopback_with(addr: &str, allow_nonloopback: bool) -> io::Result<()> {
    let resolved: Vec<std::net::SocketAddr> = addr
        .to_socket_addrs()
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("resolve {addr}: {err}"),
            )
        })?
        .collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("listen address {addr} resolved to nothing"),
        ));
    }
    if allow_nonloopback || resolved.iter().all(|socket| socket.ip().is_loopback()) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "refusing to bind non-loopback address {addr}; set {ALLOW_NONLOOPBACK_ENV}=1 \
             only when an authenticating proxy fronts the console"
        ),
    ))
}

fn ensure_loopback(addr: &str) -> io::Result<()> {
    let allow_nonloopback = std::env::var(ALLOW_NONLOOPBACK_ENV)
        .map(|value| value == "1")
        .unwrap_or(false);
    ensure_loopback_with(addr, allow_nonloopback)
}

/// Bind `addr` and return the listener plus router.
///
/// Separated from [`start`] so tests can bind port 0, learn the assigned
/// address, and serve without a race. Binding is policy-checked here so no
/// caller can bypass the loopback guard.
pub async fn bind(addr: &str, socket_dir: &str) -> io::Result<(tokio::net::TcpListener, Router)> {
    ensure_loopback(addr)?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    Ok((listener, router(socket_dir)))
}

/// Bind `addr` and serve until the server is stopped.
pub async fn start(addr: &str, socket_dir: &str) -> io::Result<()> {
    let (listener, app) = bind(addr, socket_dir).await?;
    axum::serve(listener, app).await
}

#[cfg(test)]
mod tests {
    use super::ensure_loopback_with;

    #[test]
    fn loopback_addresses_are_allowed() {
        assert!(ensure_loopback_with("127.0.0.1:8080", false).is_ok());
        assert!(ensure_loopback_with("[::1]:8080", false).is_ok());
    }

    #[test]
    fn non_loopback_is_refused_without_opt_in() {
        let err = ensure_loopback_with("0.0.0.0:8080", false).expect_err("must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(ensure_loopback_with("[::]:8080", false).is_err());
    }

    #[test]
    fn non_loopback_is_allowed_with_opt_in() {
        assert!(ensure_loopback_with("0.0.0.0:8080", true).is_ok());
    }

    #[test]
    fn unresolvable_address_is_rejected() {
        assert!(ensure_loopback_with("not-an-address", false).is_err());
    }
}
