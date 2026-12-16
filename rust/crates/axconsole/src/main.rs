//! axconsole — Layer 5 HTTP console binary.
//!
//! Configuration is environment-only:
//! - `AXCONSOLE_ADDR` — listen address (default `127.0.0.1:8080`)
//! - `AXIOM_SOCKET_DIR` — trust-service socket directory (default `/run/axiom`)
//! - `AXCONSOLE_ALLOW_NONLOOPBACK` — must be `1` to bind a non-loopback address
//!   (the console is unauthenticated and expects an authenticating proxy)
//! - `AXIOM_BUNDLE_ROOT` — optional directory that `/ota/check` bundle paths
//!   must live under

use std::env;

use axconsole::server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = env::var("AXCONSOLE_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let socket_dir = env::var("AXIOM_SOCKET_DIR").unwrap_or_else(|_| "/run/axiom".to_string());
    server::start(&addr, &socket_dir).await?;
    Ok(())
}
