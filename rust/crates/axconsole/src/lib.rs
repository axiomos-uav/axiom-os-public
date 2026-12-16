//! axconsole — Layer 5 HTTP console for Axiom OS fleet management.
//!
//! Pure HTTP wrapper over the Unix IPC trust services (`axkey`, `axld`,
//! `axota`). The console only ever sees public fingerprints, chain metadata
//! and daemon status; it never touches private key material. Signing and key
//! operations stay behind the existing `axiom-ipc` protocol, unchanged.

pub mod ipc_client;
pub mod routes;
pub mod server;

pub use ipc_client::IpcClient;
