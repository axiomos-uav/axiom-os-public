//! OTA orchestration endpoints.
//!
//! Registration is manifest-only: the legacy raw-hash `Register` op is
//! rejected by `axota`, so the console forwards the signed `OtaManifest` JSON
//! through `RegisterManifest` and lets the daemon verify it. The console never
//! sees or handles key material.

use axiom_ipc::{AxotaRequest, AxotaResponse};
use axum::{
    body::Bytes,
    extract::{Query, State},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use super::{daemon_rejected, ipc_unavailable};
use crate::IpcClient;

/// Upper bound on a bundle the console will ask `axota` to hash.
///
/// `axota` hashes the whole bundle with an unbounded `fs::read` before its
/// allowlist check, so a caller-supplied path must never point at an
/// unbounded source. This is deliberately generous: firmware images are much
/// smaller than this, but the bound keeps a mistake from stalling the daemon.
pub const MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

/// Optional directory a bundle path must live under.
const BUNDLE_ROOT_ENV: &str = "AXIOM_BUNDLE_ROOT";

#[derive(Debug, Deserialize)]
pub struct CheckQuery {
    pub bundle_path: Option<String>,
}

/// Reject bundle paths that could block `axota` on a non-regular or huge file.
///
/// This is a layered check, not the authoritative policy: the real fix is to
/// bound the read inside `axota`, but the console must not be the vector that
/// hands it `/dev/zero`, a FIFO, or a multi-gigabyte file.
async fn validate_bundle_path(path: &str) -> Result<(), String> {
    let bundle = std::path::Path::new(path);
    if !bundle.is_absolute() {
        return Err("bundle_path must be an absolute path".into());
    }
    let meta = tokio::fs::symlink_metadata(bundle)
        .await
        .map_err(|err| format!("bundle_path is not accessible: {err}"))?;
    if !meta.file_type().is_file() {
        return Err("bundle_path must be a regular file (not a directory, FIFO or symlink)".into());
    }
    if meta.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle_path exceeds the {MAX_BUNDLE_BYTES} byte cap"
        ));
    }
    if let Ok(root) = std::env::var(BUNDLE_ROOT_ENV) {
        let root = tokio::fs::canonicalize(&root)
            .await
            .map_err(|err| format!("{BUNDLE_ROOT_ENV} is not accessible: {err}"))?;
        let resolved = tokio::fs::canonicalize(bundle)
            .await
            .map_err(|err| format!("bundle_path is not accessible: {err}"))?;
        if !resolved.starts_with(&root) {
            return Err(format!("bundle_path is outside {BUNDLE_ROOT_ENV}"));
        }
    }
    Ok(())
}

/// Render an accepted/processed OTA outcome. `accepted = false` is still a
/// valid result (the daemon checked the bundle and refused it) and keeps its
/// `reason`.
fn ota_outcome(
    accepted: Option<bool>,
    reason: Option<String>,
    active_slot: Option<String>,
) -> Response {
    Json(json!({
        "accepted": accepted,
        "reason": reason,
        "active_slot": active_slot,
    }))
    .into_response()
}

/// `GET /ota/status`
///
/// Reports the daemon's active A/B slot. No bundle path is required.
pub async fn status(State(client): State<IpcClient>) -> Response {
    match client.axota_request(AxotaRequest::Status).await {
        Ok(AxotaResponse::Ok { active_slot, .. }) => {
            Json(json!({ "active_slot": active_slot })).into_response()
        }
        Ok(AxotaResponse::Err { message }) => daemon_rejected(message),
        Err(err) => ipc_unavailable("axota", err),
    }
}

/// `POST /ota/register`
///
/// Body: the manufacturer-signed `OtaManifest` JSON exactly as produced by the
/// offline `axota-sign` tool. Forwarded verbatim to `axota` for signature and
/// digest verification.
pub async fn register(State(client): State<IpcClient>, body: Bytes) -> Response {
    let manifest_json = match std::str::from_utf8(&body) {
        Ok(text) if !text.trim().is_empty() => text.to_string(),
        Ok(_) => return daemon_rejected("empty manifest body"),
        Err(_) => return daemon_rejected("manifest body must be UTF-8 JSON"),
    };

    match client
        .axota_request(AxotaRequest::RegisterManifest { manifest_json })
        .await
    {
        Ok(AxotaResponse::Ok {
            accepted,
            reason,
            active_slot,
        }) => ota_outcome(accepted, reason, active_slot),
        Ok(AxotaResponse::Err { message }) => daemon_rejected(message),
        Err(err) => ipc_unavailable("axota", err),
    }
}

/// `POST /ota/check?bundle_path=<path>`
///
/// Asks `axota` to verify a bundle against the allowlist, manifest and
/// rollback floor. A refusal is a normal `200` with `accepted = false`.
/// The path is validated first so a caller cannot hand `axota` a non-regular
/// or unbounded file.
pub async fn check(State(client): State<IpcClient>, Query(query): Query<CheckQuery>) -> Response {
    let Some(bundle_path) = query.bundle_path.filter(|path| !path.trim().is_empty()) else {
        return daemon_rejected("bundle_path query parameter is required");
    };
    if let Err(message) = validate_bundle_path(&bundle_path).await {
        return daemon_rejected(message);
    }

    match client
        .axota_request(AxotaRequest::Check { bundle_path })
        .await
    {
        Ok(AxotaResponse::Ok {
            accepted,
            reason,
            active_slot,
        }) => ota_outcome(accepted, reason, active_slot),
        Ok(AxotaResponse::Err { message }) => daemon_rejected(message),
        Err(err) => ipc_unavailable("axota", err),
    }
}
