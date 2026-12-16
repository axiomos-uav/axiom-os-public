//! Fleet device dashboard.
//!
//! Collects the public state of every trust daemon. This endpoint is
//! deliberately tolerant: a daemon that is down or erroring is reported in
//! `daemon_states` instead of failing the whole dashboard request.

use axiom_ipc::{
    AxkeyRequest, AxkeyResponse, AxldRequest, AxldResponse, AxotaRequest, AxotaResponse,
};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::IpcClient;

/// `GET /device/status`
///
/// Field sources:
/// - `device_id` / `firmware_version`: console configuration
///   (`AXIOM_DEVICE_ID`, `AXIOM_FIRMWARE_VERSION`); daemons do not report them.
/// - `key_fingerprint`: `axkey Fingerprint` for `device_identity`.
/// - `chain_seq` / `batch_count` / `last_root_hex`: `axld Status`
///   (`batch_count` is the daemon's append-batch index, not an event count).
/// - `daemon_states`: per-daemon reachability (`ok`, `error`, `unavailable`).
pub async fn status(State(client): State<IpcClient>) -> Response {
    let (key_state, key_fingerprint) = match client
        .axkey_request(AxkeyRequest::Fingerprint {
            key_id: "device_identity".into(),
        })
        .await
    {
        Ok(AxkeyResponse::Ok { fingerprint, .. }) => ("ok", fingerprint),
        Ok(AxkeyResponse::Err { .. }) => ("error", None),
        Err(_) => ("unavailable", None),
    };

    let (chain_state, chain_seq, batch_count, last_root_hex) =
        match client.axld_request(AxldRequest::Status).await {
            Ok(AxldResponse::Ok {
                seq,
                event_count,
                last_root_hex,
                ..
            }) => ("ok", seq, event_count, last_root_hex),
            Ok(AxldResponse::Err { .. }) => ("error", None, None, None),
            Err(_) => ("unavailable", None, None, None),
        };

    let ota_state = match client.axota_request(AxotaRequest::Status).await {
        Ok(AxotaResponse::Ok { .. }) => "ok",
        Ok(AxotaResponse::Err { .. }) => "error",
        Err(_) => "unavailable",
    };

    let device_id = std::env::var("AXIOM_DEVICE_ID").unwrap_or_else(|_| "axiom-dev".to_string());
    let firmware_version =
        std::env::var("AXIOM_FIRMWARE_VERSION").unwrap_or_else(|_| "unknown".to_string());

    Json(json!({
        "device_id": device_id,
        "firmware_version": firmware_version,
        "key_fingerprint": key_fingerprint,
        "chain_seq": chain_seq,
        "batch_count": batch_count,
        "last_root_hex": last_root_hex,
        "daemon_states": {
            "axkey": key_state,
            "axld": chain_state,
            "axota": ota_state,
        },
    }))
    .into_response()
}
