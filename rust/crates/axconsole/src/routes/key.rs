//! Public key metadata endpoints.
//!
//! Only public fingerprints cross this boundary. Private keys stay inside
//! `axkey`; the console cannot sign, export or otherwise address key material.

use axiom_ipc::{AxkeyRequest, AxkeyResponse};
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;

use super::{bad_gateway, ipc_unavailable, not_found};
use crate::IpcClient;

const DEFAULT_KEY_ID: &str = "device_identity";

#[derive(Debug, Deserialize)]
pub struct FingerprintQuery {
    pub key_id: Option<String>,
}

/// `GET /key/fingerprint?key_id=device_identity`
///
/// Returns `{key_id, fingerprint_hex}` for a public key fingerprint. An
/// unknown key id is a `404`; a failed IPC exchange or backend error is a
/// `502`.
pub async fn fingerprint(
    State(client): State<IpcClient>,
    Query(query): Query<FingerprintQuery>,
) -> Response {
    let key_id = query
        .key_id
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KEY_ID.to_string());

    match client
        .axkey_request(AxkeyRequest::Fingerprint {
            key_id: key_id.clone(),
        })
        .await
    {
        Ok(AxkeyResponse::Ok {
            fingerprint: Some(fingerprint_hex),
            ..
        }) => Json(json!({
            "key_id": key_id,
            "fingerprint_hex": fingerprint_hex,
        }))
        .into_response(),
        Ok(AxkeyResponse::Ok {
            fingerprint: None, ..
        }) => bad_gateway("axkey returned no fingerprint"),
        // `axkey` reports every backend error as an opaque string. Only an
        // unknown key id is a genuine 404; a store/backend failure must surface
        // as an upstream error instead of pretending the key does not exist.
        Ok(AxkeyResponse::Err { message }) if message.contains("unknown key_id") => {
            not_found(message)
        }
        Ok(AxkeyResponse::Err { message }) => bad_gateway(message),
        Err(err) => ipc_unavailable("axkey", err),
    }
}
