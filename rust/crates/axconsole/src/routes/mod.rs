//! HTTP route handlers and shared response helpers.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

pub mod chain;
pub mod device;
pub mod key;
pub mod ota;

/// Liveness probe. Deliberately does not call the trust daemons.
pub async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// The daemon understood the request but rejected it (bad input, policy).
pub(crate) fn daemon_rejected(message: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": message.into() })),
    )
        .into_response()
}

/// The daemon could not be reached or the IPC exchange failed.
pub(crate) fn ipc_unavailable(service: &str, err: axiom_types::AxiomError) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": format!("{service} unavailable: {err}") })),
    )
        .into_response()
}

/// The daemon answered with a malformed/short response.
pub(crate) fn bad_gateway(message: impl Into<String>) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": message.into() })),
    )
        .into_response()
}

/// Local processing failure (for example, an unreadable export file).
pub(crate) fn internal_error(message: impl Into<String>) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": message.into() })),
    )
        .into_response()
}

/// The requested resource (for example, an unknown key id) is not present.
pub(crate) fn not_found(message: impl Into<String>) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": message.into() })),
    )
        .into_response()
}
