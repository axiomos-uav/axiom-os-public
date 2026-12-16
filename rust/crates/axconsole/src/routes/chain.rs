//! Event chain status and compliance export.
//!
//! `axld` is the only source. Unlike the dashboard, these endpoints fail
//! loudly: a compliance report built on a rejected or missing chain would be
//! misleading.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

use axiom_ipc::{AxldRequest, AxldResponse};
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};

use super::{bad_gateway, daemon_rejected, internal_error, ipc_unavailable};
use crate::IpcClient;

/// Cap on a single exported JSONL file (the daemon's buffer export).
const MAX_EXPORT_BYTES: u64 = 8 * 1024 * 1024;

/// `GET /chain/status`
///
/// `batch_count` is `axld`'s append-batch index (the daemon's `event_count`
/// IPC field is a batch count, not a number of events). `last_anchor` is the
/// latest Merkle root link reported by `axld`. `sync_lag` is `null`: v0.1 has
/// no remote-anchor comparator, and a made-up zero would misreport compliance
/// state.
pub async fn status(State(client): State<IpcClient>) -> Response {
    match client.axld_request(AxldRequest::Status).await {
        Ok(AxldResponse::Ok {
            seq,
            event_count,
            last_root_hex,
            export_path,
        }) => Json(json!({
            "seq": seq,
            "batch_count": event_count,
            "last_root_hex": last_root_hex,
            "last_anchor": last_root_hex,
            "export_path": export_path,
            "sync_lag": Value::Null,
        }))
        .into_response(),
        Ok(AxldResponse::Err { message }) => daemon_rejected(message),
        Err(err) => ipc_unavailable("axld", err),
    }
}

/// `GET /chain/export`
///
/// Asks `axld` to flush an export bundle, then returns the exported JSONL
/// events together with the daemon-reported path. The path is not
/// caller-controlled (the request carries no parameters); it is always the
/// daemon's buffer export.
pub async fn export(State(client): State<IpcClient>) -> Response {
    match client.axld_request(AxldRequest::Export).await {
        Ok(AxldResponse::Ok {
            export_path: Some(path),
            ..
        }) => {
            let display = path.clone();
            match read_export_events(path).await {
                Ok(events) => Json(json!({
                    "export_path": display,
                    "event_count": events.len(),
                    "events": events,
                }))
                .into_response(),
                Err(message) => internal_error(message),
            }
        }
        Ok(AxldResponse::Ok {
            export_path: None, ..
        }) => bad_gateway("axld returned no export path"),
        Ok(AxldResponse::Err { message }) => daemon_rejected(message),
        Err(err) => ipc_unavailable("axld", err),
    }
}

async fn read_export_events(path: String) -> Result<Vec<Value>, String> {
    tokio::task::spawn_blocking(move || read_export_events_blocking(&path))
        .await
        .map_err(|err| format!("export worker failed: {err}"))?
}

fn read_export_events_blocking(path: &str) -> Result<Vec<Value>, String> {
    let export = std::path::Path::new(path);
    // `symlink_metadata` does not follow links, so a symlink (or FIFO/device)
    // is rejected before `open` could block or escape the intended file.
    let meta = std::fs::symlink_metadata(export).map_err(|err| format!("stat {path}: {err}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("export path is not a regular file: {path}"));
    }
    if meta.len() > MAX_EXPORT_BYTES {
        return Err(format!(
            "export exceeds the {MAX_EXPORT_BYTES} byte cap: {path}"
        ));
    }
    // `O_NOFOLLOW` closes the symlink-swap window between the stat and the
    // open; `take` bounds the read independently of the stat, so a file that
    // grows after the size check cannot exhaust memory.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(export)
        .map_err(|err| format!("open {path}: {err}"))?;
    let mut text = String::new();
    file.take(MAX_EXPORT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("read {path}: {err}"))?;
    if text.len() as u64 > MAX_EXPORT_BYTES {
        return Err(format!(
            "export exceeds the {MAX_EXPORT_BYTES} byte cap: {path}"
        ));
    }
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str::<Value>(line)
                .map_err(|err| format!("export line {}: {err}", index + 1))
        })
        .collect()
}
