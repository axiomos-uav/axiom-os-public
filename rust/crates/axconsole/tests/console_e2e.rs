//! End-to-end tests: real HTTP over a real TCP socket, with length-prefixed
//! JSON served from mock Unix daemons over the real `axiom-ipc` framing.
//!
//! Each mock daemon binds synchronously before the console starts, serves a
//! fixed response list, and exits — no sleeps or port races.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axiom_ipc::{
    bind_socket, read_msg, write_msg, AxkeyRequest, AxkeyResponse, AxldRequest, AxldResponse,
    AxotaRequest, AxotaResponse,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Bind a mock daemon and serve `responses` in order. Returns the requests it
/// received (filled asynchronously by the daemon thread).
fn spawn_mock<Req, Resp>(path: PathBuf, responses: Vec<Resp>) -> Arc<Mutex<Vec<Req>>>
where
    Req: DeserializeOwned + Send + 'static,
    Resp: Serialize + Send + 'static,
{
    let listener = bind_socket(&path).expect("bind mock daemon socket");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_in_thread = Arc::clone(&seen);
    std::thread::spawn(move || {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let request = match read_msg::<Req>(&mut stream) {
                Ok(request) => request,
                Err(_) => return,
            };
            seen_in_thread.lock().expect("mock seen lock").push(request);
            if write_msg(&mut stream, &response).is_err() {
                return;
            }
        }
    });
    seen
}

async fn start_console(dir: &Path) -> SocketAddr {
    let (listener, app) =
        axconsole::server::bind("127.0.0.1:0", dir.to_str().expect("tempdir path is utf-8"))
            .await
            .expect("bind axconsole");
    let addr = listener.local_addr().expect("assigned address");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// Minimal HTTP/1.1 client. `Connection: close` makes the body EOF-delimited.
async fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect axconsole");
    let body = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read response");

    let response = String::from_utf8(response).expect("utf-8 response");
    let (head, body) = response.split_once("\r\n\r\n").expect("http head");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status code");
    let body = if body.trim().is_empty() {
        Value::Null
    } else {
        // Error responses (e.g. axum's 413) are plain text, not JSON.
        serde_json::from_str(body).unwrap_or_else(|_| Value::String(body.to_string()))
    };
    (status, body)
}

fn axkey_fingerprint(fingerprint: &str) -> AxkeyResponse {
    AxkeyResponse::Ok {
        signature_hex: None,
        pubkey_hex: None,
        fingerprint: Some(fingerprint.into()),
        nonce: None,
        valid: None,
    }
}

fn axld_ok(seq: u64, batches: u64, last_root_hex: &str) -> AxldResponse {
    AxldResponse::Ok {
        seq: Some(seq),
        // The axld IPC field is named `event_count` but carries the append
        // batch index; the console exposes it as `batch_count`.
        event_count: Some(batches),
        last_root_hex: Some(last_root_hex.into()),
        export_path: None,
    }
}

fn axota_ok(accepted: Option<bool>, reason: Option<&str>, slot: &str) -> AxotaResponse {
    AxotaResponse::Ok {
        accepted,
        reason: reason.map(str::to_string),
        active_slot: Some(slot.into()),
    }
}

/// Run `/chain/export` with a mock `axld` reporting `export` as the path.
async fn export_with_file(dir: &Path, export: PathBuf) -> (u16, Value) {
    let _: Arc<Mutex<Vec<AxldRequest>>> = spawn_mock(
        dir.join("axld.sock"),
        vec![AxldResponse::Ok {
            seq: None,
            event_count: None,
            last_root_hex: None,
            export_path: Some(export.display().to_string()),
        }],
    );
    let addr = start_console(dir).await;
    http(addr, "GET", "/chain/export", None).await
}

#[tokio::test]
async fn health_returns_ok() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/health", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn device_status_combines_daemons() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_seen: Arc<Mutex<Vec<AxkeyRequest>>> = spawn_mock(
        dir.path().join("axkey.sock"),
        vec![axkey_fingerprint("aabb")],
    );
    let _: Arc<Mutex<Vec<AxldRequest>>> =
        spawn_mock(dir.path().join("axld.sock"), vec![axld_ok(7, 2, "cc")]);
    let _: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![axota_ok(None, None, "a")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/device/status", None).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["device_id"].is_string());
    assert!(body["firmware_version"].is_string());
    assert_eq!(body["key_fingerprint"], json!("aabb"));
    assert_eq!(body["chain_seq"], json!(7));
    assert_eq!(body["batch_count"], json!(2));
    assert_eq!(
        body["daemon_states"],
        json!({"axkey": "ok", "axld": "ok", "axota": "ok"})
    );

    let seen = key_seen.lock().expect("key seen lock");
    assert!(
        matches!(&seen[0], AxkeyRequest::Fingerprint { key_id } if key_id == "device_identity"),
        "{seen:?}"
    );
}

#[tokio::test]
async fn chain_status_reports_anchor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxldRequest>>> =
        spawn_mock(dir.path().join("axld.sock"), vec![axld_ok(3, 1, "dead")]);
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/chain/status", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["seq"], json!(3));
    assert_eq!(body["batch_count"], json!(1));
    assert_eq!(body["last_root_hex"], json!("dead"));
    assert_eq!(body["last_anchor"], json!("dead"));
    assert_eq!(body["sync_lag"], Value::Null);
}

#[tokio::test]
async fn chain_status_surfaces_daemon_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxldRequest>>> = spawn_mock(
        dir.path().join("axld.sock"),
        vec![AxldResponse::Err {
            message: "unauthorized / unsigned command".into(),
        }],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/chain/status", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("unauthorized"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_status_reports_ipc_unavailable() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Deliberately no axld.sock.
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/chain/status", None).await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("axld unavailable"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_export_returns_events() {
    let dir = tempfile::tempdir().expect("tempdir");
    let export = dir.path().join("export.jsonl");
    std::fs::write(&export, "{\"seq\":1}\n{\"seq\":2}\n").expect("write export");
    let _: Arc<Mutex<Vec<AxldRequest>>> = spawn_mock(
        dir.path().join("axld.sock"),
        vec![AxldResponse::Ok {
            seq: None,
            event_count: None,
            last_root_hex: None,
            export_path: Some(export.display().to_string()),
        }],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/chain/export", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["event_count"], json!(2));
    assert_eq!(body["events"][0]["seq"], json!(1));
    assert_eq!(body["events"][1]["seq"], json!(2));
    assert_eq!(body["export_path"], json!(export.display().to_string()));
}

#[tokio::test]
async fn chain_export_missing_file_is_500() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (status, body) = export_with_file(dir.path(), dir.path().join("missing.jsonl")).await;
    assert_eq!(status, 500, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("stat"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_export_non_regular_file_is_500() {
    let dir = tempfile::tempdir().expect("tempdir");
    // The export path is a directory, never a readable export.
    let (status, body) = export_with_file(dir.path(), dir.path().to_path_buf()).await;
    assert_eq!(status, 500, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("regular file"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_export_symlink_is_500() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("export.jsonl");
    std::fs::write(&target, "{\"seq\":1}\n").expect("write export");
    let link = dir.path().join("link.jsonl");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let (status, body) = export_with_file(dir.path(), link).await;
    assert_eq!(status, 500, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("regular file"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_export_malformed_jsonl_is_500() {
    let dir = tempfile::tempdir().expect("tempdir");
    let export = dir.path().join("export.jsonl");
    std::fs::write(&export, "{\"seq\":1}\nnot-json\n").expect("write export");
    let (status, body) = export_with_file(dir.path(), export).await;
    assert_eq!(status, 500, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("export line 2"),
        "{body}"
    );
}

#[tokio::test]
async fn chain_export_oversized_file_is_500() {
    let dir = tempfile::tempdir().expect("tempdir");
    let export = dir.path().join("huge.jsonl");
    // Sparse file just over the 8 MiB export cap.
    let file = std::fs::File::create(&export).expect("create export");
    file.set_len(8 * 1024 * 1024 + 1).expect("set_len");
    let (status, body) = export_with_file(dir.path(), export).await;
    assert_eq!(status, 500, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("cap"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_register_forwards_manifest_verbatim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = r#"{"bundle_sha256_hex":"00","firmware_version":1,"manufacturer":"m","released_unix":0,"signature_hex":"00"}"#;
    let seen: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![axota_ok(Some(true), Some("registered"), "a")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "POST", "/ota/register", Some(manifest)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["accepted"], json!(true));
    assert_eq!(body["reason"], json!("registered"));
    assert_eq!(body["active_slot"], json!("a"));

    let seen = seen.lock().expect("ota seen lock");
    match &seen[0] {
        AxotaRequest::RegisterManifest { manifest_json } => {
            assert_eq!(manifest_json, manifest);
        }
        other => panic!("unexpected OTA request: {other:?}"),
    }
}

#[tokio::test]
async fn ota_register_rejects_invalid_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![AxotaResponse::Err {
            message: "manifest_bad_signature".into(),
        }],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "POST", "/ota/register", Some("{}")).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], json!("manifest_bad_signature"));
}

#[tokio::test]
async fn ota_check_requires_bundle_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "POST", "/ota/check", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("bundle_path"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_check_reports_refusal_without_http_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("bundle.raucb");
    std::fs::write(&bundle, b"manifest").expect("write bundle");
    let _: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![axota_ok(Some(false), Some("below_min_version"), "a")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(
        addr,
        "POST",
        &format!("/ota/check?bundle_path={}", bundle.display()),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["accepted"], json!(false));
    assert_eq!(body["reason"], json!("below_min_version"));
}

#[tokio::test]
async fn ota_check_rejects_relative_bundle_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "POST", "/ota/check?bundle_path=bundle.raucb", None).await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("absolute"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_check_rejects_directory_bundle_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(
        addr,
        "POST",
        &format!("/ota/check?bundle_path={}", dir.path().display()),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("regular file"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_check_rejects_symlink_bundle_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("bundle.raucb");
    std::fs::write(&target, b"manifest").expect("write bundle");
    let link = dir.path().join("link.raucb");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(
        addr,
        "POST",
        &format!("/ota/check?bundle_path={}", link.display()),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("regular file"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_check_rejects_oversized_bundle_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("huge.raucb");
    // Sparse file: reports the length without writing the bytes.
    let file = std::fs::File::create(&bundle).expect("create bundle");
    file.set_len(axconsole::routes::ota::MAX_BUNDLE_BYTES + 1)
        .expect("set_len");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(
        addr,
        "POST",
        &format!("/ota/check?bundle_path={}", bundle.display()),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("cap"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_register_oversized_body_is_413() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let oversized = "a".repeat(axiom_ipc::DEFAULT_IPC_MESSAGE_LIMIT + 1);
    let (status, _body) = http(addr, "POST", "/ota/register", Some(&oversized)).await;
    assert_eq!(
        status, 413,
        "oversized manifest must be rejected at the HTTP edge"
    );
}

#[tokio::test]
async fn ota_status_reports_active_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![axota_ok(None, None, "b")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/ota/status", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["active_slot"], json!("b"));
}

#[tokio::test]
async fn key_fingerprint_returns_public_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seen: Arc<Mutex<Vec<AxkeyRequest>>> = spawn_mock(
        dir.path().join("axkey.sock"),
        vec![axkey_fingerprint("ff00")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/key/fingerprint?key_id=fleet_root", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["key_id"], json!("fleet_root"));
    assert_eq!(body["fingerprint_hex"], json!("ff00"));

    let seen = seen.lock().expect("key seen lock");
    assert!(
        matches!(&seen[0], AxkeyRequest::Fingerprint { key_id } if key_id == "fleet_root"),
        "{seen:?}"
    );
}

#[tokio::test]
async fn key_fingerprint_unknown_is_404() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxkeyRequest>>> = spawn_mock(
        dir.path().join("axkey.sock"),
        vec![AxkeyResponse::Err {
            message: "unknown key_id device_identity".into(),
        }],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/key/fingerprint", None).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"], json!("unknown key_id device_identity"));
}

#[tokio::test]
async fn key_fingerprint_backend_error_is_502() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _: Arc<Mutex<Vec<AxkeyRequest>>> = spawn_mock(
        dir.path().join("axkey.sock"),
        vec![AxkeyResponse::Err {
            message: "io: key store unreadable".into(),
        }],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/key/fingerprint", None).await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("key store unreadable"),
        "{body}"
    );
}

#[tokio::test]
async fn key_fingerprint_ipc_unavailable_is_502() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Deliberately no axkey.sock.
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/key/fingerprint", None).await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("axkey unavailable"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_status_ipc_unavailable_is_502() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/ota/status", None).await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("axota unavailable"),
        "{body}"
    );
}

#[tokio::test]
async fn ota_register_ipc_unavailable_is_502() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "POST", "/ota/register", Some("{}")).await;
    assert_eq!(status, 502, "{body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error string")
            .contains("axota unavailable"),
        "{body}"
    );
}

#[tokio::test]
async fn device_status_tolerates_one_daemon_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    // axkey is absent; axld and axota answer.
    let _: Arc<Mutex<Vec<AxldRequest>>> =
        spawn_mock(dir.path().join("axld.sock"), vec![axld_ok(1, 0, "00")]);
    let _: Arc<Mutex<Vec<AxotaRequest>>> = spawn_mock(
        dir.path().join("axota.sock"),
        vec![axota_ok(None, None, "a")],
    );
    let addr = start_console(dir.path()).await;

    let (status, body) = http(addr, "GET", "/device/status", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["key_fingerprint"], Value::Null);
    assert_eq!(
        body["daemon_states"],
        json!({"axkey": "unavailable", "axld": "ok", "axota": "ok"})
    );
}

#[tokio::test]
async fn unknown_route_is_404() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, _body) = http(addr, "GET", "/does-not-exist", None).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn wrong_method_is_405() {
    let dir = tempfile::tempdir().expect("tempdir");
    let addr = start_console(dir.path()).await;

    let (status, _body) = http(addr, "POST", "/health", Some("{}")).await;
    assert_eq!(status, 405);
}
