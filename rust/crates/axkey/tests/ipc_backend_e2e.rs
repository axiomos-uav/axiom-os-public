//! AXIOM-SEC-012: `IpcKeyBackend` against a real axkey daemon process.
//! The daemon is the only key holder; the client holds no store path.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use axiom_ports::KeyBackend;
use axiom_types::{AxiomError, PUBKEY_LEN, SIGNATURE_LEN};
use axkey::{IpcKeyBackend, DEFAULT_KEY_ID};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_daemon(dir: &Path, extra: &[&str]) -> (Daemon, PathBuf) {
    let socket = dir.join("axkey.sock");
    let store = dir.join("keys").join("keys.json");
    let mut args = vec![
        "--store".to_string(),
        store.to_string_lossy().into_owned(),
        "--backend".to_string(),
        "softkey".to_string(),
        "--socket".to_string(),
        socket.to_string_lossy().into_owned(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_axkey"))
        .args(&args)
        .env_remove("AXIOM_ALLOW_SOFTKEY")
        .env_remove("AXIOM_KEY_BACKEND")
        .env_remove("AXIOM_KEY_STORE")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(socket.exists(), "axkey daemon did not create its socket");
    (Daemon(child), socket)
}

#[test]
fn sec012_ipc_backend_sign_verify_and_nonce_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let (_daemon, socket) = start_daemon(dir.path(), &[]);
    let mut keys = IpcKeyBackend::new(&socket);

    let sig = keys.sign(DEFAULT_KEY_ID, b"hello").unwrap();
    assert_eq!(sig.len(), SIGNATURE_LEN);
    assert!(keys.verify(DEFAULT_KEY_ID, b"hello", &sig).unwrap());
    assert!(!keys.verify(DEFAULT_KEY_ID, b"tampered", &sig).unwrap());
    assert_eq!(keys.public_key(DEFAULT_KEY_ID).unwrap().len(), PUBKEY_LEN);
    assert!(!keys.fingerprint(DEFAULT_KEY_ID).unwrap().is_empty());

    let nonce = keys.next_nonce(DEFAULT_KEY_ID).unwrap();
    keys.check_and_advance_nonce(DEFAULT_KEY_ID, nonce).unwrap();
    let err = keys
        .check_and_advance_nonce(DEFAULT_KEY_ID, nonce)
        .unwrap_err();
    assert!(matches!(err, AxiomError::Replay { .. }), "got {err}");
}

#[test]
fn sec012_daemon_acl_refuses_anchor_signing_from_unlisted_uid() {
    let dir = tempfile::tempdir().unwrap();
    // Nobody is on the anchor-sign list: signing an anchor must be refused
    // even though the socket is reachable, while verify stays open.
    let (_daemon, socket) = start_daemon(
        dir.path(),
        &[
            "--anchor-sign-uids",
            "4294967294",
            "--device-sign-uids",
            "4294967294",
        ],
    );
    let mut keys = IpcKeyBackend::new(&socket);
    let err = keys.sign(axkey::ANCHOR_KEY_ID, b"anchor me").unwrap_err();
    assert!(err.to_string().contains("ACL"), "got {err}");
    // Public operations still work.
    assert!(keys.public_key(axkey::ANCHOR_KEY_ID).is_ok());
}
