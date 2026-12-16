use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axiom_config::init_tracing;
use axiom_ipc::{
    bind_socket, hex_decode, hex_encode, read_msg_limited, write_msg, AxkeyRequest, AxkeyResponse,
    AXKEY_SOCKET, DEFAULT_IPC_MESSAGE_LIMIT,
};
use axiom_ports::KeyBackend;
use axkey::{
    open_key_backend, parse_uid_list, resolve_backend_name, resolve_store_path, AclConfig, KeyOp,
    DEFAULT_KEY_ID,
};
use clap::Parser;
use signal_hook::consts::TERM_SIGNALS;
use signal_hook::flag;

#[derive(Parser, Debug)]
#[command(name = "axkey")]
struct Args {
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long, default_value = "")]
    backend: String,
    #[arg(long, default_value = AXKEY_SOCKET)]
    socket: PathBuf,
    #[arg(long)]
    fingerprint: bool,
    #[arg(long, conflicts_with = "fingerprint")]
    public_key: bool,
    #[arg(long, conflicts_with_all = ["fingerprint", "public_key"])]
    rotate: bool,
    #[arg(long, conflicts_with_all = ["fingerprint", "public_key", "rotate"])]
    revoke: bool,
    #[arg(long, conflicts_with_all = ["fingerprint", "public_key", "rotate", "revoke"])]
    list_keys: bool,
    /// Allow --rotate/--revoke on hosts where AXIOM_ALLOW_SOFTKEY=0 (GAP-P2-05
    /// emergency key operations: incident response must reach rotate/revoke).
    #[arg(long)]
    emergency_key_ops: bool,
    #[arg(long, default_value = DEFAULT_KEY_ID)]
    key_id: String,
    /// Comma-separated peer UIDs allowed to Sign under `anchor_signing`
    /// (the axld identity). Empty = allow all (lab mode, logged at startup).
    #[arg(long, value_name = "UID,UID")]
    anchor_sign_uids: Option<String>,
    /// Comma-separated peer UIDs allowed to Sign under device keys and to
    /// advance nonces (the axsign identity). Empty = allow all (lab mode).
    #[arg(long, value_name = "UID,UID")]
    device_sign_uids: Option<String>,
}

fn main() -> axiom_types::Result<()> {
    init_tracing();
    let args = Args::parse();
    let backend_name = resolve_backend_name(if args.backend.is_empty() {
        None
    } else {
        Some(args.backend.as_str())
    });
    let store = resolve_store_path(args.store.as_deref());

    // Key inspection must never create key material: --list-keys (always) and
    // --fingerprint/--public-key against the softkey backend load the store
    // read-only instead of going through the generating open below. Other
    // backends (tpm2) keep the existing open path for these flags.
    if args.list_keys {
        if backend_name != "softkey" {
            return Err(axiom_types::AxiomError::Config(format!(
                "--rotate/--revoke/--list-keys require the softkey backend, got '{backend_name}'"
            )));
        }
        let sk = axkey::SoftKeyBackend::open_readonly(&store)?;
        println!("id version status fingerprint");
        for (id, version, status, fp) in sk.list_records() {
            println!(
                "{id} v{version} {} {fp}",
                if status.is_empty() { "active" } else { &status }
            );
        }
        return Ok(());
    }
    if (args.fingerprint || args.public_key) && backend_name == "softkey" {
        let sk = axkey::SoftKeyBackend::open_readonly(&store)?;
        if args.fingerprint {
            println!("{}", sk.fingerprint(&args.key_id)?);
        } else {
            println!("{}", hex_encode(&sk.public_key(&args.key_id)?));
        }
        return Ok(());
    }

    // Rotation and revocation mutate key state; they are softkey-store
    // operations (production key custody is TPM/ops, see KEY_LIFECYCLE.md).
    // On ban-enforced hosts they are refused unless the operator passes
    // --emergency-key-ops (GAP-P2-05: incident response must reach rotate/revoke).
    // This block runs BEFORE the generating open: open_key_backend enforces the
    // ban and must not gate the emergency path (or refuse store creation).
    if args.rotate || args.revoke {
        if backend_name != "softkey" {
            return Err(axiom_types::AxiomError::Config(format!(
                "--rotate/--revoke/--list-keys require the softkey backend, got '{backend_name}'"
            )));
        }
        axkey::check_emergency_key_ops(args.emergency_key_ops)?;
        let mut sk = axkey::SoftKeyBackend::open(&store)?;
        if args.rotate {
            let (new_id, pubkey) = sk.rotate(&args.key_id)?;
            println!("rotated {old} -> {new_id}", old = args.key_id);
            println!("public_key {}", hex_encode(&pubkey));
            println!("fingerprint {}", sk.fingerprint(&new_id)?);
        } else {
            sk.revoke(&args.key_id)?;
            println!("revoked {}", args.key_id);
        }
        return Ok(());
    }

    let mut backend = open_key_backend(&backend_name, &store)?;

    if args.public_key {
        println!("{}", hex_encode(&backend.public_key(&args.key_id)?));
        return Ok(());
    }
    if args.fingerprint {
        println!("{}", backend.fingerprint(&args.key_id)?);
        return Ok(());
    }

    let stop = Arc::new(AtomicBool::new(false));
    for sig in TERM_SIGNALS {
        flag::register(*sig, Arc::clone(&stop))?;
    }

    let acl = AclConfig {
        anchor_sign_uids: parse_uid_list(args.anchor_sign_uids.as_deref())?,
        device_sign_uids: parse_uid_list(args.device_sign_uids.as_deref())?,
    };
    if acl.is_allow_all() {
        tracing::warn!(
            "axkey ACL allow-all (lab mode): set --anchor-sign-uids/--device-sign-uids in production"
        );
    }

    let listener = bind_socket(&args.socket)?;
    listener.set_nonblocking(true)?;
    tracing::info!(socket = %args.socket.display(), backend = %backend_name, "axkey listening");

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                let req: AxkeyRequest =
                    match read_msg_limited(&mut stream, DEFAULT_IPC_MESSAGE_LIMIT) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = write_msg(
                                &mut stream,
                                &AxkeyResponse::Err {
                                    message: e.to_string(),
                                },
                            );
                            continue;
                        }
                    };
                let peer_uid = peer_uid(&stream);
                let resp = match peer_uid {
                    Ok(uid) => handle(backend.as_mut(), req, uid, &acl),
                    Err(e) => AxkeyResponse::Err {
                        message: format!("axkey ACL: cannot identify peer: {e}"),
                    },
                };
                let _ = write_msg(&mut stream, &resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => tracing::warn!("accept: {e}"),
        }
    }
    tracing::info!("axkey shutting down");
    Ok(())
}

#[cfg(unix)]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> std::io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(cred.uid)
}

/// Enforce the per-key peer-UID ACL (AXIOM-SEC-012) before dispatch.
fn authorize(peer_uid: u32, acl: &AclConfig, req: &AxkeyRequest) -> axiom_types::Result<()> {
    let (op, key_id) = match req {
        AxkeyRequest::Sign { key_id, .. } => (KeyOp::Sign, key_id.as_str()),
        AxkeyRequest::Verify { key_id, .. } => (KeyOp::Verify, key_id.as_str()),
        AxkeyRequest::NextNonce { key_id } => (KeyOp::NextNonce, key_id.as_str()),
        AxkeyRequest::CheckNonce { key_id, .. } => (KeyOp::CheckNonce, key_id.as_str()),
        AxkeyRequest::PublicKey { key_id } => (KeyOp::PublicKey, key_id.as_str()),
        AxkeyRequest::Fingerprint { key_id } => (KeyOp::Fingerprint, key_id.as_str()),
    };
    acl.authorize(peer_uid, op, key_id)
}

fn handle(
    backend: &mut dyn KeyBackend,
    req: AxkeyRequest,
    peer_uid: u32,
    acl: &AclConfig,
) -> AxkeyResponse {
    if let Err(e) = authorize(peer_uid, acl, &req) {
        return AxkeyResponse::Err {
            message: e.to_string(),
        };
    }
    match req {
        AxkeyRequest::Sign {
            payload_hex,
            key_id,
        } => match hex_decode(&payload_hex).and_then(|p| backend.sign(&key_id, &p)) {
            Ok(sig) => AxkeyResponse::Ok {
                signature_hex: Some(hex_encode(&sig)),
                pubkey_hex: None,
                fingerprint: None,
                nonce: None,
                valid: None,
            },
            Err(e) => AxkeyResponse::Err {
                message: e.to_string(),
            },
        },
        AxkeyRequest::Verify {
            payload_hex,
            signature_hex,
            key_id,
        } => {
            let r = (|| {
                let p = hex_decode(&payload_hex)?;
                let s = hex_decode(&signature_hex)?;
                backend.verify(&key_id, &p, &s)
            })();
            match r {
                Ok(valid) => AxkeyResponse::Ok {
                    signature_hex: None,
                    pubkey_hex: None,
                    fingerprint: None,
                    nonce: None,
                    valid: Some(valid),
                },
                Err(e) => AxkeyResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        AxkeyRequest::NextNonce { key_id } => match backend.next_nonce(&key_id) {
            Ok(nonce) => AxkeyResponse::Ok {
                signature_hex: None,
                pubkey_hex: None,
                fingerprint: None,
                nonce: Some(nonce),
                valid: None,
            },
            Err(e) => AxkeyResponse::Err {
                message: e.to_string(),
            },
        },
        AxkeyRequest::CheckNonce { key_id, nonce } => {
            match backend.check_and_advance_nonce(&key_id, nonce) {
                Ok(()) => AxkeyResponse::Ok {
                    signature_hex: None,
                    pubkey_hex: None,
                    fingerprint: None,
                    nonce: Some(nonce),
                    valid: Some(true),
                },
                Err(e) => AxkeyResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        AxkeyRequest::PublicKey { key_id } => match backend.public_key(&key_id) {
            Ok(pk) => AxkeyResponse::Ok {
                signature_hex: None,
                pubkey_hex: Some(hex_encode(&pk)),
                fingerprint: None,
                nonce: None,
                valid: None,
            },
            Err(e) => AxkeyResponse::Err {
                message: e.to_string(),
            },
        },
        AxkeyRequest::Fingerprint { key_id } => match backend.fingerprint(&key_id) {
            Ok(fp) => AxkeyResponse::Ok {
                signature_hex: None,
                pubkey_hex: None,
                fingerprint: Some(fp),
                nonce: None,
                valid: None,
            },
            Err(e) => AxkeyResponse::Err {
                message: e.to_string(),
            },
        },
    }
}
