use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axiom_config::init_tracing;
use axiom_ipc::{
    bind_socket, read_msg_limited, write_msg, AxldRequest, AxldResponse, AXKEY_SOCKET, AXLD_SOCKET,
    DEFAULT_IPC_MESSAGE_LIMIT,
};
use axld::{parse_category, AxldConfig, AxldService, IotaShimmerAdapter, LocalLedger};
use clap::Parser;
use signal_hook::consts::TERM_SIGNALS;
use signal_hook::flag;

#[derive(Parser, Debug)]
#[command(name = "axld")]
struct Args {
    #[arg(long, default_value = "axiom-dev")]
    device_id: String,
    #[arg(long, default_value = "/var/log/axiom/events")]
    events_dir: PathBuf,
    #[arg(long, default_value = "/data/axld/buffer")]
    buffer_dir: PathBuf,
    #[arg(long, default_value = "/data/axld/anchors.jsonl")]
    anchors_path: PathBuf,
    #[arg(long, default_value = "/data/axld/local_ledger.jsonl")]
    ledger_path: PathBuf,
    /// axkey IPC socket: the key daemon is the only key holder; axld never
    /// opens a key store itself (AXIOM-SEC-012).
    #[arg(long, default_value = AXKEY_SOCKET)]
    axkey_socket: PathBuf,
    #[arg(long, default_value = "local")]
    ledger: String,
    #[arg(long, default_value = "https://api.testnet.shimmer.network")]
    iota_endpoint: String,
    #[arg(long, default_value_t = 8)]
    batch_size: usize,
    #[arg(long, default_value = AXLD_SOCKET)]
    socket: PathBuf,
}

fn main() -> axiom_types::Result<()> {
    init_tracing();
    let args = Args::parse();
    let cfg = AxldConfig {
        device_id: args.device_id,
        events_dir: args.events_dir,
        buffer_dir: args.buffer_dir,
        anchors_path: args.anchors_path,
        batch_size: args.batch_size,
    };
    let keys: Box<dyn axiom_ports::KeyBackend> =
        Box::new(axkey::IpcKeyBackend::new(&args.axkey_socket));
    let iota_outbox = PathBuf::from("/data/axld/iota_outbox.jsonl");
    let use_iota = matches!(args.ledger.as_str(), "iota" | "shimmer");
    let ledger: Box<dyn axiom_ports::AnchorBackend> = if use_iota {
        #[cfg(feature = "iota-live")]
        {
            if std::env::var("AXIOM_IOTA_LIVE").ok().as_deref() == Some("1") {
                let sub = axld::SdkIotaSubmit::from_endpoint(args.iota_endpoint.clone())?;
                Box::new(IotaShimmerAdapter::with_submitter(
                    iota_outbox.clone(),
                    args.iota_endpoint,
                    Some(Box::new(sub)),
                )?)
            } else {
                Box::new(IotaShimmerAdapter::new(
                    iota_outbox.clone(),
                    args.iota_endpoint,
                )?)
            }
        }
        #[cfg(not(feature = "iota-live"))]
        {
            Box::new(IotaShimmerAdapter::new(
                iota_outbox.clone(),
                args.iota_endpoint,
            )?)
        }
    } else {
        Box::new(LocalLedger::new(&args.ledger_path)?)
    };
    let mut svc = AxldService::open(cfg, keys, ledger)?;
    if use_iota {
        svc.attach_outbox(iota_outbox);
    }
    let svc = Arc::new(Mutex::new(svc));

    let stop = Arc::new(AtomicBool::new(false));
    for sig in TERM_SIGNALS {
        flag::register(*sig, Arc::clone(&stop))?;
    }

    let listener = bind_socket(&args.socket)?;
    listener.set_nonblocking(true)?;
    tracing::info!(socket = %args.socket.display(), "axld listening");

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                let req: AxldRequest =
                    match read_msg_limited(&mut stream, DEFAULT_IPC_MESSAGE_LIMIT) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = write_msg(
                                &mut stream,
                                &AxldResponse::Err {
                                    message: e.to_string(),
                                },
                            );
                            continue;
                        }
                    };
                let resp = handle(&svc, req);
                let _ = write_msg(&mut stream, &resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => tracing::warn!("accept: {e}"),
        }
    }
    tracing::info!("axld shutting down");
    Ok(())
}

fn handle(svc: &Arc<Mutex<AxldService>>, req: AxldRequest) -> AxldResponse {
    let mut s = match svc.lock() {
        Ok(g) => g,
        Err(e) => {
            return AxldResponse::Err {
                message: e.to_string(),
            }
        }
    };
    match req {
        AxldRequest::Append { category, payload } => {
            match parse_category(&category).and_then(|c| s.append(c, payload)) {
                Ok(seq) => AxldResponse::Ok {
                    seq: Some(seq),
                    event_count: None,
                    last_root_hex: None,
                    export_path: None,
                },
                Err(e) => AxldResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        AxldRequest::Status => {
            let (seq, batches, root) = s.status();
            AxldResponse::Ok {
                seq: Some(seq),
                event_count: Some(batches),
                last_root_hex: Some(root),
                export_path: None,
            }
        }
        AxldRequest::Export => {
            let out = s.cfg.buffer_dir.join("export.jsonl");
            match s.export_bundle(&out) {
                Ok(p) => AxldResponse::Ok {
                    seq: None,
                    event_count: None,
                    last_root_hex: None,
                    export_path: Some(p.display().to_string()),
                },
                Err(e) => AxldResponse::Err {
                    message: e.to_string(),
                },
            }
        }
        AxldRequest::Flush => match s.flush_batch() {
            Ok(Some(a)) => AxldResponse::Ok {
                seq: None,
                event_count: Some(a.event_count),
                last_root_hex: Some(a.root_hex),
                export_path: None,
            },
            Ok(None) => AxldResponse::Ok {
                seq: None,
                event_count: Some(0),
                last_root_hex: None,
                export_path: None,
            },
            Err(e) => AxldResponse::Err {
                message: e.to_string(),
            },
        },
    }
}
