use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_COMMAND_LINE_BYTES: usize = 64 * 1024;
/// Ingress command deadline for the TCP path (read_bounded_command_line loop).
const COMMAND_DEADLINE: Duration = Duration::from_secs(5);
/// Idle read timeout for the mavlink-UDP socket (lets the loop poll the stop flag).
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(5);

fn read_bounded_command_line<R, F>(
    reader: &mut R,
    mut set_timeout: F,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<Option<String>>
where
    R: BufRead,
    F: FnMut(Duration) -> std::io::Result<()>,
{
    let mut bytes = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "command deadline exceeded",
            ));
        }
        set_timeout(remaining)?;
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            break;
        }
        let line_end = available.iter().position(|byte| *byte == b'\n');
        let take = line_end.map_or(available.len(), |index| index + 1);
        let content_len = bytes.len() + take - usize::from(line_end.is_some());
        if content_len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "command line too large",
            ));
        }
        bytes.extend_from_slice(&available[..take]);
        reader.consume(take);
        if line_end.is_some() {
            break;
        }
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

use axiom_config::init_tracing;
use axiom_ipc::{AXKEY_SOCKET, AXLD_SOCKET};
use axiom_ports::FcTransport;
use axiom_types::{Result, Timestamp};
use axsign::{
    AxsignProxy, CanIngress, CanIngressOutcome, CommandAuthority, IpcAuditSink, MavCommand,
    MavlinkV2Codec, OperatorSigner, ProxyDecision, MAX_FRAME_BYTES,
};
use clap::Parser;
use signal_hook::consts::TERM_SIGNALS;
use signal_hook::flag;

#[derive(Parser, Debug)]
#[command(name = "axsign")]
struct Args {
    #[arg(long, default_value = "uav-001")]
    device_id: String,
    /// axkey IPC socket: the key daemon is the only key holder; axsign
    /// never opens a key store itself (AXIOM-SEC-012).
    #[arg(long, default_value = AXKEY_SOCKET)]
    axkey_socket: PathBuf,
    /// axld IPC socket used for every audit append (axsign never opens the
    /// event store itself; axld is the single audit writer).
    #[arg(long, default_value = AXLD_SOCKET)]
    axld_socket: PathBuf,
    #[arg(long, default_value = "127.0.0.1:14550")]
    listen: String,
    /// Ingress mode: tcp-json (host demo), mavlink-udp (binary MAVLink v2 envelope), or can (CAN FD segmented envelope).
    #[arg(long, default_value = "tcp-json")]
    ingress: String,
    /// FC target ip:port for mavlink-udp forwarding; no forwarding without it.
    #[arg(long)]
    fc_target: Option<String>,
    /// CAN interface for --ingress can (CAN FD, segmented envelopes).
    #[arg(long, default_value = "vcan0")]
    can_if: String,
    /// CAN egress interface for --ingress can forwarding; must differ from
    /// --can-if in any compliant topology. No forwarding without it.
    #[arg(long)]
    can_if_out: Option<String>,
    /// CAN bitrate recorded at connect (link bring-up is provisioning).
    #[arg(long, default_value_t = 500_000)]
    can_bitrate: u32,
    #[arg(long)]
    sign_sample: bool,
    /// Sign one command, print the hex MAVLink v2 envelope frame, exit.
    #[arg(long)]
    sign_frame: bool,
    /// Sign with an operator seed (0600 file, 32-byte hex) instead of the
    /// device store; used by the ground station, never by the device daemon.
    #[arg(long)]
    operator_seed_file: Option<PathBuf>,
    /// Nonce to embed when signing with --operator-seed-file (operator-managed).
    #[arg(long, default_value_t = 1)]
    operator_nonce: u64,
    /// Timestamp to embed when signing with --operator-seed-file (default: now).
    #[arg(long)]
    operator_ts: Option<i64>,
    /// Operator public-key allowlist: JSON array of {"id","pubkey_hex"}, max 8.
    /// Required for production command authority (AXIOM-SEC-003).
    #[arg(long)]
    operator_keys: Option<PathBuf>,
    /// Durable per-sender nonce watermarks for operator keys.
    #[arg(long, default_value = "/data/axiom/axsign/operator-nonces.json")]
    operator_nonces: PathBuf,
    /// Lab/legacy: accept commands signed by the device identity key. Refused
    /// when AXIOM_ALLOW_SOFTKEY=0; never combine with --operator-keys.
    #[arg(long)]
    allow_device_key_commands: bool,
    #[arg(long, default_value_t = 400)]
    msg_id: u32,
    #[arg(long, default_value = "ARM")]
    payload: String,
}

fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();

    if args.sign_sample {
        let keys = ipc_keys(&args)?;
        let mut proxy = AxsignProxy::new(keys, &args.device_id);
        let cmd = proxy.sign_command(args.msg_id, args.payload.as_bytes())?;
        println!("{}", serde_json::to_string_pretty(&cmd).unwrap());
        return Ok(());
    }

    if args.sign_frame {
        let frame = if let Some(seed_file) = args.operator_seed_file.as_deref() {
            // Ground-station path: the device private key is never involved.
            let signer = OperatorSigner::from_seed_file(seed_file)?;
            let ts = args
                .operator_ts
                .unwrap_or_else(|| Timestamp::now().as_second());
            signer.sign_frame(
                &args.device_id,
                args.msg_id,
                args.payload.as_bytes(),
                args.operator_nonce,
                ts,
            )?
        } else {
            let keys = ipc_keys(&args)?;
            let mut proxy = AxsignProxy::new(keys, &args.device_id);
            proxy.sign_frame(args.msg_id, args.payload.as_bytes())?
        };
        println!("{}", hex::encode(frame));
        return Ok(());
    }

    let proxy = command_authority_proxy(&args)?;
    let audit = IpcAuditSink::new(args.axld_socket.clone());

    let stop = Arc::new(AtomicBool::new(false));
    for sig in TERM_SIGNALS {
        flag::register(*sig, Arc::clone(&stop))?;
    }

    match args.ingress.as_str() {
        "mavlink-udp" => run_mavlink_udp(args, proxy, audit, stop),
        "can" => run_can_ingress(args, proxy, audit, stop),
        "tcp-json" => run_tcp_json(args, proxy, audit, stop),
        other => Err(axiom_types::AxiomError::Config(format!(
            "unknown ingress mode: {other}"
        ))),
    }
}

/// IPC key backend client: axkey (the only key holder) does every
/// sign/verify/nonce operation; axsign holds no key material or store path.
fn ipc_keys(args: &Args) -> Result<Box<dyn axiom_ports::KeyBackend>> {
    Ok(Box::new(axkey::IpcKeyBackend::new(&args.axkey_socket)))
}

/// Build the daemon proxy for the configured command authority.
///
/// Production requires an operator allowlist; the device-key path is an
/// explicit lab mode and is refused when softkey is banned (AXIOM-SEC-003).
fn command_authority_proxy(args: &Args) -> Result<AxsignProxy> {
    let softkey_banned = std::env::var("AXIOM_ALLOW_SOFTKEY").ok().as_deref() == Some("0");
    let authority = axsign::resolve_command_authority(
        args.operator_keys.is_some(),
        args.allow_device_key_commands,
        softkey_banned,
    )?;
    let keys = ipc_keys(args)?;
    match authority {
        CommandAuthority::Operator => {
            let path = args
                .operator_keys
                .as_deref()
                .expect("operator authority requires --operator-keys");
            let allowlist = axsign::load_operator_key_allowlist(path)?;
            let nonces = axkey::SenderNonceStore::open_or_create(&args.operator_nonces)?;
            tracing::info!(
                allowlist = %path.display(),
                nonces = %args.operator_nonces.display(),
                operators = allowlist.len(),
                "command authority: operator allowlist"
            );
            AxsignProxy::new_with_operator_keys(keys, &args.device_id, allowlist, nonces)
        }
        CommandAuthority::DeviceKey => {
            tracing::warn!(
                "command authority: device identity key (LAB MODE) — not for production"
            );
            Ok(AxsignProxy::new(keys, &args.device_id))
        }
    }
}

fn run_tcp_json(
    args: Args,
    mut proxy: AxsignProxy,
    audit: IpcAuditSink,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    // Same reject-audit bound as the deployed ingresses (AXIOM-SEC-004).
    let mut audit = axsign::bounded_audit(Box::new(audit));
    let listener = TcpListener::bind(&args.listen)?;
    listener.set_nonblocking(true)?;
    tracing::info!(listen = %args.listen, "axsign fail-closed proxy (tcp-json demo ingress)");

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                let read_stream = stream.try_clone()?;
                let mut reader = BufReader::new(read_stream);
                let line = match read_bounded_command_line(
                    &mut reader,
                    |timeout| stream.set_read_timeout(Some(timeout)),
                    MAX_COMMAND_LINE_BYTES,
                    Instant::now() + COMMAND_DEADLINE,
                ) {
                    Ok(Some(line)) => line,
                    Ok(None) => continue,
                    Err(e) => {
                        let _ = writeln!(
                            stream,
                            r#"{{"decision":"reject","reason":"invalid_or_timed_out_input"}}"#
                        );
                        tracing::debug!("command input rejected: {e}");
                        continue;
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let cmd: MavCommand = match serde_json::from_str(&line) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ =
                            writeln!(stream, r#"{{"decision":"reject","reason":"bad_json:{e}"}}"#);
                        continue;
                    }
                };
                match proxy.process_with_audit(&cmd, &mut audit) {
                    Ok(ProxyDecision::Accept) => {
                        let _ =
                            writeln!(stream, r#"{{"decision":"accept","msg_id":{}}}"#, cmd.msg_id);
                    }
                    Ok(ProxyDecision::Reject(reason)) => {
                        let _ = writeln!(
                            stream,
                            r#"{{"decision":"reject","reason":"{reason}","msg_id":{}}}"#,
                            cmd.msg_id
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(stream, r#"{{"decision":"reject","reason":"{e}"}}"#);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => tracing::warn!("accept: {e}"),
        }
    }
    tracing::info!("axsign shutting down");
    Ok(())
}

fn run_mavlink_udp(
    args: Args,
    mut proxy: AxsignProxy,
    audit: IpcAuditSink,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    use std::net::UdpSocket;

    // Accepted commands are always audited; rejects are bounded so an
    // unauthenticated peer cannot drive unbounded audit-disk growth.
    let mut audit = axsign::bounded_audit(Box::new(audit));

    let socket = UdpSocket::bind(&args.listen)?;
    socket.set_read_timeout(Some(SOCKET_READ_TIMEOUT))?;
    let mut fc = match &args.fc_target {
        Some(target) => Some(axsign::UdpFcTransport::connect(target)?),
        None => None,
    };
    tracing::info!(
        listen = %args.listen,
        fc = ?args.fc_target,
        "axsign fail-closed proxy (mavlink-udp ingress)"
    );

    let mut buf = vec![0u8; MAX_FRAME_BYTES];
    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                let raw = &buf[..n];
                let peer_str = peer.to_string();
                match MavlinkV2Codec.decode_frame(raw) {
                    Ok(cmd) => {
                        let fc_ref: Option<&mut dyn FcTransport> =
                            fc.as_mut().map(|f| f as &mut dyn FcTransport);
                        match proxy.process_decoded(&cmd, raw, &mut audit, fc_ref, Some(&peer_str))
                        {
                            Ok(ProxyDecision::Accept) => {
                                tracing::info!(msg_id = cmd.msg_id, "accepted command");
                            }
                            Ok(ProxyDecision::Reject(reason)) => {
                                tracing::warn!(msg_id = cmd.msg_id, "rejected: {reason}");
                            }
                            Err(e) => tracing::error!("audit failure: {e}"),
                        }
                    }
                    Err(e) => {
                        // Malformed frames are logged only (no audit), matching
                        // the TCP input-error precedent.
                        tracing::debug!("malformed frame dropped: {e}");
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => tracing::warn!("recv_from: {e}"),
        }
    }
    tracing::info!("axsign shutting down");
    Ok(())
}

fn run_can_ingress(
    args: Args,
    mut proxy: AxsignProxy,
    audit: IpcAuditSink,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    // Same audit discipline as mavlink-udp: accepts always audited,
    // rejects token-bucket bounded (GAP-PERF-02).
    let mut audit = axsign::bounded_audit(Box::new(audit));

    // AXIOM-SEC-015: refuse a same-interface topology at startup, and let
    // the kernel drop non-0x321 frames before they reach the reassembler.
    axsign::can::validate_can_topology(&args.can_if, args.can_if_out.as_deref())?;
    let socket = axsign::can::open_can_ingress_socket(&args.can_if)?;
    let mut fc = match &args.can_if_out {
        Some(iface) => Some(axsign::CanFcTransport::connect(iface, args.can_bitrate)?),
        None => None,
    };
    tracing::info!(
        listen = %args.can_if,
        fc = ?args.can_if_out,
        "axsign fail-closed proxy (can ingress)"
    );

    let mut ingress = CanIngress::new();
    let mut buf = [0u8; 72]; // struct canfd_frame
    while !stop.load(Ordering::Relaxed) {
        match axsign::can::recv_canfd_frame(&socket, &mut buf) {
            Ok(n) => {
                let peer = format!("can:{}", args.can_if);
                let fc_ref: Option<&mut dyn FcTransport> =
                    fc.as_mut().map(|f| f as &mut dyn FcTransport);
                match ingress.push_raw_frame(&buf[..n], &mut proxy, &mut audit, fc_ref, &peer) {
                    Ok(CanIngressOutcome::Decided { msg_id, decision }) => match decision {
                        ProxyDecision::Accept => {
                            tracing::info!(msg_id, "accepted command");
                        }
                        ProxyDecision::Reject(reason) => {
                            tracing::warn!(msg_id, "rejected: {reason}");
                        }
                    },
                    Ok(CanIngressOutcome::Ignored) => {}
                    Err(e) => tracing::error!("audit failure: {e}"),
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => tracing::warn!("recv: {e}"),
        }
    }
    tracing::info!("axsign shutting down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_reader_rejects_line_over_limit() {
        let input = vec![b'x'; MAX_COMMAND_LINE_BYTES + 1];
        let mut reader = BufReader::new(Cursor::new(input));
        let result = read_bounded_command_line(
            &mut reader,
            |_| Ok(()),
            MAX_COMMAND_LINE_BYTES,
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn bounded_reader_accepts_line_at_limit() {
        let mut input = vec![b'x'; MAX_COMMAND_LINE_BYTES];
        input.push(b'\n');
        let mut reader = BufReader::new(Cursor::new(input));
        let line = read_bounded_command_line(
            &mut reader,
            |_| Ok(()),
            MAX_COMMAND_LINE_BYTES,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(line.len(), MAX_COMMAND_LINE_BYTES);
    }
}
