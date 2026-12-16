//! axctl — Facade over Unix IPC only (SOLID: no in-process engines).

use std::path::PathBuf;
use std::process::ExitCode;

use axiom_config::init_tracing;
use axiom_ipc::{
    request, AxkeyRequest, AxkeyResponse, AxldRequest, AxldResponse, AxotaRequest, AxotaResponse,
    AXKEY_SOCKET, AXLD_SOCKET, AXOTA_SOCKET,
};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "axctl", about = "Axiom OS operator CLI (IPC facade)")]
struct Args {
    #[arg(long, default_value = AXKEY_SOCKET, global = true)]
    axkey_socket: PathBuf,

    #[arg(long, default_value = AXLD_SOCKET, global = true)]
    axld_socket: PathBuf,

    #[arg(long, default_value = AXOTA_SOCKET, global = true)]
    axota_socket: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    Status,
    #[command(subcommand)]
    Device(DeviceCmd),
    #[command(subcommand)]
    Chain(ChainCmd),
    #[command(subcommand)]
    Ota(OtaCmd),
    #[command(subcommand)]
    Key(KeyCmd),
}

#[derive(Subcommand, Debug)]
enum DeviceCmd {
    Info,
}

#[derive(Subcommand, Debug)]
enum ChainCmd {
    Status,
    Export,
    Flush,
}

#[derive(Subcommand, Debug)]
enum OtaCmd {
    Status,
    /// Authorize a manufacturer-signed release manifest (OtaManifest JSON):
    /// the daemon verifies the signature and allowlists the attested digest.
    Register {
        manifest: PathBuf,
    },
    Check {
        bundle: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum KeyCmd {
    Fingerprint {
        #[arg(long, default_value = "device_identity")]
        key_id: String,
    },
}

fn main() -> ExitCode {
    init_tracing();
    let args = Args::parse();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> axiom_types::Result<()> {
    match args.cmd {
        Cmd::Status => {
            let fp = key_fingerprint(&args.axkey_socket, "device_identity")?;
            let st: AxldResponse = request(&args.axld_socket, &AxldRequest::Status)?;
            let ota: AxotaResponse = request(&args.axota_socket, &AxotaRequest::Status)?;
            println!("axctl status (IPC)");
            println!("  key_fingerprint={fp}");
            if let AxldResponse::Ok {
                seq,
                event_count,
                last_root_hex,
                ..
            } = st
            {
                println!(
                    "  events_seq={} batches={} link={}",
                    seq.unwrap_or(0),
                    event_count.unwrap_or(0),
                    last_root_hex.unwrap_or_default()
                );
            }
            if let AxotaResponse::Ok { active_slot, .. } = ota {
                println!("  ota_active_slot={}", active_slot.unwrap_or_default());
            }
        }
        Cmd::Device(DeviceCmd::Info) => {
            let resp: AxkeyResponse = request(
                &args.axkey_socket,
                &AxkeyRequest::PublicKey {
                    key_id: "device_identity".into(),
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        Cmd::Chain(ChainCmd::Status) => {
            let st: AxldResponse = request(&args.axld_socket, &AxldRequest::Status)?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Chain(ChainCmd::Export) => {
            let st: AxldResponse = request(&args.axld_socket, &AxldRequest::Export)?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Chain(ChainCmd::Flush) => {
            let st: AxldResponse = request(&args.axld_socket, &AxldRequest::Flush)?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Ota(OtaCmd::Status) => {
            let st: AxotaResponse = request(&args.axota_socket, &AxotaRequest::Status)?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Ota(OtaCmd::Register { manifest }) => {
            let manifest_json = std::fs::read_to_string(&manifest)?;
            let st: AxotaResponse = request(
                &args.axota_socket,
                &AxotaRequest::RegisterManifest { manifest_json },
            )?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Ota(OtaCmd::Check { bundle }) => {
            let st: AxotaResponse = request(
                &args.axota_socket,
                &AxotaRequest::Check {
                    bundle_path: bundle.display().to_string(),
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&st).unwrap());
        }
        Cmd::Key(KeyCmd::Fingerprint { key_id }) => {
            println!("{}", key_fingerprint(&args.axkey_socket, &key_id)?);
        }
    }
    Ok(())
}

fn key_fingerprint(sock: &std::path::Path, key_id: &str) -> axiom_types::Result<String> {
    let resp: AxkeyResponse = request(
        sock,
        &AxkeyRequest::Fingerprint {
            key_id: key_id.into(),
        },
    )?;
    match resp {
        AxkeyResponse::Ok {
            fingerprint: Some(fp),
            ..
        } => Ok(fp),
        AxkeyResponse::Err { message } => Err(axiom_types::AxiomError::Ipc(message)),
        _ => Err(axiom_types::AxiomError::Ipc("missing fingerprint".into())),
    }
}
