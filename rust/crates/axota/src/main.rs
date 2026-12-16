use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axiom_config::init_tracing;
use axiom_ipc::{
    bind_socket, read_msg_limited, request, write_msg, AxldRequest, AxldResponse, AxotaRequest,
    AxotaResponse, AXLD_SOCKET, AXOTA_SOCKET, DEFAULT_IPC_MESSAGE_LIMIT,
};
use axiom_ports::AuditSink;
use axiom_types::{AxiomError, EventCategory, Result};
use axota::{AxotaEngine, FileRollbackCounter, OtaProfile, UnknownEvStateProvider};
use clap::Parser;
use signal_hook::consts::TERM_SIGNALS;
use signal_hook::flag;

struct AxldAuditSink;
impl AuditSink for AxldAuditSink {
    fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
        let response: AxldResponse = request(
            std::path::Path::new(AXLD_SOCKET),
            &AxldRequest::Append {
                category: serde_json::to_value(category)
                    .map_err(|e| AxiomError::Other(e.to_string()))?
                    .as_str()
                    .unwrap_or("security_alert")
                    .to_string(),
                payload,
            },
        )?;
        match response {
            AxldResponse::Ok { seq: Some(seq), .. } => Ok(seq),
            AxldResponse::Err { message } => Err(AxiomError::Ipc(message)),
            _ => Err(AxiomError::Ipc("axld returned no event sequence".into())),
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "axota")]
struct Args {
    #[arg(long, default_value = "/data/axiom/ota/allowlist.json")]
    allowlist: PathBuf,
    #[arg(long, default_value = "/data/axiom/ota/slots")]
    install_dir: PathBuf,
    /// File-backed anti-rollback counter (JSON `{"min_version": u64}`).
    #[arg(long, default_value = "/data/axiom/ota/rollback.json")]
    rollback_counter: PathBuf,
    /// Hex-encoded (64 chars) manufacturer public key the OTA manifests are
    /// verified against. Without it every manifest is rejected with
    /// `manufacturer_key_not_provisioned`.
    #[arg(long)]
    manufacturer_public_key: Option<PathBuf>,
    #[arg(long, default_value = AXOTA_SOCKET)]
    socket: PathBuf,
    /// Manufacturer-signed release manifest (OtaManifest JSON) to authorize
    /// into the registry: verified against the provisioned manufacturer key,
    /// then its digest is allowlisted. Raw-hash registration is gone.
    #[arg(long)]
    register_manifest: Option<PathBuf>,
    #[arg(long)]
    check: Option<PathBuf>,
    #[arg(long)]
    apply: Option<PathBuf>,
    /// Confirm a successful boot of `<version>` for the registered bundle
    /// identified by `--bundle-sha256`, advancing the anti-rollback floor
    /// (AXIOM-SEC-006). The boot-success/RAUC mark-good hook that invokes
    /// this is outstanding hardware/boot integration (GAP-P4-01).
    #[arg(long, value_name = "VERSION")]
    confirm_boot: Option<u32>,
    /// Bundle SHA-256 (64 hex chars) that was booted; required with
    /// `--confirm-boot`.
    #[arg(long, value_name = "HEX")]
    bundle_sha256: Option<String>,
    /// One-time provisioning: create the rollback counter at floor 0.
    /// Refuses to overwrite an existing counter.
    #[arg(long, conflicts_with_all = ["confirm_boot", "bundle_sha256"])]
    init_rollback_floor: bool,
    /// Fail closed when the rollback counter file is missing (production).
    #[arg(long)]
    rollback_counter_required: bool,
    /// Device profile. `ev` routes both CLI and IPC applies through the
    /// charging/driving interlock; until a live state source is provisioned
    /// the default provider reports `unknown`, so applies are blocked (fail
    /// closed) — AXIOM-SEC-008 / S-EV Cluster 5.
    #[arg(long, value_enum, default_value_t = ProfileArg::Standard)]
    profile: ProfileArg,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
enum ProfileArg {
    #[default]
    Standard,
    Ev,
}

impl From<ProfileArg> for OtaProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Standard => OtaProfile::Standard,
            ProfileArg::Ev => OtaProfile::Ev,
        }
    }
}

/// Load a provisioned manufacturer public key file: 64 hex chars (32 bytes),
/// trailing whitespace tolerated.
fn read_manufacturer_public_key(path: &Path) -> Result<[u8; 32]> {
    let raw = fs::read_to_string(path)?;
    let bytes = hex::decode(raw.trim()).map_err(|e| {
        AxiomError::Config(format!(
            "manufacturer public key {}: bad hex: {e}",
            path.display()
        ))
    })?;
    let len = bytes.len();
    bytes.try_into().map_err(|_| {
        AxiomError::Config(format!(
            "manufacturer public key {}: expected 32 bytes (64 hex chars), got {} bytes",
            path.display(),
            len
        ))
    })
}

/// Validate the `--confirm-boot`/`--bundle-sha256` pair, normalizing the
/// digest to lower-case hex. Returns `None` when no confirmation was asked.
fn confirm_boot_request(args: &Args) -> Result<Option<(u32, String)>> {
    let Some(version) = args.confirm_boot else {
        if args.bundle_sha256.is_some() {
            return Err(AxiomError::Config(
                "--bundle-sha256 requires --confirm-boot".into(),
            ));
        }
        return Ok(None);
    };
    let hash = args
        .bundle_sha256
        .as_deref()
        .ok_or_else(|| AxiomError::Config("--confirm-boot requires --bundle-sha256".into()))?;
    let decoded = hex::decode(hash.trim())
        .map_err(|e| AxiomError::Config(format!("--bundle-sha256 is not hex: {e}")))?;
    if decoded.len() != 32 {
        return Err(AxiomError::Config(format!(
            "--bundle-sha256 must be 32 bytes (64 hex chars), got {} bytes",
            decoded.len()
        )));
    }
    Ok(Some((version, hex::encode(decoded))))
}

fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let profile: OtaProfile = args.profile.into();

    // One-time provisioning must run before the engine opens in required mode.
    if args.init_rollback_floor {
        FileRollbackCounter::initialize(&args.rollback_counter)?;
        println!(
            "initialized rollback floor at {}",
            args.rollback_counter.display()
        );
        return Ok(());
    }

    // No key store here, ever: the engine holds no key material — manifest
    // authentication uses only the provisioned manufacturer public key.
    let mut eng = if args.rollback_counter_required {
        AxotaEngine::open_required(&args.allowlist, &args.install_dir, &args.rollback_counter)?
    } else {
        AxotaEngine::open(&args.allowlist, &args.install_dir, &args.rollback_counter)?
    };
    if let Some(pk_path) = &args.manufacturer_public_key {
        eng.with_manufacturer_public_key(read_manufacturer_public_key(pk_path)?);
    }

    if let Some((version, hash)) = confirm_boot_request(&args)? {
        eng.confirm_boot(version, &hash, &mut AxldAuditSink)?;
        println!("confirmed version={version} hash={hash}");
        return Ok(());
    }
    if let Some(manifest_path) = args.register_manifest {
        let data = fs::read_to_string(&manifest_path)?;
        let manifest: axota::OtaManifest = serde_json::from_str(&data).map_err(|e| {
            AxiomError::Config(format!(
                "{}: bad manifest json: {e}",
                manifest_path.display()
            ))
        })?;
        eng.register_authorized(&manifest, &mut AxldAuditSink)?;
        println!("registered {}", manifest.bundle_sha256_hex);
        return Ok(());
    }
    if let Some(p) = args.check {
        let d = eng.check_bundle(&p)?;
        println!(
            "accepted={} reason={} hash={}",
            d.accepted, d.reason, d.hash_hex
        );
        return Ok(());
    }
    if let Some(p) = args.apply {
        let provider = UnknownEvStateProvider;
        let d = eng.apply_with_profile(profile, &p, &provider, &mut AxldAuditSink)?;
        println!(
            "accepted={} reason={} hash={} active={}",
            d.accepted,
            d.reason,
            d.hash_hex,
            eng.active_slot()
        );
        return Ok(());
    }

    let stop = Arc::new(AtomicBool::new(false));
    for sig in TERM_SIGNALS {
        flag::register(*sig, Arc::clone(&stop))?;
    }

    let listener = bind_socket(&args.socket)?;
    listener.set_nonblocking(true)?;
    tracing::info!(socket = %args.socket.display(), "axota listening");

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                let req: AxotaRequest =
                    match read_msg_limited(&mut stream, DEFAULT_IPC_MESSAGE_LIMIT) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = write_msg(
                                &mut stream,
                                &AxotaResponse::Err {
                                    message: e.to_string(),
                                },
                            );
                            continue;
                        }
                    };
                let resp = match req {
                    AxotaRequest::Check { bundle_path } => {
                        match eng.check_bundle(PathBuf::from(bundle_path).as_path()) {
                            Ok(d) => AxotaResponse::Ok {
                                accepted: Some(d.accepted),
                                reason: Some(d.reason),
                                active_slot: Some(eng.active_slot().into()),
                            },
                            Err(e) => AxotaResponse::Err {
                                message: e.to_string(),
                            },
                        }
                    }
                    AxotaRequest::Apply { bundle_path } => {
                        let provider = UnknownEvStateProvider;
                        match eng.apply_with_profile(
                            profile,
                            PathBuf::from(bundle_path).as_path(),
                            &provider,
                            &mut AxldAuditSink,
                        ) {
                            Ok(d) => AxotaResponse::Ok {
                                accepted: Some(d.accepted),
                                reason: Some(d.reason),
                                active_slot: Some(eng.active_slot().into()),
                            },
                            Err(e) => AxotaResponse::Err {
                                message: e.to_string(),
                            },
                        }
                    }
                    AxotaRequest::Status => AxotaResponse::Ok {
                        accepted: None,
                        reason: None,
                        active_slot: Some(eng.active_slot().into()),
                    },
                    AxotaRequest::Register { .. } => AxotaResponse::Err {
                        message: "register_requires_manifest".into(),
                    },
                    AxotaRequest::RegisterManifest { manifest_json } => {
                        let outcome = serde_json::from_str::<axota::OtaManifest>(&manifest_json)
                            .map_err(|e| AxiomError::Config(format!("bad manifest json: {e}")))
                            .and_then(|m| eng.register_authorized(&m, &mut AxldAuditSink));
                        match outcome {
                            Ok(()) => AxotaResponse::Ok {
                                accepted: Some(true),
                                reason: Some("registered".into()),
                                active_slot: Some(eng.active_slot().into()),
                            },
                            Err(e) => AxotaResponse::Err {
                                message: e.to_string(),
                            },
                        }
                    }
                };
                let _ = write_msg(&mut stream, &resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => tracing::warn!("accept: {e}"),
        }
    }
    tracing::info!("axota shutting down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Result<Args> {
        let mut argv = vec!["axota"];
        argv.extend_from_slice(extra);
        Args::try_parse_from(argv).map_err(|e| AxiomError::Config(e.to_string()))
    }

    #[test]
    fn sec006_confirm_boot_requires_a_bundle_digest() {
        let args = parse(&["--confirm-boot", "2"]).unwrap();
        let err = confirm_boot_request(&args).unwrap_err();
        assert!(
            err.to_string().contains("requires --bundle-sha256"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn sec006_bundle_digest_without_confirm_boot_is_refused() {
        let args = parse(&["--bundle-sha256", &"ab".repeat(32)]).unwrap();
        let err = confirm_boot_request(&args).unwrap_err();
        assert!(
            err.to_string().contains("requires --confirm-boot"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn sec006_confirm_boot_validates_and_normalizes_the_digest() {
        for bad in ["zz", "00", &"ab".repeat(31)] {
            let args = parse(&["--confirm-boot", "2", "--bundle-sha256", bad]).unwrap();
            assert!(
                confirm_boot_request(&args).is_err(),
                "digest {bad:?} must be refused"
            );
        }
        let upper = "AB".repeat(32);
        let args = parse(&["--confirm-boot", "2", "--bundle-sha256", &upper]).unwrap();
        assert_eq!(
            confirm_boot_request(&args).unwrap(),
            Some((2, "ab".repeat(32)))
        );
    }

    #[test]
    fn sec006_init_rollback_floor_cannot_be_combined_with_confirm() {
        assert!(parse(&["--init-rollback-floor", "--confirm-boot", "2"]).is_err());
        assert!(parse(&["--init-rollback-floor", "--bundle-sha256", &"ab".repeat(32)]).is_err());
    }

    #[test]
    fn sec006_rollback_required_flag_parses() {
        let args = parse(&["--rollback-counter-required"]).unwrap();
        assert!(args.rollback_counter_required);
        assert!(!args.init_rollback_floor);
    }

    #[test]
    fn sec008_profile_defaults_to_standard() {
        let args = parse(&[]).unwrap();
        assert_eq!(OtaProfile::from(args.profile), OtaProfile::Standard);
    }

    #[test]
    fn sec008_ev_profile_parses() {
        let args = parse(&["--profile", "ev"]).unwrap();
        assert_eq!(OtaProfile::from(args.profile), OtaProfile::Ev);
        assert!(parse(&["--profile", "bogus"]).is_err());
    }
}
