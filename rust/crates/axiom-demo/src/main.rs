//! Phase 1 host demo after SOLID refactor.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use axiom_config::init_tracing;
use axiom_types::EventCategory;
use axld::{AxldConfig, AxldService};
use axota::{AxotaEngine, RollbackCounter};
use axsign::{AxsignProxy, MavCommand, ProxyDecision};
use axverify::verify_logs;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "axiom-demo")]
struct Args {
    /// Persist demo state here (for second-host verification) instead of a
    /// temporary directory that is deleted on exit.
    #[arg(long)]
    base_dir: Option<PathBuf>,
}

fn main() -> ExitCode {
    init_tracing();
    let args = Args::parse();
    // Keep the temporary directory alive for the whole run when no explicit
    // base directory is given.
    let mut _tmp: Option<tempfile::TempDir> = None;
    let base = match args.base_dir {
        Some(path) => {
            if let Err(e) = fs::create_dir_all(&path) {
                eprintln!("demo failed: create base dir {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
            path
        }
        None => match tempfile::tempdir() {
            Ok(dir) => {
                let path = dir.path().to_path_buf();
                _tmp = Some(dir);
                path
            }
            Err(e) => {
                eprintln!("demo failed: tempdir: {e}");
                return ExitCode::FAILURE;
            }
        },
    };
    match run(&base) {
        Ok(()) => {
            println!("\nPhase 1 host demo OK");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("demo failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(base: &Path) -> axiom_types::Result<()> {
    let keys_path = base.join("keys").join("keys.json");
    let events = base.join("events");
    let anchors = base.join("anchors.jsonl");

    let icao = std::env::var("AXIOM_ICAO_ADDRESS").unwrap_or_else(|_| "000000".into());
    let uspace = std::env::var("AXIOM_U_SPACE_CATEGORY").unwrap_or_else(|_| "U-S1".into());
    let vertical = std::env::var("AXIOM_VERTICAL").unwrap_or_else(|_| "uav".into());

    println!("== softkey via KeyBackend ==");
    let keys = axkey::open_key_backend("softkey", &keys_path)?;
    println!("fingerprint={}", keys.fingerprint(axkey::DEFAULT_KEY_ID)?);
    // Export public keys only. A second host must verify without ever receiving
    // the private key store (`keys.json`).
    fs::write(
        base.join("device_public_key.hex"),
        hex::encode(keys.public_key(axkey::DEFAULT_KEY_ID)?),
    )?;
    fs::write(
        base.join("anchor_public_key.hex"),
        hex::encode(keys.public_key(axkey::ANCHOR_KEY_ID)?),
    )?;

    let cfg = AxldConfig {
        device_id: "uav-demo".into(),
        events_dir: events.clone(),
        buffer_dir: base.join("buf"),
        anchors_path: anchors.clone(),
        batch_size: 2,
    };
    let mut audit = AxldService::open_softkey_local(cfg, &keys_path, base.join("ledger.jsonl"))?;
    audit.append(
        EventCategory::Boot,
        serde_json::json!({
            "stage": "ready",
            "tags": {
                "vertical": vertical,
                "icao_address": icao,
                "u_space_category": uspace,
            }
        }),
    )?;
    println!("UAV tags: icao={icao} u_space={uspace}");

    println!("== axsign fail-closed ==");
    let keys2 = axkey::open_key_backend("softkey", &keys_path)?;
    let mut proxy = AxsignProxy::new(keys2, "uav-demo");
    let unsigned = MavCommand {
        msg_id: 400,
        payload_hex: hex::encode(b"ARM"),
        nonce: None,
        sig_hex: None,
        ts: None,
    };
    assert_eq!(
        proxy.process_with_audit(&unsigned, &mut audit)?,
        ProxyDecision::Reject("unsigned")
    );
    println!("unsigned → dropped");

    let signed = proxy.sign_command(400, b"ARM")?;
    assert_eq!(
        proxy.process_with_audit(&signed, &mut audit)?,
        ProxyDecision::Accept
    );
    println!("signed → accepted");
    assert_eq!(
        proxy.process_with_audit(&signed, &mut audit)?,
        ProxyDecision::Reject("replay")
    );
    println!("replay → dropped");

    let _ = audit.flush_batch()?;

    println!("== axverify ==");
    let report = verify_logs(&events, &anchors, Some(&keys_path))?;
    println!(
        "ok={} events={} anchors={}",
        report.ok, report.events_checked, report.anchors_checked
    );
    if !report.ok {
        for g in &report.gaps {
            eprintln!("GAP: {g}");
        }
        return Err(axiom_types::AxiomError::Other("verify failed".into()));
    }

    println!("== axota ==");
    // The manufacturer signing key lives offline; the aircraft is provisioned
    // with its public key only. A fresh softkey store stands in for the
    // offline key here (fresh store = fresh seed).
    let mut mfr = axkey::SoftKeyBackend::open(base.join("manufacturer").join("keys.json"))?;
    let mfr_pub = mfr.public_key(axkey::OTA_KEY_ID)?;
    fs::write(
        base.join("manufacturer_public_key.hex"),
        hex::encode(mfr_pub),
    )?;

    let mut ota = AxotaEngine::open(
        base.join("allow.json"),
        base.join("slots"),
        base.join("rollback.json"),
    )?;
    ota.with_manufacturer_public_key(mfr_pub);

    let rogue = base.join("rogue.raucb");
    fs::write(&rogue, b"rogue")?;
    let d = ota.check_bundle(&rogue)?;
    assert!(!d.accepted);
    println!("rogue → rejected ({})", d.reason);

    let good = base.join("good.raucb");
    fs::write(&good, b"firmware-v1")?;
    let hash = hex::encode(AxotaEngine::bundle_hash(&good)?);
    let released = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut manifest = axota::OtaManifest {
        bundle_sha256_hex: hash,
        firmware_version: 1,
        released_unix: released,
        manufacturer: "axiom-demo".into(),
        signature_hex: String::new(),
    };
    manifest.signature_hex = hex::encode(mfr.sign(axkey::OTA_KEY_ID, &manifest.signing_bytes())?);
    fs::write(
        axota::bundle_manifest_path(&good),
        serde_json::to_string_pretty(&manifest)
            .map_err(|e| axiom_types::AxiomError::Other(e.to_string()))?,
    )?;
    // Registration is authorized: only a manifest that verifies against the
    // provisioned manufacturer key may add its hash to the allowlist.
    ota.register_authorized(&manifest, &mut audit)?;
    let d = ota.apply(&good, &mut audit)?;
    assert!(d.accepted);
    println!("registered+manifest → staged (slot {})", ota.active_slot());

    // Staging never moves the anti-rollback floor; only a confirmed boot does.
    ota.confirm_boot(1, &d.hash_hex, &mut audit)?;
    let floor = axota::FileRollbackCounter::open(base.join("rollback.json"))?.min_accepted()?;
    println!("boot confirmed v1 → rollback floor {floor}");

    // Anchor the OTA events too: a persisted demo bundle must have complete
    // Merkle coverage for a second host to verify it.
    let _ = audit.flush_batch()?;

    Ok(())
}
