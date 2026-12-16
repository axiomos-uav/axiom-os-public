//! axota-sign — offline manufacturer OTA manifest signer.
//!
//! Runs on the offline operator machine, never on the aircraft: it hashes the
//! firmware bundle, builds an [`OtaManifest`], signs the canonical `AXM1`
//! signing bytes with the manufacturer key, and writes the JSON manifest
//! (device sidecar convention: `<bundle>.manifest`, see
//! [`axota::bundle_manifest_path`]). The aircraft holds only the manufacturer
//! public key — no signing capability ever ships with it.

use std::fs;
use std::path::PathBuf;

use axiom_types::Result;
use axkey::{open_key_backend, OTA_KEY_ID};
use axota::{sign_manifest, validate_manifest, AxotaEngine, OtaManifest};
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "axota-sign")]
struct Args {
    /// Firmware bundle to hash and sign.
    #[arg(long)]
    bundle: PathBuf,
    /// Manufacturer softkey store on this offline machine (create/rotate with
    /// `axkey --store <path> --rotate --key-id ota_verify`).
    #[arg(long)]
    key_store: PathBuf,
    /// Manufacturer key id in the store to sign with.
    #[arg(long, default_value = OTA_KEY_ID)]
    key_id: String,
    /// Firmware version this release carries (must be > 0; the device-side
    /// anti-rollback floor is checked against it).
    #[arg(long)]
    version: u32,
    /// Release time, unix seconds.
    #[arg(long)]
    released: i64,
    /// Manufacturer name embedded in the manifest.
    #[arg(long)]
    manufacturer: String,
    /// Where to write the JSON manifest (device sidecar: `<bundle>.manifest`).
    #[arg(long)]
    out: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Read the bundle before opening the key backend: a bad `--bundle` path
    // must fail without creating or mutating the offline key store (opening
    // the softkey backend generates default keys).
    let manifest = OtaManifest {
        bundle_sha256_hex: hex::encode(AxotaEngine::bundle_hash(&args.bundle)?),
        firmware_version: args.version,
        released_unix: args.released,
        manufacturer: args.manufacturer,
        signature_hex: String::new(),
    };

    // Validate before opening the backend: opening the softkey backend
    // generates default keys, so an invalid manifest must not create key
    // material as a side effect.
    validate_manifest(&manifest)?;

    // The offline signer uses the softkey backend. The AXIOM_ALLOW_SOFTKEY=0
    // ban (Gate C prod images) applies on this machine too: it is surfaced
    // with an operator hint, never bypassed in code.
    let mut keys = match open_key_backend("softkey", &args.key_store) {
        Ok(keys) => keys,
        Err(e) if e.to_string().contains("softkey banned") => {
            eprintln!("error: {e}");
            eprintln!();
            eprintln!("hint: this machine bans the softkey backend via AXIOM_ALLOW_SOFTKEY=0.");
            eprintln!("      Manufacturer OTA signing is an offline softkey operation — either");
            eprintln!(
                "      lift the gate for this invocation (AXIOM_ALLOW_SOFTKEY=1 axota-sign ...)"
            );
            eprintln!("      or provision a hardware-backed signing key.");
            std::process::exit(1);
        }
        Err(e) => return Err(e),
    };

    // sign_manifest validates before signing: bad digests, version 0 or an
    // empty manufacturer error out instead of producing a signed-but-wrong
    // manifest.
    let signed = sign_manifest(manifest, keys.as_mut(), &args.key_id)?;

    if let Some(parent) = args.out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.out, serde_json::to_string_pretty(&signed).unwrap())?;

    println!("bundle   {}", args.bundle.display());
    println!("sha256   {}", signed.bundle_sha256_hex);
    println!(
        "version  {} released {} manufacturer={}",
        signed.firmware_version, signed.released_unix, signed.manufacturer
    );
    println!("key      {} from {}", args.key_id, args.key_store.display());
    println!("manifest written to {}", args.out.display());
    Ok(())
}
