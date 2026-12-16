use std::path::Path;

use axiom_types::EventCategory;
use axld::{AxldConfig, AxldService};
use axota::{AxotaEngine, FileRollbackCounter, OtaManifest, RollbackCounter};
use axsign::{AxsignProxy, ProxyDecision};
use axverify::verify_logs;

/// Manufacturer stand-in for the offline signing key: a fresh softkey store
/// (fresh seed) signs the bundle's manifest sidecar via the `OtaManifest`
/// signing-bytes path, the public key is written hex-encoded next to it for
/// provisioning, and the signed manifest + public key are returned to the
/// caller.
fn manufacturer_sign_bundle(
    base: &Path,
    bundle: &Path,
    version: u32,
) -> axiom_types::Result<(OtaManifest, [u8; 32])> {
    let mut mfr = axkey::SoftKeyBackend::open(base.join("manufacturer").join("keys.json"))?;
    let pubkey = mfr.public_key(axkey::OTA_KEY_ID)?;
    std::fs::write(
        base.join("manufacturer_public_key.hex"),
        hex::encode(pubkey),
    )?;
    let mut manifest = OtaManifest {
        bundle_sha256_hex: hex::encode(AxotaEngine::bundle_hash(bundle)?),
        firmware_version: version,
        released_unix: 1_700_000_000,
        manufacturer: "axiom-e2e".into(),
        signature_hex: String::new(),
    };
    manifest.signature_hex = hex::encode(mfr.sign(axkey::OTA_KEY_ID, &manifest.signing_bytes())?);
    std::fs::write(
        axota::bundle_manifest_path(bundle),
        serde_json::to_string_pretty(&manifest)
            .map_err(|e| axiom_types::AxiomError::Other(e.to_string()))?,
    )?;
    Ok((manifest, pubkey))
}

#[test]
fn e2e_sign_audit_verify_ota() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let keys = base.join("keys").join("keys.json");
    let cfg = AxldConfig {
        device_id: "itest".into(),
        events_dir: base.join("events"),
        buffer_dir: base.join("buf"),
        anchors_path: base.join("anchors.jsonl"),
        batch_size: 2,
    };
    let mut audit =
        AxldService::open_softkey_local(cfg.clone(), &keys, base.join("ledger.jsonl")).unwrap();
    let mut proxy = AxsignProxy::new(axkey::open_key_backend("softkey", &keys).unwrap(), "itest");
    let signed = proxy.sign_command(1, b"ping").unwrap();
    assert_eq!(
        proxy.process_with_audit(&signed, &mut audit).unwrap(),
        ProxyDecision::Accept
    );
    audit
        .append(EventCategory::Boot, serde_json::json!({}))
        .unwrap();
    let _ = audit.flush_batch().unwrap();
    let report = verify_logs(&cfg.events_dir, &cfg.anchors_path, Some(&keys)).unwrap();
    assert!(report.ok, "{:?}", report.gaps);

    let mut ota = AxotaEngine::open(
        base.join("allow.json"),
        base.join("slots"),
        base.join("rollback.json"),
    )
    .unwrap();
    let bundle = base.join("b.raucb");
    std::fs::write(&bundle, b"fw").unwrap();
    let (manifest, mfr_pub) = manufacturer_sign_bundle(base, &bundle, 1).unwrap();
    ota.with_manufacturer_public_key(mfr_pub);
    ota.register_authorized(&manifest, &mut audit).unwrap();
    let applied = ota.apply(&bundle, &mut audit).unwrap();
    assert!(applied.accepted);
    // Staged apply leaves the floor untouched; only a confirmed boot moves it.
    let floor = || {
        FileRollbackCounter::open(base.join("rollback.json"))
            .unwrap()
            .min_accepted()
            .unwrap()
    };
    assert_eq!(floor(), 0);
    ota.confirm_boot(1, &applied.hash_hex, &mut audit).unwrap();
    assert_eq!(floor(), 1);
}
