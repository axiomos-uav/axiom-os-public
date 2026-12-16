//! End-to-end for the offline signing path (`axota-sign`): the same library
//! calls the binary makes — `open_key_backend("softkey", …)` → hash bundle →
//! `sign_manifest` → write JSON — then the device side verifies the manifest
//! against the exported manufacturer public key, and the engine gate accepts
//! the signed bundle. The permanent (committed) evidence for Task 3's e2e.

use std::fs;

use axiom_ports::AllowlistBackend;
use axkey::{open_key_backend, OTA_KEY_ID};
use axota::{bundle_manifest_path, sign_manifest, AxotaEngine, FileAllowlist, OtaManifest};
use tempfile::tempdir;

#[test]
fn sign_then_verify_and_engine_accept() {
    let dir = tempdir().unwrap();

    // --- Offline operator machine: fresh softkey store, sign bundle v1. ---
    let mut mfr_keys =
        open_key_backend("softkey", dir.path().join("mfr").join("keys.json")).unwrap();
    let bundle = dir.path().join("update.raucb");
    fs::write(&bundle, b"axiom firmware v1").unwrap();

    let manifest = OtaManifest {
        bundle_sha256_hex: hex::encode(AxotaEngine::bundle_hash(&bundle).unwrap()),
        firmware_version: 1,
        released_unix: 1_700_000_000,
        manufacturer: "acme-uav".into(),
        signature_hex: String::new(),
    };
    let signed = sign_manifest(manifest, mfr_keys.as_mut(), OTA_KEY_ID).unwrap();

    // --- Manifest is written to disk (`--out`) and read back on the device. ---
    let out = dir.path().join("release").join("update.raucb.manifest");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    fs::write(&out, serde_json::to_string_pretty(&signed).unwrap()).unwrap();
    let loaded: OtaManifest = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();

    // Verify with ONLY the provisioned manufacturer public key (what the
    // aircraft holds): `axkey --public-key --store <store> --key-id ota_verify`.
    let pubkey = mfr_keys.public_key(OTA_KEY_ID).unwrap();
    loaded.verify(&pubkey).unwrap();

    // --- Device gate: engine provisioned with the public key, no store. ---
    let mut eng = AxotaEngine::open(
        dir.path().join("allow.json"),
        dir.path().join("slots"),
        dir.path().join("rollback.json"),
    )
    .unwrap();
    eng.with_manufacturer_public_key(pubkey);
    // Authorized registration: the loaded manifest is signature-verified
    // against the provisioned key, then its attested digest is allowlisted.
    // (Audit-void here: this harness has no ledger; the daemon path audits.)
    struct NoLedgerAudit;
    impl axiom_ports::AuditSink for NoLedgerAudit {
        fn append(
            &mut self,
            _category: axiom_types::EventCategory,
            _payload: serde_json::Value,
        ) -> axiom_types::Result<u64> {
            Ok(1)
        }
    }
    let mut audit = NoLedgerAudit;
    eng.register_authorized(&loaded, &mut audit).unwrap();
    fs::copy(&out, bundle_manifest_path(&bundle)).unwrap();

    let d = eng.check_bundle(&bundle).unwrap();
    assert!(d.accepted, "reason={}", d.reason);

    // The signature is bound to the bundle digest: the same manifest next to
    // DIFFERENT bytes is an authentication failure, not an acceptance.
    let other = dir.path().join("rogue.raucb");
    fs::write(&other, b"rogue firmware").unwrap();
    fs::copy(&out, bundle_manifest_path(&other)).unwrap();
    // Registration only happens through a signed manifest — no manifest
    // attests these rogue bytes, so their digest is seeded directly (standing
    // in for a hash authorized by an earlier genuine release) to prove the
    // gate rejects on the signature's digest binding, not the allowlist.
    FileAllowlist::open(dir.path().join("allow.json"))
        .unwrap()
        .register(&hex::encode(AxotaEngine::bundle_hash(&other).unwrap()), 1)
        .unwrap();
    let d = eng.check_bundle(&other).unwrap();
    assert!(!d.accepted);
    assert_eq!(d.reason, "manifest_bad_signature");
}

#[test]
fn cli_signing_path_gives_idempotent_signing_bytes() {
    // Signing the same manifest twice is byte-stable (Ed25519 is deterministic
    // on signing bytes), so re-signing a release does not change its manifest
    // signature.
    let dir = tempdir().unwrap();
    let mut keys = open_key_backend("softkey", dir.path().join("keys").join("keys.json")).unwrap();
    let manifest = OtaManifest {
        bundle_sha256_hex: hex::encode([9u8; 32]),
        firmware_version: 3,
        released_unix: 1_700_000_000,
        manufacturer: "acme-uav".into(),
        signature_hex: String::new(),
    };
    let first = sign_manifest(manifest.clone(), keys.as_mut(), OTA_KEY_ID).unwrap();
    let second = sign_manifest(manifest, keys.as_mut(), OTA_KEY_ID).unwrap();
    assert_eq!(first.signature_hex, second.signature_hex);
    first.verify(&keys.public_key(OTA_KEY_ID).unwrap()).unwrap();
}
