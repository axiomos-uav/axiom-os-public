//! `axota-sign` must fail on an unreadable bundle before touching the offline
//! key store. Opening the softkey backend generates default keys, so the
//! ordering of hash-then-open is a side-effect boundary, not cosmetics.

use std::process::Command;

use tempfile::tempdir;

#[test]
fn bad_bundle_does_not_create_key_store() {
    let dir = tempdir().unwrap();
    let store = dir.path().join("mfr").join("keys.json");
    let out = dir.path().join("update.manifest");
    let missing = dir.path().join("missing.raucb");

    let status = Command::new(env!("CARGO_BIN_EXE_axota-sign"))
        .env_remove("AXIOM_ALLOW_SOFTKEY")
        .arg("--bundle")
        .arg(&missing)
        .arg("--key-store")
        .arg(&store)
        .arg("--version")
        .arg("1")
        .arg("--released")
        .arg("1700000000")
        .arg("--manufacturer")
        .arg("acme")
        .arg("--out")
        .arg(&out)
        .status()
        .expect("axota-sign binary must run");

    assert!(!status.success(), "missing bundle must fail");
    assert!(
        !store.exists(),
        "a failed bundle read must not create or mutate the offline key store"
    );
}
