//! Offline verification against Merkle anchors (P3).

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use axiom_ports::KeyBackend;
use axiom_types::{merkle_root, AxiomError, Event, MerkleAnchor, Result};
use axkey::ANCHOR_KEY_ID;

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub ok: bool,
    pub coverage_complete: bool,
    pub signatures_verified: bool,
    pub events_checked: u64,
    pub anchors_checked: u64,
    pub gaps: Vec<String>,
    /// Whether the caller supplied a pinned head or minimum anchor count.
    /// `false` means internal
    /// consistency was checked but completeness versus tail truncation was
    /// **not** established (AXIOM-SEC-009).
    pub completeness_established: bool,
}

/// Optional completeness inputs for verification (AXIOM-SEC-009). Both are
/// opt-in so existing callers keep today's semantics; supplying either one
/// makes a truncated tail detectable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyExpectations {
    /// Pinned chain head `(batch_index, root_hex)` — normally the last anchor
    /// recorded off-device. A bundle that dropped that batch (and its events)
    /// is internally consistent but fails this check.
    pub expect_head: Option<(u64, String)>,
    /// Minimum number of anchors the bundle must contain. A tail-truncated
    /// bundle has fewer.
    pub min_anchors: Option<u64>,
    /// Expected `device_id` of every event (AXIOM-SEC-020, `--device`).
    /// `None` = accept any device id (legacy behaviour).
    pub device_id: Option<String>,
}

impl VerifyExpectations {
    pub fn is_empty(&self) -> bool {
        self.expect_head.is_none() && self.min_anchors.is_none() && self.device_id.is_none()
    }
}

pub fn verify_logs(
    events_path: &Path,
    anchors_path: &Path,
    key_store: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_outbox(events_path, anchors_path, key_store, None)
}

/// Like [`verify_logs`], plus optional IOTA outbox cross-check (Gate C M1.2 remote).
pub fn verify_logs_with_outbox(
    events_path: &Path,
    anchors_path: &Path,
    key_store: Option<&Path>,
    outbox_path: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_outbox_and_expectations(
        events_path,
        anchors_path,
        key_store,
        outbox_path,
        &VerifyExpectations::default(),
    )
}

/// Like [`verify_logs_with_outbox`], plus optional completeness inputs.
pub fn verify_logs_with_outbox_and_expectations(
    events_path: &Path,
    anchors_path: &Path,
    key_store: Option<&Path>,
    outbox_path: Option<&Path>,
    expectations: &VerifyExpectations,
) -> Result<VerifyReport> {
    let mut keys = match key_store {
        Some(p) => Some(Box::new(axkey::SoftKeyBackend::open_readonly(p)?) as Box<dyn KeyBackend>),
        None => None,
    };
    let key_ref: Option<&mut dyn KeyBackend> = match keys.as_mut() {
        Some(k) => Some(&mut **k),
        None => None,
    };
    let report = verify_logs_with_verifier(
        events_path,
        anchors_path,
        key_ref,
        None,
        None,
        outbox_path,
        expectations,
    )?;
    Ok(report)
}

/// Verify an EV vehicle bundle (`events.jsonl` + `anchors.jsonl`, optional
/// outbox) as produced by `axld::AxldService::export_vehicle_bundle`.
/// Semantics are exactly [`verify_logs_with_outbox`]: strict signatures,
/// Merkle roots and prev-link chain, optional outbox cross-check.
pub fn verify_vehicle_bundle(
    events_path: &Path,
    anchors_path: &Path,
    key_store: Option<&Path>,
    outbox_path: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_outbox(events_path, anchors_path, key_store, outbox_path)
}

pub fn verify_logs_with_keys(
    events_path: &Path,
    anchors_path: &Path,
    keys: Option<&mut dyn KeyBackend>,
) -> Result<VerifyReport> {
    verify_logs_with_keys_outbox(events_path, anchors_path, keys, None)
}

pub fn verify_logs_with_keys_outbox(
    events_path: &Path,
    anchors_path: &Path,
    keys: Option<&mut dyn KeyBackend>,
    outbox_path: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_verifier(
        events_path,
        anchors_path,
        keys,
        None,
        None,
        outbox_path,
        &VerifyExpectations::default(),
    )
}

pub fn verify_logs_with_public_key(
    events_path: &Path,
    anchors_path: &Path,
    public_key: &[u8; axiom_types::PUBKEY_LEN],
    outbox_path: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_verifier(
        events_path,
        anchors_path,
        None,
        Some(public_key),
        None,
        outbox_path,
        &VerifyExpectations::default(),
    )
}

pub fn verify_logs_with_public_keys(
    events_path: &Path,
    anchors_path: &Path,
    anchor_public_key: &[u8; axiom_types::PUBKEY_LEN],
    device_public_key: &[u8; axiom_types::PUBKEY_LEN],
    outbox_path: Option<&Path>,
) -> Result<VerifyReport> {
    verify_logs_with_public_keys_and_expectations(
        events_path,
        anchors_path,
        anchor_public_key,
        device_public_key,
        outbox_path,
        &VerifyExpectations::default(),
    )
}

/// Like [`verify_logs_with_public_keys`], plus optional completeness inputs.
pub fn verify_logs_with_public_keys_and_expectations(
    events_path: &Path,
    anchors_path: &Path,
    anchor_public_key: &[u8; axiom_types::PUBKEY_LEN],
    device_public_key: &[u8; axiom_types::PUBKEY_LEN],
    outbox_path: Option<&Path>,
    expectations: &VerifyExpectations,
) -> Result<VerifyReport> {
    verify_logs_with_verifier(
        events_path,
        anchors_path,
        None,
        Some(anchor_public_key),
        Some(device_public_key),
        outbox_path,
        expectations,
    )
}

fn verify_logs_with_verifier(
    events_path: &Path,
    anchors_path: &Path,
    mut keys: Option<&mut dyn KeyBackend>,
    public_key: Option<&[u8; axiom_types::PUBKEY_LEN]>,
    device_public_key: Option<&[u8; axiom_types::PUBKEY_LEN]>,
    outbox_path: Option<&Path>,
    expectations: &VerifyExpectations,
) -> Result<VerifyReport> {
    let events = load_events(events_path)?;
    let anchors = load_anchors(anchors_path)?;
    let mut gaps = Vec::new();

    // A bundle with nothing in it proves nothing. This is unconditional:
    // "no events" or "no anchors" can never be a complete chain.
    if events.is_empty() {
        gaps.push("empty bundle: no events".into());
    }
    if anchors.is_empty() {
        gaps.push("empty bundle: no anchors".into());
    }
    if let Some(min) = expectations.min_anchors {
        if (anchors.len() as u64) < min {
            gaps.push(format!(
                "only {} anchors present, {min} required",
                anchors.len()
            ));
        }
    }
    if let Some((index, root_hex)) = &expectations.expect_head {
        match anchors.iter().find(|a| a.batch_index == *index) {
            None => gaps.push(format!(
                "expected head batch {index} is missing (tail truncated?)"
            )),
            Some(anchor) if !anchor.root_hex.eq_ignore_ascii_case(root_hex) => gaps.push(format!(
                "expected head root mismatch at batch {index}: stored {}, expected {root_hex}",
                anchor.root_hex
            )),
            Some(_) => {}
        }
    }

    let mut expected = events.first().map(|e| e.seq).unwrap_or(0);
    for e in &events {
        // AXIOM-SEC-020: --device pins the event device_id; anything else is
        // a gap (previously the flag was only echoed to stdout).
        if let Some(want) = &expectations.device_id {
            if &e.device_id != want {
                gaps.push(format!(
                    "event {} device_id mismatch: expected {want}, got {}",
                    e.seq, e.device_id
                ));
            }
        }
        if e.seq != expected {
            gaps.push(format!(
                "seq gap: expected {expected}, got {} (category {:?})",
                e.seq, e.category
            ));
        }
        expected = match e.seq.checked_add(1) {
            Some(next) => next,
            None => {
                gaps.push("event sequence overflow".into());
                u64::MAX
            }
        };
    }

    let mut offset = 0usize;
    let mut prev_link = [0u8; 32];
    let signatures_verified =
        keys.is_some() || (public_key.is_some() && device_public_key.is_some());
    for event in &events {
        let Some(signature_hex) = event.signature_hex.as_deref() else {
            gaps.push(format!("event {} is unsigned", event.seq));
            continue;
        };
        let signature = hex::decode(signature_hex).unwrap_or_default();
        let payload = event.signing_bytes()?;
        let valid = if let Some(ks) = keys.as_mut() {
            ks.verify(axkey::DEFAULT_KEY_ID, &payload, &signature)?
        } else if let Some(device_key) = device_public_key {
            axkey::SoftKeyBackend::verify_raw(device_key, &payload, &signature)?
        } else {
            false
        };
        if !valid {
            gaps.push(format!(
                "event {} signature invalid or unchecked",
                event.seq
            ));
        }
    }

    for (expected_batch, a) in anchors.iter().enumerate() {
        if a.batch_index != expected_batch as u64 {
            gaps.push(format!(
                "anchor batch index: expected {expected_batch}, got {}",
                a.batch_index
            ));
        }
        let count = usize::try_from(a.event_count).unwrap_or(usize::MAX);
        if count == 0 {
            gaps.push(format!("anchor {} has zero events", a.batch_index));
            continue;
        }
        let Some(end) = offset.checked_add(count) else {
            gaps.push(format!("anchor {} event count overflow", a.batch_index));
            break;
        };
        if end > events.len() {
            gaps.push(format!(
                "anchor {} claims {count} events but only {} remain",
                a.batch_index,
                events.len().saturating_sub(offset)
            ));
            break;
        }
        let batch = &events[offset..end];
        let leaves: Result<Vec<_>> = batch.iter().map(|e| e.sha256()).collect();
        let leaves = leaves?;
        let root = merkle_root(&leaves);
        let root_hex = hex::encode(root);
        if root_hex != a.root_hex {
            gaps.push(format!(
                "anchor {} root mismatch: computed {root_hex}, stored {}",
                a.batch_index, a.root_hex
            ));
        }
        let prev = hex::decode(&a.prev_link_hex).unwrap_or_default();
        if prev.as_slice() != prev_link.as_slice() {
            gaps.push(format!(
                "anchor {} prev_link mismatch (chain break)",
                a.batch_index
            ));
        }
        if let Some(ks) = keys.as_mut() {
            let mut sign_payload = Vec::new();
            sign_payload.extend_from_slice(&root);
            sign_payload.extend_from_slice(&prev_link);
            sign_payload.extend_from_slice(&a.batch_index.to_le_bytes());
            let sig = hex::decode(&a.signature_hex).unwrap_or_default();
            if !ks.verify(ANCHOR_KEY_ID, &sign_payload, &sig)? {
                gaps.push(format!("anchor {} bad signature", a.batch_index));
            }
        } else if let Some(public_key) = public_key {
            let mut sign_payload = Vec::new();
            sign_payload.extend_from_slice(&root);
            sign_payload.extend_from_slice(&prev_link);
            sign_payload.extend_from_slice(&a.batch_index.to_le_bytes());
            let sig = hex::decode(&a.signature_hex).unwrap_or_default();
            if !axkey::SoftKeyBackend::verify_raw(public_key, &sign_payload, &sig)? {
                gaps.push(format!("anchor {} bad signature", a.batch_index));
            }
        }
        let mut link_material = Vec::new();
        link_material.extend_from_slice(&prev_link);
        link_material.extend_from_slice(&root);
        prev_link = axiom_types::sha256_bytes(&link_material);
        offset = end;
    }

    let coverage_complete = offset == events.len();
    if !coverage_complete {
        gaps.push(format!(
            "incomplete anchor coverage: {offset} of {} events",
            events.len()
        ));
    }
    if !signatures_verified {
        gaps.push("anchor signatures were not checked".into());
    }
    if let Some(ob) = outbox_path {
        gaps.extend(check_outbox(ob, &anchors)?);
    }

    let completeness_established =
        expectations.expect_head.is_some() || expectations.min_anchors.is_some();
    Ok(VerifyReport {
        ok: gaps.is_empty() && coverage_complete && signatures_verified,
        coverage_complete,
        signatures_verified,
        events_checked: events.len() as u64,
        anchors_checked: anchors.len() as u64,
        gaps,
        completeness_established,
    })
}

fn check_outbox(path: &Path, anchors: &[MerkleAnchor]) -> Result<Vec<String>> {
    if !path.exists() {
        return Err(AxiomError::Config(format!(
            "outbox path missing (fail-closed): {}",
            path.display()
        )));
    }
    let mut gaps = Vec::new();
    let f = File::open(path)?;
    let anchor_roots: std::collections::HashSet<&str> =
        anchors.iter().map(|a| a.root_hex.as_str()).collect();
    for (i, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(&line).map_err(|e| AxiomError::Other(e.to_string()))?;
        let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
        if status != "submitted" {
            continue;
        }
        let root_hex = v.get("root_hex").and_then(|s| s.as_str()).unwrap_or("");
        let ref_id = v.get("ref").and_then(|s| s.as_str()).unwrap_or("");
        if !ref_id.starts_with("iota-shimmer:block:") {
            gaps.push(format!(
                "outbox line {}: submitted ref must start with iota-shimmer:block:",
                i + 1
            ));
        }
        if !anchor_roots.contains(root_hex) {
            gaps.push(format!(
                "outbox line {}: submitted root_hex not found in anchors",
                i + 1
            ));
        }
    }
    Ok(gaps)
}

fn load_events(path: &Path) -> Result<Vec<Event>> {
    let mut events = Vec::new();
    if path.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "jsonl").unwrap_or(false))
            .collect();
        files.sort();
        for f in files {
            events.extend(load_events_file(&f)?);
        }
        // AXIOM-SEC-010: day-file names are wall-clock derived; a clock
        // step-back puts later events in an earlier-sorting file. Sort by
        // seq (stable) before the continuity checks below so duplicates and
        // gaps still surface as errors without depending on filename order.
        events.sort_by_key(|e| e.seq);
    } else {
        events = load_events_file(path)?;
    }
    Ok(events)
}

fn load_events_file(path: &Path) -> Result<Vec<Event>> {
    let f = File::open(path)?;
    let mut out = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|e| AxiomError::Other(e.to_string()))?);
    }
    Ok(out)
}

fn load_anchors(path: &Path) -> Result<Vec<MerkleAnchor>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let f = File::open(path)?;
    let mut out = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&line).map_err(|e| AxiomError::Other(e.to_string()))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_types::EventCategory;
    use axld::{AxldConfig, AxldService};
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn clean_log_verifies() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.append(EventCategory::CmdReceived, serde_json::json!({"n": 2}))
            .unwrap();
        let report = verify_logs(&cfg.events_dir, &cfg.anchors_path, Some(&keys)).unwrap();
        assert!(report.ok, "{:?}", report.gaps);
    }

    #[test]
    fn verify_anchor_signature_with_public_key() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 1,
        };
        let keys_path = dir.path().join("keys").join("keys.json");
        let mut svc = AxldService::open_softkey_local(
            cfg.clone(),
            &keys_path,
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"boot": 1}))
            .unwrap();
        let keys = axkey::SoftKeyBackend::open(&keys_path).unwrap();
        let public_key = keys.public_key(ANCHOR_KEY_ID).unwrap();
        let device_key = keys.public_key(axkey::DEFAULT_KEY_ID).unwrap();

        let report = verify_logs_with_public_keys(
            &cfg.events_dir,
            &cfg.anchors_path,
            &public_key,
            &device_key,
            None,
        )
        .unwrap();

        assert!(report.ok, "{:?}", report.gaps);
    }

    #[test]
    fn verify_fails_when_anchor_file_missing() {
        let dir = tempdir().unwrap();
        let events = dir.path().join("events");
        std::fs::create_dir_all(&events).unwrap();
        let event = Event::new(EventCategory::Boot, "v", 0, serde_json::json!({}));
        std::fs::write(
            events.join("0000.jsonl"),
            format!("{}\n", serde_json::to_string(&event).unwrap()),
        )
        .unwrap();
        let key_path = dir.path().join("keys").join("keys.json");
        let keys = axkey::SoftKeyBackend::open(&key_path).unwrap();
        let public_key = keys.public_key(ANCHOR_KEY_ID).unwrap();
        let report = verify_logs_with_public_key(
            &events,
            &dir.path().join("missing.jsonl"),
            &public_key,
            None,
        )
        .unwrap();
        assert!(!report.ok);
        assert!(!report.coverage_complete);
    }

    #[test]
    fn verify_fails_when_events_extend_past_last_anchor() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 1,
        };
        let key_path = dir.path().join("keys").join("keys.json");
        let mut svc = AxldService::open_softkey_local(
            cfg.clone(),
            &key_path,
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 2}))
            .unwrap();
        let lines = std::fs::read_to_string(&cfg.anchors_path).unwrap();
        std::fs::write(
            &cfg.anchors_path,
            format!("{}\n", lines.lines().next().unwrap()),
        )
        .unwrap();
        let keys = axkey::SoftKeyBackend::open(&key_path).unwrap();
        let public_key = keys.public_key(ANCHOR_KEY_ID).unwrap();
        let report =
            verify_logs_with_public_key(&cfg.events_dir, &cfg.anchors_path, &public_key, None)
                .unwrap();
        assert!(!report.ok);
        assert!(!report.coverage_complete);
    }

    #[test]
    fn verify_rejects_changed_unanchored_event_payload() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 8,
        };
        let key_path = dir.path().join("keys").join("keys.json");
        let mut svc = AxldService::open_softkey_local(
            cfg.clone(),
            &key_path,
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"state": "safe"}))
            .unwrap();
        let event_file = std::fs::read_dir(&cfg.events_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut event: Event =
            serde_json::from_str(&std::fs::read_to_string(&event_file).unwrap()).unwrap();
        event.payload["state"] = serde_json::json!("armed");
        std::fs::write(
            &event_file,
            format!("{}\n", serde_json::to_string(&event).unwrap()),
        )
        .unwrap();
        let report = verify_logs(&cfg.events_dir, &cfg.anchors_path, Some(&key_path)).unwrap();
        assert!(!report.ok);
        assert!(report
            .gaps
            .iter()
            .any(|gap| gap.contains("signature invalid")));
    }

    #[test]
    fn detects_deleted_event_gap() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({}))
            .unwrap();
        svc.append(EventCategory::CmdReceived, serde_json::json!({}))
            .unwrap();
        let day_files: Vec<_> = std::fs::read_dir(&cfg.events_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        let content = std::fs::read_to_string(&day_files[0]).unwrap();
        let lines: Vec<_> = content.lines().collect();
        std::fs::write(&day_files[0], format!("{}\n", lines[1])).unwrap();
        let report = verify_logs(&cfg.events_dir, &cfg.anchors_path, Some(&keys)).unwrap();
        assert!(!report.ok);
    }

    #[test]
    fn outbox_submitted_matches_anchor() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.append(EventCategory::CmdReceived, serde_json::json!({"n": 2}))
            .unwrap();
        let anchors = std::fs::read_to_string(&cfg.anchors_path).unwrap();
        let a: serde_json::Value = serde_json::from_str(anchors.lines().next().unwrap()).unwrap();
        let root = a["root_hex"].as_str().unwrap();
        let outbox = dir.path().join("outbox.jsonl");
        std::fs::write(
            &outbox,
            format!(
                "{}\n",
                serde_json::json!({
                    "status": "submitted",
                    "root_hex": root,
                    "ref": "iota-shimmer:block:deadbeef",
                })
            ),
        )
        .unwrap();
        let report = verify_logs_with_outbox(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            Some(&outbox),
        )
        .unwrap();
        assert!(report.ok, "{:?}", report.gaps);
    }

    #[test]
    fn outbox_submitted_mismatch_fails() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({}))
            .unwrap();
        svc.append(EventCategory::CmdReceived, serde_json::json!({}))
            .unwrap();
        let outbox = dir.path().join("outbox.jsonl");
        std::fs::write(
            &outbox,
            format!(
                "{}\n",
                serde_json::json!({
                    "status": "submitted",
                    "root_hex": "ff".repeat(32),
                    "ref": "iota-shimmer:block:deadbeef",
                })
            ),
        )
        .unwrap();
        let report = verify_logs_with_outbox(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            Some(&outbox),
        )
        .unwrap();
        assert!(!report.ok);
        assert!(report.gaps.iter().any(|g| g.contains("root_hex")));
    }

    #[test]
    fn verify_logs_missing_store_errors_without_creating() {
        let dir = tempdir().unwrap();
        let events = dir.path().join("events");
        std::fs::create_dir_all(&events).unwrap();
        let anchors = dir.path().join("anchors.jsonl");
        std::fs::write(&anchors, b"").unwrap();
        let store = dir.path().join("keys").join("keys.json");

        let result = verify_logs(&events, &anchors, Some(store.as_path()));

        assert!(result.is_err(), "missing key store must fail verification");
        assert!(
            !store.exists(),
            "verification against a missing store must not create one"
        );
    }

    #[test]
    fn vehicle_bundle_verifies_and_tamper_fails() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "ev".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 1,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg, &keys, dir.path().join("ledger.jsonl")).unwrap();
        svc.append(
            EventCategory::ChargeStart,
            serde_json::json!({"session_ref": "c".repeat(64), "interface": "can"}),
        )
        .unwrap();
        svc.append(
            EventCategory::SafeStateEnter,
            serde_json::json!({"reason": "watchdog_expired", "from_state": "normal"}),
        )
        .unwrap();

        let bundle = dir.path().join("bundle");
        svc.export_vehicle_bundle(&bundle).unwrap();
        let events = bundle.join("events.jsonl");
        let anchors = bundle.join("anchors.jsonl");
        let report = verify_vehicle_bundle(&events, &anchors, Some(&keys), None).unwrap();
        assert!(report.ok, "{:?}", report.gaps);
        assert_eq!(report.events_checked, 2);

        // Tamper a payload field: signature/Merkle checks must reject it.
        let text = std::fs::read_to_string(&events).unwrap();
        let tampered = text.replace("\"can\"", "\"usb\"");
        assert_ne!(tampered, text);
        std::fs::write(&events, tampered).unwrap();
        // Fail-closed error is also an acceptable rejection of the tamper.
        let rejected = match verify_vehicle_bundle(&events, &anchors, Some(&keys), None) {
            Ok(report) => !report.ok,
            Err(_) => true,
        };
        assert!(rejected, "tampered bundle must not verify");
    }

    #[test]
    fn outbox_missing_path_fails_closed() {
        let dir = tempdir().unwrap();
        let events = dir.path().join("events");
        std::fs::create_dir_all(&events).unwrap();
        let anchors = dir.path().join("anchors.jsonl");
        std::fs::write(&anchors, b"").unwrap();
        let missing = dir.path().join("nope.jsonl");
        let err =
            verify_logs_with_outbox(&events, &anchors, None, Some(missing.as_path())).unwrap_err();
        assert!(err.to_string().contains("missing") || err.to_string().contains("fail-closed"));
    }

    // --- AXIOM-SEC-009: truncation / empty bundle ---

    fn sec009_setup(dir: &Path) -> (AxldConfig, PathBuf) {
        let cfg = AxldConfig {
            device_id: "v".into(),
            events_dir: dir.join("events"),
            buffer_dir: dir.join("buf"),
            anchors_path: dir.join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.join("ledger.jsonl")).unwrap();
        for n in 1..=4 {
            svc.append(EventCategory::Boot, serde_json::json!({"n": n}))
                .unwrap();
        }
        (cfg, keys)
    }

    fn sec009_head(cfg: &AxldConfig) -> (u64, String) {
        let text = std::fs::read_to_string(&cfg.anchors_path).unwrap();
        let last = text.lines().last().unwrap();
        let a: serde_json::Value = serde_json::from_str(last).unwrap();
        (
            a["batch_index"].as_u64().unwrap(),
            a["root_hex"].as_str().unwrap().to_string(),
        )
    }

    fn sec009_truncate_to_first_batch(cfg: &AxldConfig) {
        let event_file = std::fs::read_dir(&cfg.events_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let events = std::fs::read_to_string(&event_file).unwrap();
        let first_two: Vec<&str> = events.lines().take(2).collect();
        std::fs::write(&event_file, format!("{}\n", first_two.join("\n"))).unwrap();
        let anchors = std::fs::read_to_string(&cfg.anchors_path).unwrap();
        std::fs::write(
            &cfg.anchors_path,
            format!("{}\n", anchors.lines().next().unwrap()),
        )
        .unwrap();
    }

    #[test]
    fn sec009_truncated_bundle_fails_with_expected_head() {
        let dir = tempdir().unwrap();
        let (cfg, keys) = sec009_setup(dir.path());
        let head = sec009_head(&cfg);
        assert_eq!(head.0, 1);
        sec009_truncate_to_first_batch(&cfg);

        // Without an expectation the prefix is internally consistent, but
        // completeness is explicitly not established.
        let uninformed = verify_logs(&cfg.events_dir, &cfg.anchors_path, Some(&keys)).unwrap();
        assert!(uninformed.ok, "{:?}", uninformed.gaps);
        assert!(!uninformed.completeness_established);

        let expectations = VerifyExpectations {
            expect_head: Some(head),
            min_anchors: None,
            device_id: None,
        };
        let report = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &expectations,
        )
        .unwrap();
        assert!(!report.ok);
        assert!(report.completeness_established);
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.contains("expected head batch 1 is missing")),
            "{:?}",
            report.gaps
        );
    }

    #[test]
    fn sec009_truncated_bundle_fails_with_min_anchors_and_full_passes() {
        let dir = tempdir().unwrap();
        let (cfg, keys) = sec009_setup(dir.path());
        let head = sec009_head(&cfg);
        let expectations = VerifyExpectations {
            expect_head: Some(head.clone()),
            min_anchors: Some(2),
            device_id: None,
        };
        let full = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &expectations,
        )
        .unwrap();
        assert!(full.ok, "{:?}", full.gaps);
        assert!(full.completeness_established);

        sec009_truncate_to_first_batch(&cfg);
        let truncated = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &expectations,
        )
        .unwrap();
        assert!(!truncated.ok);
        assert!(
            truncated.gaps.iter().any(|g| g.contains("required")),
            "{:?}",
            truncated.gaps
        );
    }

    #[test]
    fn sec009_expected_head_root_mismatch_fails() {
        let dir = tempdir().unwrap();
        let (cfg, keys) = sec009_setup(dir.path());
        let (index, _) = sec009_head(&cfg);
        let expectations = VerifyExpectations {
            expect_head: Some((index, "00".repeat(32))),
            min_anchors: None,
            device_id: None,
        };
        let report = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &expectations,
        )
        .unwrap();
        assert!(!report.ok);
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.contains("expected head root mismatch")),
            "{:?}",
            report.gaps
        );
    }

    #[test]
    fn sec009_empty_bundle_fails() {
        let dir = tempdir().unwrap();
        let events = dir.path().join("events");
        std::fs::create_dir_all(&events).unwrap();
        let anchors = dir.path().join("anchors.jsonl");
        std::fs::write(&anchors, b"").unwrap();
        let keys = dir.path().join("keys").join("keys.json");
        // Provision the store readonly-side: create then verify against it.
        let _ = axkey::SoftKeyBackend::open(&keys).unwrap();
        let report = verify_logs(&events, &anchors, Some(&keys)).unwrap();
        assert!(!report.ok);
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.contains("empty bundle: no events")),
            "{:?}",
            report.gaps
        );
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g.contains("empty bundle: no anchors")),
            "{:?}",
            report.gaps
        );
    }

    // --- AXIOM-SEC-010: clock step-back must not break verification ---

    #[test]
    fn sec010_bundle_with_stepped_back_day_files_verifies() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "ev".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 1,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 2}))
            .unwrap();

        // Re-home the events the way a clock step-back would: seq 1 in an
        // earlier-sorting file than seq 0.
        let bundle = dir.path().join("bundle");
        svc.export_vehicle_bundle(&bundle).unwrap();
        let lines: Vec<String> = std::fs::read_to_string(bundle.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
        let stepped = dir.path().join("stepped-events");
        std::fs::create_dir_all(&stepped).unwrap();
        std::fs::write(stepped.join("2026-01-01.jsonl"), format!("{}\n", lines[1])).unwrap();
        std::fs::write(stepped.join("2026-01-02.jsonl"), format!("{}\n", lines[0])).unwrap();

        let report = verify_logs(&stepped, &dir.path().join("anchors.jsonl"), Some(&keys)).unwrap();
        assert!(report.ok, "{:?}", report.gaps);
        assert_eq!(report.events_checked, 2);
    }

    // --- AXIOM-SEC-020: --device pins event device_id ---

    #[test]
    fn sec020_device_id_match_passes_and_mismatch_fails() {
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "veh-7".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buf"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let keys = dir.path().join("keys").join("keys.json");
        let mut svc =
            AxldService::open_softkey_local(cfg.clone(), &keys, dir.path().join("ledger.jsonl"))
                .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"n": 2}))
            .unwrap();

        let matching = VerifyExpectations {
            device_id: Some("veh-7".into()),
            ..Default::default()
        };
        let report = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &matching,
        )
        .unwrap();
        assert!(report.ok, "{:?}", report.gaps);

        let wrong = VerifyExpectations {
            device_id: Some("veh-8".into()),
            ..Default::default()
        };
        let report = verify_logs_with_outbox_and_expectations(
            &cfg.events_dir,
            &cfg.anchors_path,
            Some(&keys),
            None,
            &wrong,
        )
        .unwrap();
        assert!(!report.ok);
        assert!(
            report.gaps.iter().any(|g| g.contains("device_id mismatch")),
            "{:?}",
            report.gaps
        );
        // A device pin alone does not establish truncation completeness.
        assert!(!report.completeness_established);
    }
}
