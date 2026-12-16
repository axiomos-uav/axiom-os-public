//! axld — audit orchestrator (S: Merkle + anchor; I/O via EventStore).

pub mod events;

mod event_store;
mod hyperledger;
mod iota;
#[cfg(feature = "iota-live")]
mod iota_sdk_submit;
mod local_ledger;

pub use event_store::JsonlEventStore;
pub use hyperledger::HyperledgerAirgapAdapter;
pub use iota::{IotaShimmerAdapter, IotaSubmit};
#[cfg(feature = "iota-live")]
pub use iota_sdk_submit::SdkIotaSubmit;
pub use local_ledger::LocalLedger;

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use axiom_ports::{AnchorBackend, AuditSink, EventStore, KeyBackend};
use axiom_types::{merkle_root, AxiomError, Event, EventCategory, MerkleAnchor, Result, Timestamp};
use axkey::ANCHOR_KEY_ID;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxldConfig {
    pub device_id: String,
    pub events_dir: PathBuf,
    pub buffer_dir: PathBuf,
    pub anchors_path: PathBuf,
    pub batch_size: usize,
}

impl Default for AxldConfig {
    fn default() -> Self {
        Self {
            device_id: "axiom-dev".into(),
            events_dir: PathBuf::from("/var/log/axiom/events"),
            buffer_dir: PathBuf::from("/data/axld/buffer"),
            anchors_path: PathBuf::from("/data/axld/anchors.jsonl"),
            batch_size: 8,
        }
    }
}

pub struct AxldService {
    pub cfg: AxldConfig,
    keys: Box<dyn KeyBackend>,
    events: Box<dyn EventStore>,
    ledger: Box<dyn AnchorBackend>,
    pending: Vec<Event>,
    next_seq: u64,
    batch_index: u64,
    prev_link: [u8; 32],
    /// Optional IOTA outbox path included in `export_bundle` sidecars.
    outbox_path: Option<PathBuf>,
}

impl AxldService {
    pub fn open(
        cfg: AxldConfig,
        mut keys: Box<dyn KeyBackend>,
        ledger: Box<dyn AnchorBackend>,
    ) -> Result<Self> {
        fs::create_dir_all(&cfg.events_dir)?;
        fs::create_dir_all(&cfg.buffer_dir)?;
        if let Some(p) = cfg.anchors_path.parent() {
            fs::create_dir_all(p)?;
        }
        let events: Box<dyn EventStore> = Box::new(JsonlEventStore::open(&cfg.events_dir)?);
        let persisted = events.load_all()?;
        let next_seq = persisted
            .last()
            .map(|event| {
                event
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| AxiomError::Other("event sequence overflow".into()))
            })
            .transpose()?
            .unwrap_or(0);
        let (batch_index, prev_link, covered) =
            recover_anchors(&cfg.anchors_path, &persisted, keys.as_mut())?;
        for (expected, event) in persisted.iter().enumerate() {
            if event.seq != expected as u64 {
                return Err(AxiomError::Other(format!(
                    "persisted event sequence gap: expected {expected}, got {}",
                    event.seq
                )));
            }
        }
        let pending = persisted.into_iter().skip(covered).collect();
        Ok(Self {
            cfg,
            keys,
            events,
            ledger,
            pending,
            next_seq,
            batch_index,
            prev_link,
            outbox_path: None,
        })
    }

    pub fn attach_outbox(&mut self, path: impl AsRef<Path>) {
        self.outbox_path = Some(path.as_ref().to_path_buf());
    }

    /// Lab/test convenience ONLY: opens a key backend in-process. The axld
    /// daemon binary must not use this — it constructs an
    /// `axkey::IpcKeyBackend` so axkey is the only key holder
    /// (AXIOM-SEC-012).
    pub fn open_local(
        cfg: AxldConfig,
        key_backend: &str,
        key_store: impl AsRef<Path>,
        ledger_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let keys = axkey::open_key_backend(key_backend, key_store)?;
        let ledger = Box::new(LocalLedger::new(ledger_path)?);
        Self::open(cfg, keys, ledger)
    }

    /// Convenience for tests/demo: softkey + local ledger.
    pub fn open_softkey_local(
        cfg: AxldConfig,
        key_store: impl AsRef<Path>,
        ledger_path: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::open_local(cfg, "softkey", key_store, ledger_path)
    }

    pub fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
        let seq = self.next_seq;
        let payload = inject_uav_tags(payload);
        let mut event = Event::new(category, self.cfg.device_id.clone(), seq, payload);
        let signature = self
            .keys
            .sign(axkey::DEFAULT_KEY_ID, &event.signing_bytes()?)?;
        event.signature_hex = Some(hex::encode(signature));
        self.events.append_event(&event)?;
        self.next_seq = seq
            .checked_add(1)
            .ok_or_else(|| AxiomError::Other("event sequence overflow".into()))?;
        self.pending.push(event);
        if self.pending.len() >= self.cfg.batch_size {
            self.flush_batch()?;
        }
        Ok(seq)
    }

    fn offline_path(&self) -> PathBuf {
        self.cfg.buffer_dir.join("offline.jsonl")
    }

    /// SEC-010: queue while "offline"; drain later preserves append order.
    pub fn queue_offline(&self, category: EventCategory, payload: serde_json::Value) -> Result<()> {
        fs::create_dir_all(&self.cfg.buffer_dir)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.offline_path())?;
        let row = serde_json::json!({"category": category, "payload": payload});
        serde_json::to_writer(&mut f, &row).map_err(|e| AxiomError::Other(e.to_string()))?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    }

    pub fn drain_offline(&mut self) -> Result<u64> {
        let path = self.offline_path();
        if !path.exists() {
            return Ok(0);
        }
        let content = fs::read_to_string(&path)?;
        let mut n = 0u64;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let row: serde_json::Value =
                serde_json::from_str(line).map_err(|e| AxiomError::Other(e.to_string()))?;
            let cat = row
                .get("category")
                .and_then(|c| serde_json::from_value(c.clone()).ok())
                .ok_or_else(|| AxiomError::Other("offline row missing category".into()))?;
            let payload = row
                .get("payload")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            self.append(cat, payload)?;
            n += 1;
        }
        fs::write(&path, b"")?;
        Ok(n)
    }

    pub fn flush_batch(&mut self) -> Result<Option<MerkleAnchor>> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        let leaves: Result<Vec<_>> = self.pending.iter().map(|e| e.sha256()).collect();
        let leaves = leaves?;
        let root = merkle_root(&leaves);
        let mut link_material = Vec::new();
        link_material.extend_from_slice(&self.prev_link);
        link_material.extend_from_slice(&root);
        let link = axiom_types::sha256_bytes(&link_material);

        let mut sign_payload = Vec::new();
        sign_payload.extend_from_slice(&root);
        sign_payload.extend_from_slice(&self.prev_link);
        sign_payload.extend_from_slice(&self.batch_index.to_le_bytes());
        let sig = self.keys.sign(ANCHOR_KEY_ID, &sign_payload)?;

        let anchor = MerkleAnchor {
            batch_index: self.batch_index,
            root_hex: hex::encode(root),
            prev_link_hex: hex::encode(self.prev_link),
            event_count: self.pending.len() as u64,
            signature_hex: hex::encode(sig),
            ts: Timestamp::now(),
        };

        self.ledger.anchor(&root, &anchor)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.cfg.anchors_path)?;
        serde_json::to_writer(&mut f, &anchor).map_err(|e| AxiomError::Other(e.to_string()))?;
        f.write_all(b"\n")?;
        f.sync_all()?;

        self.prev_link = link;
        self.batch_index += 1;
        self.pending.clear();
        Ok(Some(anchor))
    }

    pub fn status(&self) -> (u64, u64, String) {
        (self.next_seq, self.batch_index, hex::encode(self.prev_link))
    }

    pub fn export_bundle(&self, out: impl AsRef<Path>) -> Result<PathBuf> {
        let out = out.as_ref().to_path_buf();
        if let Some(p) = out.parent() {
            fs::create_dir_all(p)?;
        }
        let all = self.events.load_all()?;
        let mut bundle = Vec::new();
        for ev in &all {
            serde_json::to_writer(&mut bundle, ev).map_err(|e| AxiomError::Other(e.to_string()))?;
            bundle.push(b'\n');
        }
        fs::write(&out, &bundle)?;
        let anchors_out = out.with_extension("anchors.jsonl");
        if self.cfg.anchors_path.exists() {
            fs::copy(&self.cfg.anchors_path, &anchors_out)?;
        } else {
            fs::write(&anchors_out, b"")?;
        }
        let outbox_out = out.with_extension("outbox.jsonl");
        if let Some(src) = &self.outbox_path {
            if src.exists() {
                fs::copy(src, &outbox_out)?;
            } else {
                fs::write(&outbox_out, b"")?;
            }
        }
        Ok(out)
    }

    /// Write a vehicle verification bundle directory (`events.jsonl` +
    /// `anchors.jsonl`, plus `outbox.jsonl` when an outbox is attached)
    /// for second-host `axverify::verify_vehicle_bundle`. Filenames match
    /// what axverify already loads for the EV event export.
    pub fn export_vehicle_bundle(&self, out_dir: impl AsRef<Path>) -> Result<PathBuf> {
        let out_dir = out_dir.as_ref().to_path_buf();
        if out_dir.exists() && !out_dir.is_dir() {
            return Err(AxiomError::Other(format!(
                "vehicle bundle path is not a directory: {}",
                out_dir.display()
            )));
        }
        fs::create_dir_all(&out_dir)?;
        let all = self.events.load_all()?;
        let mut bundle = Vec::new();
        for ev in &all {
            serde_json::to_writer(&mut bundle, ev).map_err(|e| AxiomError::Other(e.to_string()))?;
            bundle.push(b'\n');
        }
        fs::write(out_dir.join("events.jsonl"), &bundle)?;
        let anchors_out = out_dir.join("anchors.jsonl");
        if self.cfg.anchors_path.exists() {
            fs::copy(&self.cfg.anchors_path, &anchors_out)?;
        } else {
            fs::write(&anchors_out, b"")?;
        }
        if let Some(src) = &self.outbox_path {
            if src.exists() {
                fs::copy(src, out_dir.join("outbox.jsonl"))?;
            }
        }
        Ok(out_dir)
    }
}

impl AuditSink for AxldService {
    fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
        AxldService::append(self, category, payload)
    }
}

fn inject_uav_tags(mut payload: serde_json::Value) -> serde_json::Value {
    let Some(obj) = payload.as_object_mut() else {
        return payload;
    };
    if obj.contains_key("tags") {
        return payload;
    }
    let mut tags = serde_json::Map::new();
    for (key, env) in [
        ("vertical", "AXIOM_VERTICAL"),
        ("icao_address", "AXIOM_ICAO_ADDRESS"),
        ("u_space_category", "AXIOM_U_SPACE_CATEGORY"),
    ] {
        if let Ok(v) = std::env::var(env) {
            if !v.is_empty() {
                tags.insert(key.to_string(), serde_json::Value::String(v));
            }
        }
    }
    if !tags.is_empty() {
        obj.insert("tags".into(), serde_json::Value::Object(tags));
    }
    payload
}

fn recover_anchors(
    path: &Path,
    events: &[Event],
    keys: &mut dyn KeyBackend,
) -> Result<(u64, [u8; 32], usize)> {
    let mut batch_index = 0u64;
    let mut prev_link = [0u8; 32];
    let mut covered = 0usize;
    if !path.exists() {
        return Ok((0, prev_link, covered));
    }
    let f = File::open(path)?;
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let a: MerkleAnchor = serde_json::from_str(&line)
            .map_err(|e| AxiomError::Other(format!("malformed anchor: {e}")))?;
        if a.batch_index != batch_index || a.event_count == 0 {
            return Err(AxiomError::Other(format!(
                "invalid anchor sequence at batch {}",
                a.batch_index
            )));
        }
        let count = usize::try_from(a.event_count)
            .map_err(|_| AxiomError::Other("anchor event count overflow".into()))?;
        let end = covered
            .checked_add(count)
            .ok_or_else(|| AxiomError::Other("anchor coverage overflow".into()))?;
        if end > events.len() {
            return Err(AxiomError::Other(
                "anchor covers events that are not persisted".into(),
            ));
        }
        let root = hex::decode(&a.root_hex).map_err(|e| AxiomError::Other(e.to_string()))?;
        let prev = hex::decode(&a.prev_link_hex).map_err(|e| AxiomError::Other(e.to_string()))?;
        if root.len() != 32 || prev.as_slice() != prev_link {
            return Err(AxiomError::Other(
                "invalid anchor root or previous link".into(),
            ));
        }
        let leaves: Result<Vec<_>> = events[covered..end].iter().map(Event::sha256).collect();
        let actual_root = merkle_root(&leaves?);
        if root.as_slice() != actual_root {
            return Err(AxiomError::Other(
                "anchor root does not match persisted events".into(),
            ));
        }
        let mut signed = Vec::new();
        signed.extend_from_slice(&actual_root);
        signed.extend_from_slice(&prev_link);
        signed.extend_from_slice(&a.batch_index.to_le_bytes());
        let signature =
            hex::decode(&a.signature_hex).map_err(|e| AxiomError::Other(e.to_string()))?;
        if !keys.verify(ANCHOR_KEY_ID, &signed, &signature)? {
            return Err(AxiomError::Other("anchor signature invalid".into()));
        }
        let mut link_material = Vec::new();
        link_material.extend_from_slice(&prev_link);
        link_material.extend_from_slice(&actual_root);
        prev_link = axiom_types::sha256_bytes(&link_material);
        covered = end;
        batch_index = batch_index
            .checked_add(1)
            .ok_or_else(|| AxiomError::Other("anchor index overflow".into()))?;
    }
    Ok((batch_index, prev_link, covered))
}

pub fn parse_category(s: &str) -> Result<EventCategory> {
    match s {
        "boot" => Ok(EventCategory::Boot),
        "firmware_update" => Ok(EventCategory::FirmwareUpdate),
        "cmd_received" => Ok(EventCategory::CmdReceived),
        "cmd_rejected" => Ok(EventCategory::CmdRejected),
        "ota_attempt" => Ok(EventCategory::OtaAttempt),
        "ota_applied" => Ok(EventCategory::OtaApplied),
        "ota_registered" => Ok(EventCategory::OtaRegistered),
        "confirm_boot" => Ok(EventCategory::ConfirmBoot),
        "ev_update_apply" => Ok(EventCategory::EvUpdateApply),
        "charge_session_start" => Ok(EventCategory::ChargeStart),
        "charge_session_stop" => Ok(EventCategory::ChargeStop),
        "diagnostic_access" => Ok(EventCategory::DiagnosticAccess),
        "fault_logged" => Ok(EventCategory::FaultLogged),
        "safe_state_entered" => Ok(EventCategory::SafeStateEnter),
        "safe_state_exited" => Ok(EventCategory::SafeStateExit),
        "key_rotation" => Ok(EventCategory::KeyRotation),
        "sensor" => Ok(EventCategory::Sensor),
        "security_alert" => Ok(EventCategory::SecurityAlert),
        "anchor" => Ok(EventCategory::Anchor),
        other => Err(AxiomError::Config(format!("unknown category {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tempfile::tempdir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn open_local_honors_softkey_ban() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("AXIOM_ALLOW_SOFTKEY", "0");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "ban".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 8,
        };
        let res = AxldService::open_local(
            cfg,
            "softkey",
            dir.path().join("keys").join("keys.json"),
            dir.path().join("ledger.jsonl"),
        );
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        match res {
            Err(e) => assert!(e.to_string().contains("softkey banned")),
            Ok(_) => panic!("expected softkey ban through open_local"),
        }
    }

    #[test]
    fn append_flush_and_anchor() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "test".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 2,
        };
        let mut svc = AxldService::open_softkey_local(
            cfg,
            dir.path().join("keys").join("keys.json"),
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        svc.append(EventCategory::Boot, serde_json::json!({"ok": true}))
            .unwrap();
        svc.append(
            EventCategory::CmdReceived,
            serde_json::json!({"cmd": "arm"}),
        )
        .unwrap();
        let (seq, batches, _) = svc.status();
        assert_eq!(seq, 2);
        assert_eq!(batches, 1);
        assert!(svc.cfg.anchors_path.exists());
    }

    #[test]
    fn restart_restores_unanchored_events() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "restart".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 8,
        };
        let key = dir.path().join("keys").join("keys.json");
        let ledger = dir.path().join("ledger.jsonl");
        {
            let mut svc = AxldService::open_softkey_local(cfg.clone(), &key, &ledger).unwrap();
            for n in 0..3 {
                svc.append(EventCategory::Boot, serde_json::json!({"n": n}))
                    .unwrap();
            }
        }
        let mut svc = AxldService::open_softkey_local(cfg.clone(), &key, &ledger).unwrap();
        for n in 3..8 {
            svc.append(EventCategory::Boot, serde_json::json!({"n": n}))
                .unwrap();
        }
        let anchor: MerkleAnchor =
            serde_json::from_str(&std::fs::read_to_string(&cfg.anchors_path).unwrap()).unwrap();
        assert_eq!(anchor.event_count, 8);
        assert_eq!(svc.status().0, 8);
    }

    #[test]
    fn startup_rejects_malformed_anchor_line() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "bad-anchor".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 8,
        };
        std::fs::write(&cfg.anchors_path, b"{not-json}\n").unwrap();
        let result = AxldService::open_softkey_local(
            cfg,
            dir.path().join("keys").join("keys.json"),
            dir.path().join("ledger.jsonl"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn offline_buffer_preserves_order() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "off".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 8,
        };
        let mut svc = AxldService::open_softkey_local(
            cfg.clone(),
            dir.path().join("keys").join("keys.json"),
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        svc.queue_offline(EventCategory::Boot, serde_json::json!({"n": 1}))
            .unwrap();
        svc.queue_offline(EventCategory::CmdReceived, serde_json::json!({"n": 2}))
            .unwrap();
        svc.queue_offline(EventCategory::Sensor, serde_json::json!({"n": 3}))
            .unwrap();
        assert_eq!(svc.drain_offline().unwrap(), 3);
        let all = svc.events.load_all().unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].seq, 0);
        assert_eq!(all[1].seq, 1);
        assert_eq!(all[2].seq, 2);
        assert_eq!(all[0].payload["n"], 1);
        assert_eq!(all[2].payload["n"], 3);
        let _ = svc.flush_batch();
    }

    #[test]
    fn vehicle_bundle_writes_events_and_anchors() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = AxldConfig {
            device_id: "ev".into(),
            events_dir: dir.path().join("events"),
            buffer_dir: dir.path().join("buffer"),
            anchors_path: dir.path().join("anchors.jsonl"),
            batch_size: 1,
        };
        let mut svc = AxldService::open_softkey_local(
            cfg,
            dir.path().join("keys").join("keys.json"),
            dir.path().join("ledger.jsonl"),
        )
        .unwrap();
        let session_ref = "b".repeat(64);
        svc.append(
            EventCategory::ChargeStart,
            serde_json::json!({"session_ref": session_ref, "interface": "can"}),
        )
        .unwrap();
        svc.append(
            EventCategory::SafeStateEnter,
            serde_json::json!({"reason": "watchdog_expired", "from_state": "degraded"}),
        )
        .unwrap();

        let bundle = dir.path().join("bundle");
        assert_eq!(svc.export_vehicle_bundle(&bundle).unwrap(), bundle);
        let events: Vec<Event> = fs::read_to_string(bundle.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].category, EventCategory::ChargeStart);
        assert_eq!(events[1].category, EventCategory::SafeStateEnter);
        let anchors = fs::read_to_string(bundle.join("anchors.jsonl")).unwrap();
        assert!(
            !anchors.trim().is_empty(),
            "batch_size=1 anchors each event"
        );
    }

    // --- AXIOM-SEC-010: reopen after a clock step-back ---

    fn sec010_cfg(dir: &Path) -> AxldConfig {
        AxldConfig {
            device_id: "stepback".into(),
            events_dir: dir.join("events"),
            buffer_dir: dir.join("buffer"),
            anchors_path: dir.join("anchors.jsonl"),
            batch_size: 8,
        }
    }

    fn sec010_rehome(events_dir: &Path, files: &[(&str, &[String])]) {
        for entry in std::fs::read_dir(events_dir).unwrap() {
            let _ = std::fs::remove_file(entry.unwrap().path());
        }
        for (name, lines) in files {
            std::fs::write(events_dir.join(name), format!("{}\n", lines.join("\n"))).unwrap();
        }
    }

    fn sec010_open_err(cfg: &AxldConfig, key: &Path, ledger: &Path) -> String {
        match AxldService::open_softkey_local(cfg.clone(), key, ledger) {
            Ok(_) => panic!("expected reopen to be rejected"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn sec010_reopen_succeeds_after_clock_stepback() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = sec010_cfg(dir.path());
        let key = dir.path().join("keys").join("keys.json");
        let ledger = dir.path().join("ledger.jsonl");
        {
            let mut svc = AxldService::open_softkey_local(cfg.clone(), &key, &ledger).unwrap();
            svc.append(EventCategory::Boot, serde_json::json!({"n": 0}))
                .unwrap();
            svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
                .unwrap();
        }
        let day_file = std::fs::read_dir(&cfg.events_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let lines: Vec<String> = std::fs::read_to_string(&day_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2);
        // seq 1 in the earlier-sorting file, seq 0 in the later one.
        sec010_rehome(
            &cfg.events_dir,
            &[
                ("2026-01-01.jsonl", &[lines[1].clone()]),
                ("2026-01-02.jsonl", &[lines[0].clone()]),
            ],
        );
        let mut svc = AxldService::open_softkey_local(cfg.clone(), &key, &ledger).unwrap();
        assert_eq!(svc.status().0, 2, "reopen must restore seq order, not fail");
        svc.append(EventCategory::Boot, serde_json::json!({"n": 2}))
            .unwrap();
        assert_eq!(svc.status().0, 3);
    }

    #[test]
    fn sec010_reopen_still_rejects_duplicate_and_gap() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("AXIOM_ALLOW_SOFTKEY");
        let dir = tempdir().unwrap();
        let cfg = sec010_cfg(dir.path());
        let key = dir.path().join("keys").join("keys.json");
        let ledger = dir.path().join("ledger.jsonl");
        {
            let mut svc = AxldService::open_softkey_local(cfg.clone(), &key, &ledger).unwrap();
            svc.append(EventCategory::Boot, serde_json::json!({"n": 0}))
                .unwrap();
            svc.append(EventCategory::Boot, serde_json::json!({"n": 1}))
                .unwrap();
        }
        let day_file = std::fs::read_dir(&cfg.events_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let lines: Vec<String> = std::fs::read_to_string(&day_file)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        // Duplicate seq 0.
        sec010_rehome(
            &cfg.events_dir,
            &[
                ("2026-01-01.jsonl", &[lines[0].clone()]),
                ("2026-01-02.jsonl", &[lines[0].clone(), lines[1].clone()]),
            ],
        );
        let err = sec010_open_err(&cfg, &key, &ledger);
        assert!(err.contains("persisted event sequence gap"), "{err}");

        // Gap: only seq 1 remains (expected 0, got 1).
        sec010_rehome(
            &cfg.events_dir,
            &[("2026-01-01.jsonl", &[lines[1].clone()])],
        );
        let err = sec010_open_err(&cfg, &key, &ledger);
        assert!(err.contains("persisted event sequence gap"), "{err}");
    }
}
