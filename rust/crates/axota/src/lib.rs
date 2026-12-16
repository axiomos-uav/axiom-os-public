//! Gated OTA — allowlist + rollback-counter engines (DIP). The KeyBackend
//! port belongs to the offline manufacturer signer (`axota-sign`), never to
//! the on-device engine.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_ports::{AllowlistBackend, AuditSink, KeyBackend};
use axiom_types::{AxiomError, EventCategory, Result};
use axkey::SoftKeyBackend;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod ev_ota;
pub use ev_ota::EvOtaGate;

/// Device OTA profile. `Ev` routes every apply — CLI and IPC — through the
/// charging/driving interlock (`apply_with_ev_gate`); `Standard` keeps the
/// ungated behaviour. Selected by `axota --profile ev` (AXIOM-SEC-008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtaProfile {
    #[default]
    Standard,
    Ev,
}

/// Source of the EV charging/driving snapshot.
///
/// Contract for a real implementation: it must report the vehicle's current
/// charging and driving state without fabricating a safe value. When the
/// state cannot be read it must return `Ok(EvOtaGate::unknown())` or an
/// error — never `EvOtaGate::new(false, false)`. The live source (CAN/vehicle
/// signals) is not defined in this repo and remains outstanding; no reader
/// is invented here.
pub trait EvStateProvider: Send + Sync {
    /// Current charging/driving snapshot, taken at apply time.
    fn snapshot(&self) -> Result<EvOtaGate>;
}

/// Fail-closed default provider: no live state source is provisioned yet, so
/// every EV-profile apply is blocked with `ev_gate_unknown_state`.
#[derive(Debug, Default)]
pub struct UnknownEvStateProvider;

impl EvStateProvider for UnknownEvStateProvider {
    fn snapshot(&self) -> Result<EvOtaGate> {
        Ok(EvOtaGate::unknown())
    }
}

/// Upper bound on a bundle hashed/staged by the daemon (from the console
/// workstream, merged with AXIOM-SEC-007): no client can make `axota` read
/// or stage an unbounded source.
pub const MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

/// One allowlisted bundle: the durable hash→version binding that lets
/// `confirm_boot` reject a hash registered for a different release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    pub hash: String,
    pub version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Allowlist {
    #[serde(default)]
    pub entries: Vec<AllowlistEntry>,
    /// Legacy hash-only format (pre-S8.2). Read for `contains` so an existing
    /// registry still gates staging; never written, and never satisfies
    /// `registered_version` — with no recorded version, `confirm_boot` must
    /// re-register the bundle before it can advance the floor.
    #[serde(default, skip_serializing)]
    pub hashes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct OtaDecision {
    pub accepted: bool,
    pub reason: String,
    pub hash_hex: String,
    /// Firmware version attested by the manifest this decision was made
    /// against. `None` for a rejection that never reached a verified
    /// manifest. Carried here so callers never re-read the manifest by path
    /// (AXIOM-SEC-007).
    pub manifest_version: Option<u32>,
}

pub struct FileAllowlist {
    path: PathBuf,
}

impl FileAllowlist {
    /// Open (creating if needed) the allowlist. The parent directory must be a
    /// real directory that is not group/world-writable: a writable allowlist
    /// directory would let an unprivileged process add hashes. The file itself
    /// is created mode 0600 (hashes are not secret, but the registry is an
    /// integrity input).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            if !p.as_os_str().is_empty() {
                fs::create_dir_all(p)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = fs::symlink_metadata(p)?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(AxiomError::Config(
                            "allowlist parent must be a real directory".into(),
                        ));
                    }
                    if meta.permissions().mode() & 0o022 != 0 {
                        // A writable registry directory lets another account
                        // add hashes. Tighten it rather than refusing to open:
                        // the allowlist is written only by this process.
                        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
                    }
                }
            }
        }
        // Check the leaf, not just the parent: `exists()` and `open()` follow
        // symlinks, so a pre-created `allowlist.json -> /some/target` in a
        // previously writable directory would read or truncate an arbitrary
        // file as the daemon user. `symlink_metadata` never follows.
        let leaf_exists = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(AxiomError::Config(
                        "allowlist path must be a regular, non-symlink file".into(),
                    ));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        if !leaf_exists {
            write_allowlist(&path, &Allowlist::default())?;
        }
        Ok(Self { path })
    }

    fn load(&self) -> Result<Allowlist> {
        let data = fs::read_to_string(&self.path)?;
        serde_json::from_str(&data).map_err(|e| AxiomError::Config(e.to_string()))
    }
}

/// Persist the allowlist with owner-only write access. `mode` only applies on
/// creation, so an existing file is tightened as well.
fn write_allowlist(path: &Path, list: &Allowlist) -> Result<()> {
    let data = serde_json::to_string_pretty(list)
        .map_err(|e| AxiomError::Other(format!("allowlist serialize: {e}")))?;
    // AXIOM-SEC-019: atomic replace (same pattern as
    // FileRollbackCounter::persist) — private temp file in the same
    // directory, write + fsync, rename over the leaf, parent fsync. A
    // crash or failure mid-write can never leave a torn allowlist; the
    // previous contents stay intact until the rename. Rename also
    // replaces (never follows) a leaf symlink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let file_name = path
            .file_name()
            .ok_or_else(|| AxiomError::Config("allowlist path has no file name".into()))?;
        let mut last_error = None;
        for attempt in 0..8u32 {
            let temp_path = parent.join(format!(
                ".{}.{}.{}.tmp",
                file_name.to_string_lossy(),
                std::process::id(),
                attempt
            ));
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path);
            let mut file = match opened {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(error);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            let write_result = file
                .write_all(data.as_bytes())
                .and_then(|()| file.sync_all());
            drop(file);
            if let Err(error) = write_result {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
            if let Err(error) = fs::rename(&temp_path, path) {
                let _ = fs::remove_file(&temp_path);
                return Err(error.into());
            }
            fs::File::open(parent)?.sync_all()?;
            return Ok(());
        }
        Err(last_error
            .unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "temporary allowlist file collision",
                )
            })
            .into())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)?;
        Ok(())
    }
}

impl AllowlistBackend for FileAllowlist {
    fn contains(&self, hash_hex: &str) -> Result<bool> {
        let h = hash_hex.to_lowercase();
        let list = self.load()?;
        Ok(list.entries.iter().any(|e| e.hash == h) || list.hashes.iter().any(|x| x == &h))
    }

    fn registered_version(&self, hash_hex: &str) -> Result<Option<u32>> {
        let h = hash_hex.to_lowercase();
        Ok(self
            .load()?
            .entries
            .iter()
            .find(|e| e.hash == h)
            .map(|e| e.version))
    }

    fn register(&mut self, hash_hex: &str, version: u32) -> Result<()> {
        let mut list = self.load()?;
        let h = hash_hex.to_lowercase();
        let mut changed = false;
        match list.entries.iter_mut().find(|e| e.hash == h) {
            Some(entry) if entry.version == version => {}
            Some(entry) => {
                entry.version = version;
                changed = true;
            }
            None => {
                list.entries.push(AllowlistEntry {
                    hash: h.clone(),
                    version,
                });
                changed = true;
            }
        }
        // A versioned entry supersedes any legacy hash-only record.
        if list.hashes.iter().any(|x| x == &h) {
            list.hashes.retain(|x| x != &h);
            changed = true;
        }
        if changed {
            write_allowlist(&self.path, &list)?;
        }
        Ok(())
    }
}

/// RAUC install hook stub — copies bundle to inactive slot path.
pub struct RaucSlotManager {
    pub install_dir: PathBuf,
    pub active_slot: String,
    pub inactive_slot: String,
}

impl RaucSlotManager {
    pub fn new(install_dir: impl AsRef<Path>) -> Result<Self> {
        let install_dir = install_dir.as_ref().to_path_buf();
        fs::create_dir_all(&install_dir)?;
        Ok(Self {
            install_dir,
            active_slot: "A".into(),
            inactive_slot: "B".into(),
        })
    }

    /// Destination path of the inactive slot image. The bytes are written by
    /// [`StagedBundle::commit`], never copied from the source path again
    /// (AXIOM-SEC-007).
    pub fn inactive_slot_path(&self) -> PathBuf {
        self.install_dir
            .join(format!("rootfs{}.img", self.inactive_slot))
    }

    fn activate_staged(&mut self) {
        std::mem::swap(&mut self.active_slot, &mut self.inactive_slot);
    }
}

/// Gated-OTA engine. Deliberately holds **no** key material: manifest
/// authentication uses only the manufacturer public key provisioned via
/// [`AxotaEngine::with_manufacturer_public_key`] (GAP-P4-01) — an OTA daemon
/// must never carry signing-capable key handles.
pub struct AxotaEngine {
    allowlist: Box<dyn AllowlistBackend>,
    rollback: Box<dyn RollbackCounter>,
    slots: RaucSlotManager,
    manufacturer_public_key: Option<[u8; 32]>,
}

impl AxotaEngine {
    /// Opens the file-backed allowlist, slot manager and rollback counter.
    /// No key store is touched: see the [`AxotaEngine`] docs on key custody.
    pub fn open(
        allowlist_path: impl AsRef<Path>,
        install_dir: impl AsRef<Path>,
        rollback_counter: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::open_with_rollback(
            allowlist_path,
            install_dir,
            Box::new(FileRollbackCounter::open(rollback_counter)?),
        )
    }

    /// Production provisioning mode (AXIOM-SEC-006): the rollback counter
    /// file must already exist; a missing counter is an error, never floor 0.
    /// Provision it once with [`FileRollbackCounter::initialize`].
    pub fn open_required(
        allowlist_path: impl AsRef<Path>,
        install_dir: impl AsRef<Path>,
        rollback_counter: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::open_with_rollback(
            allowlist_path,
            install_dir,
            Box::new(FileRollbackCounter::open_required(rollback_counter)?),
        )
    }

    fn open_with_rollback(
        allowlist_path: impl AsRef<Path>,
        install_dir: impl AsRef<Path>,
        rollback: Box<dyn RollbackCounter>,
    ) -> Result<Self> {
        Ok(Self {
            allowlist: Box::new(FileAllowlist::open(allowlist_path)?),
            rollback,
            slots: RaucSlotManager::new(install_dir)?,
            manufacturer_public_key: None,
        })
    }

    /// DIP seam for hosts that supply their own allowlist/rollback backends.
    /// Like [`AxotaEngine::open`], this takes no key backend: the engine holds
    /// no key material.
    pub fn with_backends(
        allowlist: Box<dyn AllowlistBackend>,
        rollback: Box<dyn RollbackCounter>,
        install_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        Ok(Self {
            allowlist,
            rollback,
            slots: RaucSlotManager::new(install_dir)?,
            manufacturer_public_key: None,
        })
    }

    /// Provision the manufacturer public key that OTA manifests are verified
    /// against. Until one is set, every manifest is rejected with
    /// `manufacturer_key_not_provisioned` (fail closed).
    pub fn with_manufacturer_public_key(&mut self, key: [u8; 32]) {
        self.manufacturer_public_key = Some(key);
    }

    pub fn active_slot(&self) -> &str {
        &self.slots.active_slot
    }

    /// Authorize a registry registration from a manufacturer-signed release
    /// manifest — the ONLY way a hash enters the allowlist. The manifest's
    /// signature is verified against the provisioned manufacturer public key
    /// first (fail closed: `manufacturer_key_not_provisioned` when no key was
    /// provisioned), then the attested digest is added to the allowlist. There
    /// is no raw-hash registration: every allowlist entry must trace back to a
    /// signed manifest. The version floor is unaffected — the registry is
    /// hash-only; it moves via [`AxotaEngine::confirm_boot`]. The successful
    /// allowlist write is audited (`ota_registered`); failures emit nothing.
    pub fn register_authorized(
        &mut self,
        manifest: &OtaManifest,
        audit: &mut dyn AuditSink,
    ) -> Result<()> {
        let manufacturer_key = match self.manufacturer_public_key {
            Some(k) => k,
            None => {
                return Err(AxiomError::OtaRejected(
                    "manufacturer_key_not_provisioned".into(),
                ))
            }
        };
        manifest.verify(&manufacturer_key)?;
        self.allowlist
            .register(&manifest.bundle_sha256_hex, manifest.firmware_version)?;
        audit.append(
            EventCategory::OtaRegistered,
            serde_json::json!({
                "hash": manifest.bundle_sha256_hex,
                "version": manifest.firmware_version,
                "manufacturer": manifest.manufacturer,
            }),
        )?;
        Ok(())
    }

    /// SHA-256 of a bundle, streamed from a single no-follow open so the
    /// digest always describes the bytes that were read.
    ///
    /// Merge of the console size bound with AXIOM-SEC-007: non-regular
    /// files (incl. symlinks/FIFOs) and oversized bundles are rejected up
    /// front with `bundle_not_regular_file` / `bundle_too_large`; the
    /// streamed reader re-checks the byte count so a file growing after
    /// the stat cannot bypass the bound (see `sha256_reader`).
    pub fn bundle_hash(path: &Path) -> Result<[u8; 32]> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(AxiomError::OtaRejected("bundle_not_regular_file".into()));
        }
        if meta.len() > MAX_BUNDLE_BYTES {
            return Err(AxiomError::OtaRejected("bundle_too_large".into()));
        }
        sha256_reader(open_regular_no_follow(path)?)
    }

    /// Gate a bundle. Order: allowlisted hash → manifest sidecar present and
    /// authentic against the provisioned manufacturer key → manifest version
    /// not below the anti-rollback floor. Rejection reasons are distinct:
    /// `hash_not_registered`, `missing_manifest`, `manifest_bad_signature`,
    /// `manufacturer_key_not_provisioned`, `below_min_version`.
    pub fn check_bundle(&mut self, bundle_path: &Path) -> Result<OtaDecision> {
        let hash_hex = hex::encode(Self::bundle_hash(bundle_path)?);
        if !self.allowlist.contains(&hash_hex)? {
            return Ok(Self::reject(&hash_hex, "hash_not_registered"));
        }
        // Read (and parse) the manifest exactly once, without following a
        // symlink: the bytes verified below are the bytes that were read.
        let manifest = read_manifest_state(bundle_path)?;
        self.decide_verified(&hash_hex, &manifest)
    }

    fn reject(hash_hex: &str, reason: &str) -> OtaDecision {
        OtaDecision {
            accepted: false,
            reason: reason.into(),
            hash_hex: hash_hex.to_string(),
            manifest_version: None,
        }
    }

    /// Decide on a bundle whose bytes were already read once and hashed.
    /// Rejection reasons are distinct: `hash_not_registered`,
    /// `missing_manifest`, `manifest_bad_signature`,
    /// `manufacturer_key_not_provisioned`, `below_min_version`.
    fn decide_verified(&mut self, hash_hex: &str, manifest: &ManifestState) -> Result<OtaDecision> {
        let manifest = match manifest {
            ManifestState::Missing => return Ok(Self::reject(hash_hex, "missing_manifest")),
            // An unparseable manifest is a corrupt or tampered envelope: fail
            // closed as an authentication failure rather than crashing.
            ManifestState::Unparseable => {
                return Ok(Self::reject(hash_hex, "manifest_bad_signature"))
            }
            ManifestState::Present(manifest) => manifest,
        };
        let manufacturer_key = match self.manufacturer_public_key {
            Some(k) => k,
            None => return Ok(Self::reject(hash_hex, "manufacturer_key_not_provisioned")),
        };
        // The manifest must attest THIS bundle's digest; a genuine signature
        // over a different release does not authorize these bytes.
        if !manifest.bundle_sha256_hex.eq_ignore_ascii_case(hash_hex) {
            return Ok(Self::reject(hash_hex, "manifest_bad_signature"));
        }
        // verify() also hex-validates the envelope fields; every
        // authentication failure maps to the same reason.
        if manifest.verify(&manufacturer_key).is_err() {
            return Ok(Self::reject(hash_hex, "manifest_bad_signature"));
        }
        // Fail closed: a counter read error must propagate as an error, never
        // be coerced to floor 0 (which would accept anything).
        let floor = self.rollback.min_accepted()?;
        if manifest.firmware_version < floor {
            return Ok(Self::reject(hash_hex, "below_min_version"));
        }
        Ok(OtaDecision {
            accepted: true,
            reason: "ok".into(),
            hash_hex: hash_hex.to_string(),
            manifest_version: Some(manifest.firmware_version),
        })
    }

    /// Decide on a bundle from the already-staged bytes, never by re-opening
    /// the source path (AXIOM-SEC-007).
    fn decide_staged(&mut self, staged: &StagedBundle) -> Result<OtaDecision> {
        if !self.allowlist.contains(&staged.hash_hex)? {
            return Ok(Self::reject(&staged.hash_hex, "hash_not_registered"));
        }
        self.decide_verified(&staged.hash_hex, &staged.manifest)
    }

    /// Record a confirmed boot of `version` for the bundle
    /// `bundle_sha256_hex`: advances the anti-rollback floor and audits
    /// `confirm_boot` with `{firmware_version, bundle_sha256}` (the frozen EV
    /// wire shape).
    ///
    /// Pairing is durable and version-bound: a version above the current floor
    /// is accepted only when the bundle hash is allowlisted *for that exact
    /// version*, i.e. it traces back to a signed `register_authorized`
    /// (`ota_registered`). No in-memory pairing state survives a restart.
    ///
    /// Equal-version confirm is a silent no-op — a healthy reboot of the
    /// confirmed version is not rollback and emits no event. Lower versions are
    /// refused by the counter. The audit event is written **before** the floor
    /// advances: if the sink is unavailable the floor stays put and the next
    /// boot retries. A persist failure after the audit can duplicate the event
    /// on retry, which is preferable to a permanently missing record.
    pub fn confirm_boot(
        &mut self,
        version: u32,
        bundle_sha256_hex: &str,
        audit: &mut dyn AuditSink,
    ) -> Result<()> {
        let floor = self.rollback.min_accepted()?;
        if version < floor {
            return self.rollback.confirm_boot(version);
        }
        if version == floor {
            return Ok(());
        }
        match self.allowlist.registered_version(bundle_sha256_hex)? {
            Some(registered) if registered == version => {}
            Some(registered) => {
                return Err(AxiomError::OtaRejected(format!(
                    "confirm_boot version {version} does not match registered \
                     version {registered} for this bundle"
                )))
            }
            None => {
                return Err(AxiomError::OtaRejected(
                    "confirm_boot without matching ota_registered".into(),
                ))
            }
        }
        audit.append(
            EventCategory::ConfirmBoot,
            serde_json::json!({
                "firmware_version": version,
                "bundle_sha256": bundle_sha256_hex,
            }),
        )?;
        self.rollback.confirm_boot(version)
    }

    pub fn apply(&mut self, bundle_path: &Path, audit: &mut dyn AuditSink) -> Result<OtaDecision> {
        self.apply_inner(bundle_path, audit, None)
    }

    /// EV-profile apply (S-EV Cluster 5): like [`AxotaEngine::apply`], plus
    /// the charging/driving interlock. The gate is checked after the
    /// `OtaAttempt` audit and before anything is staged — a blocked apply
    /// stages nothing and audits no apply event. A successful EV apply
    /// audits `ev_update_apply` (with the gate state) instead of the
    /// generic `ota_applied`, never both.
    pub fn apply_with_ev_gate(
        &mut self,
        bundle_path: &Path,
        gate: &EvOtaGate,
        audit: &mut dyn AuditSink,
    ) -> Result<OtaDecision> {
        self.apply_inner(bundle_path, audit, Some(gate))
    }

    /// Apply under a device profile (AXIOM-SEC-008). This is the entry point
    /// the CLI and the IPC daemon share: in [`OtaProfile::Ev`] the charging/
    /// driving snapshot comes from `provider` and apply goes through
    /// [`AxotaEngine::apply_with_ev_gate`], so neither entry point can bypass
    /// the interlock. The default provider reports `unknown` (blocked).
    pub fn apply_with_profile(
        &mut self,
        profile: OtaProfile,
        bundle_path: &Path,
        provider: &dyn EvStateProvider,
        audit: &mut dyn AuditSink,
    ) -> Result<OtaDecision> {
        match profile {
            OtaProfile::Standard => self.apply(bundle_path, audit),
            OtaProfile::Ev => {
                let gate = provider.snapshot()?;
                self.apply_with_ev_gate(bundle_path, &gate, audit)
            }
        }
    }

    fn apply_inner(
        &mut self,
        bundle_path: &Path,
        audit: &mut dyn AuditSink,
        ev_gate: Option<&EvOtaGate>,
    ) -> Result<OtaDecision> {
        audit.append(
            EventCategory::OtaAttempt,
            serde_json::json!({"path": bundle_path.display().to_string()}),
        )?;
        // Stage the bundle from ONE no-follow open: the bytes that are hashed
        // and verified are the exact bytes later renamed into the slot, so a
        // source swap between verify and copy cannot install unverified
        // firmware (AXIOM-SEC-007).
        let staged = StagedBundle::stage(bundle_path, &self.slots.install_dir)?;
        let ev_state = match ev_gate {
            Some(gate) => {
                gate.may_apply(&staged.hash_hex)?;
                Some((gate.state()?, staged.manifest_version()?))
            }
            None => None,
        };
        let decision = self.decide_staged(&staged)?;
        if !decision.accepted {
            return Ok(decision);
        }
        let dest = self.slots.inactive_slot_path();
        staged.commit(&dest)?;
        match ev_state {
            Some(((charging, driving), firmware_version)) => {
                audit.append(
                    EventCategory::EvUpdateApply,
                    serde_json::json!({
                        "bundle_sha256": decision.hash_hex,
                        "firmware_version": firmware_version,
                        "charging": charging,
                        "driving": driving,
                        "target_slot": self.slots.inactive_slot,
                        "state": "staged",
                    }),
                )?;
            }
            None => {
                audit.append(
                    EventCategory::OtaApplied,
                    serde_json::json!({
                        "hash": decision.hash_hex,
                        "target_slot": self.slots.inactive_slot,
                        "state": "staged",
                    }),
                )?;
            }
        }
        self.slots.activate_staged();
        let mut meta = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.slots.install_dir.join("ota_history.jsonl"))?;
        writeln!(
            meta,
            "{}",
            serde_json::json!({
                "hash": decision.hash_hex,
                "active_slot": self.slots.active_slot,
                "path": dest.display().to_string(),
                "rauc": "slot-copy-mvp",
            })
        )?;
        meta.sync_all()?;
        Ok(decision)
    }
}

/// Sidecar manifest path for a bundle: `<bundle>.manifest`. The device gate
/// ([`AxotaEngine::check_bundle`]) and the offline manufacturer signer must
/// agree on this name.
pub fn bundle_manifest_path(bundle: &Path) -> PathBuf {
    let mut p = bundle.as_os_str().to_os_string();
    p.push(".manifest");
    PathBuf::from(p)
}

/// Manifest sidecar state, read and parsed exactly once.
#[derive(Debug)]
enum ManifestState {
    Present(OtaManifest),
    Missing,
    /// Present but unreadable as a manifest (corrupt/tampered envelope).
    Unparseable,
}

/// Open `path` for reading without following a symlink and require a regular
/// file. `/dev/...`, FIFOs and symlinked bundles are refused so a path cannot
/// be redirected between verification and use (AXIOM-SEC-007).
fn open_regular_no_follow(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(AxiomError::Config(format!(
            "{} must be a regular, non-symlink file",
            path.display()
        )));
    }
    Ok(file)
}

fn sha256_reader(mut reader: impl Read) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAX_BUNDLE_BYTES {
            return Err(AxiomError::OtaRejected("bundle_too_large".into()));
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

/// Read the `<bundle>.manifest` sidecar once, without following a symlink.
/// A missing sidecar is a gate rejection; any other read failure is an error.
fn read_manifest_state(bundle: &Path) -> Result<ManifestState> {
    let path = bundle_manifest_path(bundle);
    let mut file = match open_regular_no_follow(&path) {
        Ok(file) => file,
        Err(AxiomError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ManifestState::Missing)
        }
        Err(error) => return Err(error),
    };
    let mut data = String::new();
    file.read_to_string(&mut data)?;
    Ok(match serde_json::from_str::<OtaManifest>(&data) {
        Ok(manifest) => ManifestState::Present(manifest),
        Err(_) => ManifestState::Unparseable,
    })
}

fn create_staging_file(install_dir: &Path) -> Result<(PathBuf, fs::File)> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let mut last_error = None;
    for _ in 0..16 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = install_dir.join(format!(".staging.{}.{nanos}.{seq}.img", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(error)
            }
            Err(error) => return Err(error.into()),
        }
    }
    Err(last_error
        .unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "temporary staging file collision",
            )
        })
        .into())
}

/// A bundle copied into the install directory from one no-follow open, hashed
/// as it was copied. The gate decides on this digest and manifest; installing
/// only renames this file, so the bytes that reach the slot are exactly the
/// bytes that were verified (AXIOM-SEC-007). Dropping an uncommitted staging
/// file removes it, so a rejected apply leaves nothing behind.
struct StagedBundle {
    staged_path: PathBuf,
    /// SHA-256 of the staged bytes, lower-case hex.
    hash_hex: String,
    manifest: ManifestState,
    committed: bool,
}

impl StagedBundle {
    fn stage(bundle: &Path, install_dir: &Path) -> Result<Self> {
        fs::create_dir_all(install_dir)?;
        let mut source = open_regular_no_follow(bundle)?;
        let (staged_path, mut staged) = create_staging_file(install_dir)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        let copy = (|| -> std::io::Result<()> {
            let mut total: u64 = 0;
            loop {
                let read = source.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                total += read as u64;
                if total > MAX_BUNDLE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "bundle_too_large",
                    ));
                }
                hasher.update(&buffer[..read]);
                staged.write_all(&buffer[..read])?;
            }
            staged.sync_all()
        })();
        if let Err(error) = copy {
            let _ = fs::remove_file(&staged_path);
            return Err(error.into());
        }
        drop(staged);
        let hash_hex = hex::encode(hasher.finalize());
        let manifest = match read_manifest_state(bundle) {
            Ok(manifest) => manifest,
            Err(error) => {
                let _ = fs::remove_file(&staged_path);
                return Err(error);
            }
        };
        Ok(Self {
            staged_path,
            hash_hex,
            manifest,
            committed: false,
        })
    }

    fn manifest_version(&self) -> Result<u32> {
        match &self.manifest {
            ManifestState::Present(manifest) => Ok(manifest.firmware_version),
            ManifestState::Missing => Err(AxiomError::OtaRejected("missing_manifest".into())),
            ManifestState::Unparseable => {
                Err(AxiomError::OtaRejected("manifest_bad_signature".into()))
            }
        }
    }

    /// Install the staged bytes at `dest` with one atomic rename, fsyncing the
    /// destination directory. Consumes the staging file.
    fn commit(mut self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        match fs::rename(&self.staged_path, dest) {
            Ok(()) => {
                self.committed = true;
                if let Some(parent) = dest.parent() {
                    fs::File::open(parent)?.sync_all()?;
                }
                Ok(())
            }
            Err(error) => {
                let _ = fs::remove_file(&self.staged_path);
                self.committed = true;
                Err(error.into())
            }
        }
    }
}

impl Drop for StagedBundle {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.staged_path);
        }
    }
}

/// OTA manifest — manufacturer-signed firmware release metadata. The signing
/// bytes are a fixed binary tuple (magic + hash + counters + length-prefixed
/// manufacturer), not JSON, so no serializer can reorder fields undetected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtaManifest {
    pub bundle_sha256_hex: String,
    pub firmware_version: u32,
    pub released_unix: i64,
    pub manufacturer: String,
    pub signature_hex: String,
}

/// u32 LE length prefix + bytes — mirrors axiom-types' canonical encoding.
fn write_lp(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

impl OtaManifest {
    /// Canonical signing bytes:
    /// `b"AXM1" || bundle_sha256(32) || firmware_version u32 LE || released_unix i64 LE || manufacturer lp`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 32 + 4 + 8 + 4 + self.manufacturer.len());
        out.extend_from_slice(b"AXM1");
        // Callers go through verify(), which validates hex first; bad hex here
        // hashes a zero-filled digest and is rejected there.
        let sha = hex::decode(&self.bundle_sha256_hex)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .unwrap_or([0u8; 32]);
        out.extend_from_slice(&sha);
        out.extend_from_slice(&self.firmware_version.to_le_bytes());
        out.extend_from_slice(&self.released_unix.to_le_bytes());
        write_lp(&mut out, self.manufacturer.as_bytes());
        out
    }

    /// Verify the manufacturer Ed25519 signature over [`signing_bytes`].
    pub fn verify(&self, manufacturer_public_key: &[u8; 32]) -> Result<()> {
        let sha = hex::decode(&self.bundle_sha256_hex)
            .map_err(|e| AxiomError::Crypto(format!("bad bundle_sha256 hex: {e}")))?;
        if sha.len() != 32 {
            return Err(AxiomError::Crypto(format!(
                "bad bundle_sha256 length: expected 32 bytes, got {}",
                sha.len()
            )));
        }
        let signature = hex::decode(&self.signature_hex)
            .map_err(|e| AxiomError::Crypto(format!("bad manifest signature hex: {e}")))?;
        let payload = self.signing_bytes();
        if !SoftKeyBackend::verify_raw(manufacturer_public_key, &payload, &signature)? {
            return Err(AxiomError::OtaRejected("manifest signature invalid".into()));
        }
        Ok(())
    }
}

/// Signer-side gate: every field that feeds [`signing_bytes`] must be fully
/// well-formed before any key material is used. Deliberately stricter than the
/// verify side: `signing_bytes()` tolerates bad hex (zero-filled digest) only
/// so that `verify()` can reject with a precise message — a signer that fell
/// into that path would mint a manifest attesting the wrong bytes. These are
/// operator data errors, surfaced before signing, never "signed anyway".
fn validate_signable(manifest: &OtaManifest) -> Result<()> {
    let sha = hex::decode(&manifest.bundle_sha256_hex)
        .map_err(|e| AxiomError::Crypto(format!("bad bundle_sha256 hex: {e}")))?;
    if sha.len() != 32 {
        return Err(AxiomError::Crypto(format!(
            "bad bundle_sha256 length: expected 32 bytes, got {}",
            sha.len()
        )));
    }
    if manifest.firmware_version == 0 {
        return Err(AxiomError::Config(
            "firmware_version must be > 0: version 0 manifests are meaningless".into(),
        ));
    }
    if manifest.manufacturer.is_empty() {
        return Err(AxiomError::Config("manufacturer must be non-empty".into()));
    }
    if manifest.released_unix < 0 {
        return Err(AxiomError::Config(
            "released_unix must be >= 0 (unix seconds)".into(),
        ));
    }
    Ok(())
}

/// Validate the manifest fields that feed [`OtaManifest::signing_bytes`]
/// without touching key material. `axota-sign` calls this before opening the
/// backend so an invalid manifest cannot create or rotate the offline key
/// store as a side effect.
pub fn validate_manifest(manifest: &OtaManifest) -> Result<()> {
    validate_signable(manifest)
}

/// Validate [`OtaManifest`] and sign its [`OtaManifest::signing_bytes`] with
/// `keys[key_id]`, filling in `signature_hex`. This is the offline
/// manufacturer signing path (`axota-sign`): validation runs **before**
/// signing, so the zero-fill tolerance inside `signing_bytes()` (a verify-side
/// affordance) is unreachable from here.
pub fn sign_manifest(
    mut manifest: OtaManifest,
    keys: &mut dyn KeyBackend,
    key_id: &str,
) -> Result<OtaManifest> {
    validate_signable(&manifest)?;
    let signature = keys.sign(key_id, &manifest.signing_bytes())?;
    manifest.signature_hex = hex::encode(signature);
    Ok(manifest)
}

/// Anti-rollback floor: the lowest firmware version this device still accepts.
pub trait RollbackCounter: Send {
    fn min_accepted(&self) -> Result<u32>;
    /// Record a successful boot of `version`. Refuses strictly lower versions;
    /// confirming the already-accepted minimum is a no-op `Ok(())` — monotonic
    /// means never-decreasing, and a healthy reboot of the confirmed version is
    /// not rollback.
    fn confirm_boot(&mut self, version: u32) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RollbackState {
    min_version: u64,
}

/// File-backed [`RollbackCounter`] — JSON `{"min_version": u64}`. Missing file
/// means floor 0 in the default (lab) mode; in required mode (AXIOM-SEC-006,
/// production) a missing file is an error and the floor must be provisioned
/// once with [`FileRollbackCounter::initialize`]. State is persisted
/// torn-write-safe: private temp file → write + sync → atomic rename →
/// parent-dir fsync (simplified house pattern from axkey's
/// `write_private_file`); the counter file is mode 0600 on unix.
#[derive(Debug)]
pub struct FileRollbackCounter {
    path: PathBuf,
    required: bool,
}

impl FileRollbackCounter {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            path: path.as_ref().to_path_buf(),
            required: false,
        })
    }

    /// Production mode: the counter must already exist; a missing file is an
    /// error at open and at every read (`min_accepted` / `confirm_boot`).
    pub fn open_required(path: impl AsRef<Path>) -> Result<Self> {
        let counter = Self {
            path: path.as_ref().to_path_buf(),
            required: true,
        };
        // Fail fast at startup, not on the first bundle check.
        counter.load()?;
        Ok(counter)
    }

    /// One-time provisioning: create the counter at floor 0. Refuses to
    /// overwrite an existing counter file so an already-advanced floor can
    /// never be reset by re-running provisioning.
    pub fn initialize(path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        match fs::symlink_metadata(path) {
            Ok(_) => Err(AxiomError::Config(format!(
                "rollback counter {} already initialized",
                path.display()
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::persist(path, 0),
            Err(error) => Err(error.into()),
        }
    }

    fn load(&self) -> Result<u32> {
        let path = &self.path;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(AxiomError::Config(format!(
                        "rollback counter {} must be a regular, non-symlink file",
                        path.display()
                    )));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.required {
                    return Err(AxiomError::Config(format!(
                        "rollback counter {} is required but missing",
                        path.display()
                    )));
                }
                return Ok(0);
            }
            Err(error) => return Err(error.into()),
        }
        let data = fs::read_to_string(path)?;
        let state: RollbackState =
            serde_json::from_str(&data).map_err(|e| AxiomError::Config(e.to_string()))?;
        u32::try_from(state.min_version)
            .map_err(|_| AxiomError::Config("rollback min_version out of range".into()))
    }

    /// Torn-write-safe persist: the state is written to a private temp file
    /// (mode 0600 on unix, created exclusively so there is no permissive
    /// window), synced, then atomically renamed over the target; the parent
    /// directory is fsync'ed so the rename itself survives power loss. A
    /// reader therefore sees either the old or the new floor, never a partial
    /// counter.
    fn persist(path: &Path, version: u32) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let data = serde_json::to_string(&RollbackState {
            min_version: u64::from(version),
        })
        .map_err(|e| AxiomError::Other(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let file_name = path.file_name().ok_or_else(|| {
                AxiomError::Config("rollback counter path has no file name".into())
            })?;
            let mut last_error = None;
            for attempt in 0..8u32 {
                let temp_path = parent.join(format!(
                    ".{}.{}.{}.tmp",
                    file_name.to_string_lossy(),
                    std::process::id(),
                    attempt
                ));
                let opened = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temp_path);
                let mut file = match opened {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        last_error = Some(error);
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let write_result = file
                    .write_all(data.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(error) = write_result {
                    let _ = fs::remove_file(&temp_path);
                    return Err(error.into());
                }
                if let Err(error) = fs::rename(&temp_path, path) {
                    let _ = fs::remove_file(&temp_path);
                    return Err(error.into());
                }
                std::fs::File::open(parent)?.sync_all()?;
                return Ok(());
            }
            Err(last_error
                .unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "temporary rollback counter file collision",
                    )
                })
                .into())
        }
        #[cfg(not(unix))]
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            file.write_all(data.as_bytes())?;
            file.sync_all()?;
            Ok(())
        }
    }
}

impl RollbackCounter for FileRollbackCounter {
    fn min_accepted(&self) -> Result<u32> {
        self.load()
    }

    fn confirm_boot(&mut self, version: u32) -> Result<()> {
        let current = self.load()?;
        if version < current {
            return Err(AxiomError::OtaRejected(format!(
                "rollback: firmware version {version} below accepted minimum {current}"
            )));
        }
        if version == current {
            // Healthy reboot of the already-confirmed version: no state write.
            return Ok(());
        }
        Self::persist(&self.path, version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_types::sha256_bytes;
    use axkey::OTA_KEY_ID;
    use tempfile::tempdir;

    struct TestAudit {
        calls: usize,
        fail_at: Option<usize>,
    }
    impl AuditSink for TestAudit {
        fn append(&mut self, _category: EventCategory, _payload: serde_json::Value) -> Result<u64> {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                return Err(AxiomError::Other("audit unavailable".into()));
            }
            Ok(self.calls as u64)
        }
    }

    #[derive(Default)]
    struct RecordingAudit {
        events: Vec<(EventCategory, serde_json::Value)>,
    }
    impl AuditSink for RecordingAudit {
        fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
            self.events.push((category, payload));
            Ok(self.events.len() as u64)
        }
    }

    /// Build and manufacturer-sign a manifest for `bundle` in memory; the
    /// sidecar is NOT written. The signer is a fresh `SoftKeyBackend` the
    /// caller created; the engine under test is provisioned only with its
    /// public key.
    fn signed_manifest(
        signer: &mut SoftKeyBackend,
        bundle: &Path,
        version: u32,
    ) -> Result<OtaManifest> {
        let mut manifest = OtaManifest {
            bundle_sha256_hex: hex::encode(AxotaEngine::bundle_hash(bundle)?),
            firmware_version: version,
            released_unix: 1_700_000_000,
            manufacturer: "acme-test".into(),
            signature_hex: String::new(),
        };
        manifest.signature_hex = hex::encode(signer.sign(OTA_KEY_ID, &manifest.signing_bytes())?);
        Ok(manifest)
    }

    /// [`signed_manifest`] plus writing the sidecar next to the bundle.
    fn sign_manifest_sidecar(
        signer: &mut SoftKeyBackend,
        bundle: &Path,
        version: u32,
    ) -> Result<OtaManifest> {
        let manifest = signed_manifest(signer, bundle, version)?;
        fs::write(
            bundle_manifest_path(bundle),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )?;
        Ok(manifest)
    }

    /// Whether the engine's allowlist file (same path the engine opened)
    /// contains `hash_hex` — read through an independent `FileAllowlist`.
    fn allowlist_contains(dir: &Path, hash_hex: &str) -> bool {
        FileAllowlist::open(dir.join("allow.json"))
            .unwrap()
            .contains(hash_hex)
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn file_allowlist_tightens_group_or_world_writable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();

        FileAllowlist::open(shared.join("allow.json")).unwrap();

        assert_eq!(
            fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
            0o700,
            "a writable allowlist directory must be tightened to owner-only"
        );
    }

    #[cfg(unix)]
    #[test]
    fn file_allowlist_creates_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("allow.json");
        FileAllowlist::open(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn rogue_bundle_rejected() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"rogue firmware").unwrap();
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "hash_not_registered");
    }

    /// Engine + bundle whose hash is registered and whose manifest is validly
    /// manufacturer-signed: the rollback counter is the ONLY gate that can
    /// fail, so any error must come from the floor read.
    fn fail_closed_setup(dir: &Path) -> Result<(AxotaEngine, PathBuf)> {
        let counter_path = dir.join("rollback.json");
        let mut eng = AxotaEngine::open(dir.join("allow.json"), dir.join("slots"), &counter_path)?;
        let mut mfr = SoftKeyBackend::open(dir.join("mfr").join("keys.json"))?;
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID)?);
        let bundle = dir.join("update.raucb");
        fs::write(&bundle, b"firmware v1")?;
        let manifest = sign_manifest_sidecar(&mut mfr, &bundle, 1)?;
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit)?;
        Ok((eng, bundle))
    }

    /// apply on the same broken counter must fail closed too: nothing staged,
    /// and the audit trail stops after OtaAttempt (no OtaApplied).
    fn assert_apply_fails_closed(eng: &mut AxotaEngine, dir: &Path, bundle: &Path) {
        let mut audit = TestAudit {
            calls: 0,
            fail_at: None,
        };
        assert!(eng.apply(bundle, &mut audit).is_err());
        assert!(
            !dir.join("slots/rootfsB.img").exists(),
            "nothing may be staged when the floor cannot be read"
        );
        assert_eq!(audit.calls, 1, "only OtaAttempt audited; no OtaApplied");
    }

    #[test]
    fn ev_apply_blocked_while_charging_stages_nothing() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        let gate = EvOtaGate::new(true, false);
        let err = eng
            .apply_with_ev_gate(&bundle, &gate, &mut audit)
            .unwrap_err();
        assert!(err.to_string().contains("while_charging"), "{err}");
        assert!(!dir.path().join("slots/rootfsB.img").exists());
        // Only the attempt is audited; no apply event on a gate block.
        assert_eq!(audit.events.len(), 1);
        assert_eq!(audit.events[0].0, EventCategory::OtaAttempt);
    }

    #[test]
    fn ev_apply_allowed_audits_ev_update_apply() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        let gate = EvOtaGate::new(false, false);
        let decision = eng.apply_with_ev_gate(&bundle, &gate, &mut audit).unwrap();
        assert!(decision.accepted, "{}", decision.reason);
        assert!(
            dir.path().join("slots/rootfsB.img").exists(),
            "bundle staged"
        );
        let applied: Vec<_> = audit
            .events
            .iter()
            .filter(|(c, _)| *c == EventCategory::EvUpdateApply)
            .collect();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].1["charging"], false);
        assert_eq!(applied[0].1["driving"], false);
        assert_eq!(applied[0].1["firmware_version"], 1);
        assert_eq!(applied[0].1["bundle_sha256"], decision.hash_hex);
        assert!(
            !audit
                .events
                .iter()
                .any(|(c, _)| *c == EventCategory::OtaApplied),
            "EV apply must not double-emit ota_applied"
        );
    }

    #[test]
    fn ev_apply_below_min_version_rejected() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        // Move the floor above the bundle directly: this test is about apply's
        // floor check, not about confirm_boot's hash/version pairing.
        fs::write(dir.path().join("rollback.json"), r#"{"min_version": 5}"#).unwrap();
        let mut audit = RecordingAudit::default();
        let gate = EvOtaGate::new(false, false);
        let decision = eng.apply_with_ev_gate(&bundle, &gate, &mut audit).unwrap();
        assert!(!decision.accepted);
        assert_eq!(decision.reason, "below_min_version");
        assert!(
            !dir.path().join("slots/rootfsB.img").exists(),
            "nothing staged"
        );
    }

    #[test]
    fn corrupt_counter_file_fails_closed() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        fs::write(dir.path().join("rollback.json"), "not-json{{{").unwrap();
        // A floor read error must propagate as an error — never be coerced to
        // floor 0, which would accept anything.
        assert!(
            matches!(eng.check_bundle(&bundle), Err(AxiomError::Config(_))),
            "check_bundle must fail closed on an unreadable counter"
        );
        assert_apply_fails_closed(&mut eng, dir.path(), &bundle);
    }

    #[test]
    fn out_of_range_counter_file_fails_closed() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        // u64 state above u32::MAX must refuse to load, not truncate.
        fs::write(
            dir.path().join("rollback.json"),
            r#"{"min_version": 4294967296}"#,
        )
        .unwrap();
        assert!(
            matches!(eng.check_bundle(&bundle), Err(AxiomError::Config(_))),
            "check_bundle must fail closed on an out-of-range floor"
        );
        assert_apply_fails_closed(&mut eng, dir.path(), &bundle);
    }

    #[test]
    fn manifest_required_and_version_enforced() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        // Signed in memory only: the sidecar is not on disk yet.
        let manifest = signed_manifest(&mut mfr, &bundle, 1).unwrap();

        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        // Seed the allowlist file directly: registration now requires a signed
        // manifest against a provisioned key, but this test exercises the gate
        // order past registration, with the key deliberately unprovisioned.
        FileAllowlist::open(dir.path().join("allow.json"))
            .unwrap()
            .register(&manifest.bundle_sha256_hex, manifest.firmware_version)
            .unwrap();

        // No manifest sidecar: a registered hash alone is not enough anymore.
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "missing_manifest");

        // Manifest present, but no manufacturer public key provisioned yet.
        fs::write(
            bundle_manifest_path(&bundle),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "manufacturer_key_not_provisioned");

        // Provisioned + valid signature + floor 0 → accepted.
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(d.accepted, "reason={}", d.reason);

        // Same manifest after the floor moved past its version → rollback.
        fs::write(dir.path().join("rollback.json"), r#"{"min_version": 5}"#).unwrap();
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "below_min_version");
    }

    #[test]
    fn staged_apply_does_not_advance_floor() {
        let dir = tempdir().unwrap();
        let counter_path = dir.path().join("rollback.json");
        let mut eng = AxotaEngine::with_backends(
            Box::new(FileAllowlist::open(dir.path().join("allow.json")).unwrap()),
            Box::new(FileRollbackCounter::open(&counter_path).unwrap()),
            dir.path().join("slots"),
        )
        .unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());

        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        let manifest = sign_manifest_sidecar(&mut mfr, &bundle, 1).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit).unwrap();

        let floor = || {
            FileRollbackCounter::open(&counter_path)
                .unwrap()
                .min_accepted()
                .unwrap()
        };
        let d = eng
            .apply(
                &bundle,
                &mut TestAudit {
                    calls: 0,
                    fail_at: None,
                },
            )
            .unwrap();
        assert!(d.accepted);
        // apply stages only: the floor is untouched.
        assert_eq!(floor(), 0);
        assert_eq!(eng.active_slot(), "B");

        // Only confirm_boot moves the floor.
        eng.confirm_boot(1, &d.hash_hex, &mut RecordingAudit::default())
            .unwrap();
        assert_eq!(floor(), 1);
        // Pinned semantics: the floor check is `version >= floor`, so v1 stays
        // acceptable at floor 1.
        let d = eng
            .apply(
                &bundle,
                &mut TestAudit {
                    calls: 0,
                    fail_at: None,
                },
            )
            .unwrap();
        assert!(d.accepted, "reason={}", d.reason);
    }

    #[test]
    fn confirm_boot_rejects_without_registration() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let mut audit = RecordingAudit::default();
        let err = eng
            .confirm_boot(1, &"ab".repeat(32), &mut audit)
            .unwrap_err();
        assert!(err.to_string().contains("ota_registered"), "{err}");
        assert_eq!(
            FileRollbackCounter::open(dir.path().join("rollback.json"))
                .unwrap()
                .min_accepted()
                .unwrap(),
            0,
            "floor must not move without a registration"
        );
        assert!(audit.events.is_empty(), "no event on a rejected confirm");
    }

    #[test]
    fn confirm_boot_pairs_with_registration_and_audits_once() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let hash = hex::encode(AxotaEngine::bundle_hash(&bundle).unwrap());
        let mut audit = RecordingAudit::default();
        eng.confirm_boot(1, &hash, &mut audit).unwrap();

        let confirms: Vec<_> = audit
            .events
            .iter()
            .filter(|(c, _)| *c == EventCategory::ConfirmBoot)
            .collect();
        assert_eq!(confirms.len(), 1, "exactly one confirmation event");
        assert_eq!(confirms[0].1["firmware_version"], 1);
        assert_eq!(confirms[0].1["bundle_sha256"], hash);
        assert_eq!(
            FileRollbackCounter::open(dir.path().join("rollback.json"))
                .unwrap()
                .min_accepted()
                .unwrap(),
            1
        );
    }

    #[test]
    fn confirm_boot_rejects_registered_hash_for_other_version() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let hash = hex::encode(AxotaEngine::bundle_hash(&bundle).unwrap());
        let mut audit = RecordingAudit::default();

        // The hash is registered for v1; asking to confirm v2 with it must not
        // advance the floor or emit a pairing event for a release that was
        // never registered.
        let err = eng.confirm_boot(2, &hash, &mut audit).unwrap_err();
        assert!(err.to_string().contains("registered version 1"), "{err}");
        assert!(audit.events.is_empty(), "mismatched confirm must not audit");
        assert_eq!(
            FileRollbackCounter::open(dir.path().join("rollback.json"))
                .unwrap()
                .min_accepted()
                .unwrap(),
            0,
            "floor must not advance on a rejected confirm"
        );
    }

    #[test]
    fn confirm_boot_equal_version_is_silent() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let hash = hex::encode(AxotaEngine::bundle_hash(&bundle).unwrap());
        eng.confirm_boot(1, &hash, &mut RecordingAudit::default())
            .unwrap();

        // A healthy reboot of the confirmed version is a no-op: no event, and
        // the hash argument is not re-validated.
        let mut audit = RecordingAudit::default();
        eng.confirm_boot(1, "unregistered-but-equal", &mut audit)
            .unwrap();
        assert!(
            audit.events.is_empty(),
            "equal-version confirm must emit nothing"
        );
        // Lower versions are still refused.
        assert!(eng
            .confirm_boot(0, &hash, &mut RecordingAudit::default())
            .is_err());
    }

    #[test]
    fn manifest_signed_by_wrong_key_rejected() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        // Provisioned key belongs to the real manufacturer...
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());
        // ...but the sidecar on disk is signed by an impostor key.
        let mut impostor =
            SoftKeyBackend::open(dir.path().join("impostor").join("keys.json")).unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        // The hash enters the allowlist only through a genuinely signed
        // manifest; the impostor's sidecar then sits next to those bytes.
        let genuine = signed_manifest(&mut mfr, &bundle, 1).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&genuine, &mut audit).unwrap();
        sign_manifest_sidecar(&mut impostor, &bundle, 1).unwrap();
        let d = eng.check_bundle(&bundle).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "manifest_bad_signature");
    }

    #[test]
    fn registered_manifest_bundle_accepted() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"good firmware v2").unwrap();
        let manifest = sign_manifest_sidecar(&mut mfr, &bundle, 2).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit).unwrap();
        let d = eng
            .apply(
                &bundle,
                &mut TestAudit {
                    calls: 0,
                    fail_at: None,
                },
            )
            .unwrap();
        assert!(d.accepted);
        assert_eq!(eng.active_slot(), "B");
    }

    #[test]
    fn apply_returns_error_when_attempt_audit_fails() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"good firmware").unwrap();
        let manifest = sign_manifest_sidecar(&mut mfr, &bundle, 1).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit).unwrap();
        let result = eng.apply(
            &bundle,
            &mut TestAudit {
                calls: 0,
                fail_at: Some(1),
            },
        );
        assert!(result.is_err());
        assert!(!dir.path().join("slots/rootfsB.img").exists());
    }

    #[test]
    fn signing_bytes_golden_vector() {
        // Pins the AXM1 wire format against drift. Documented layout (see
        // `OtaManifest::signing_bytes`):
        //   b"AXM1" || bundle_sha256 (32B) || firmware_version (u32 LE)
        //   || released_unix (i64 LE) || u32 LE length prefix || manufacturer.
        let mut expected = Vec::new();
        expected.extend_from_slice(b"AXM1");
        expected.extend_from_slice(&[0xABu8; 32]);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        expected.extend_from_slice(&4u32.to_le_bytes());
        expected.extend_from_slice(b"acme");
        assert_eq!(expected.len(), 4 + 32 + 4 + 8 + 4 + 4);

        let manifest = OtaManifest {
            bundle_sha256_hex: hex::encode([0xABu8; 32]),
            firmware_version: 1,
            released_unix: 1_700_000_000,
            manufacturer: "acme".into(),
            signature_hex: String::new(),
        };
        assert_eq!(manifest.signing_bytes(), expected);
    }

    #[test]
    fn manifest_verify_roundtrip_rejects_tamper() {
        let dir = tempdir().unwrap();
        let mut keys = SoftKeyBackend::open(dir.path().join("keys").join("keys.json")).unwrap();
        let pubkey = keys.public_key(OTA_KEY_ID).unwrap();

        let mut manifest = OtaManifest {
            bundle_sha256_hex: hex::encode(sha256_bytes(b"firmware bundle")),
            firmware_version: 7,
            released_unix: 1_700_000_000,
            manufacturer: "acme-uav".into(),
            signature_hex: String::new(),
        };
        manifest.signature_hex =
            hex::encode(keys.sign(OTA_KEY_ID, &manifest.signing_bytes()).unwrap());
        manifest.verify(&pubkey).unwrap();

        // A signature made over tampered signing bytes must be rejected.
        let mut payload = manifest.signing_bytes();
        let last = payload.len() - 1;
        payload[last] ^= 0x01;
        let tampered = OtaManifest {
            signature_hex: hex::encode(keys.sign(OTA_KEY_ID, &payload).unwrap()),
            ..manifest.clone()
        };
        let err = tampered.verify(&pubkey).unwrap_err();
        assert!(
            matches!(err, AxiomError::OtaRejected(ref m) if m == "manifest signature invalid"),
            "unexpected error: {err:?}"
        );

        // The correct signature must be rejected under the wrong manufacturer key.
        let other_pubkey = keys.generate("manufacturer_other").unwrap();
        let err = manifest.verify(&other_pubkey).unwrap_err();
        assert!(
            matches!(err, AxiomError::OtaRejected(ref m) if m == "manifest signature invalid"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rollback_counter_monotonic() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rollback.json");
        {
            let mut c = FileRollbackCounter::open(&path).unwrap();
            assert_eq!(c.min_accepted().unwrap(), 0);
            // Equal to the implicit floor 0 with no state file: no-op Ok and
            // nothing may be written.
            c.confirm_boot(0).unwrap();
            assert!(!path.exists(), "no-op confirm must not create state");
            c.confirm_boot(5).unwrap();
            assert_eq!(c.min_accepted().unwrap(), 5);
            // Strictly lower versions are refused: only forward motion.
            assert!(matches!(
                c.confirm_boot(4),
                Err(AxiomError::OtaRejected(ref m)) if m.starts_with("rollback:")
            ));
            // Equal is a healthy reboot of the confirmed version: Ok no-op,
            // floor unchanged.
            c.confirm_boot(5).unwrap();
            assert_eq!(c.min_accepted().unwrap(), 5);
        }
        // State persists across reopen.
        let mut c = FileRollbackCounter::open(&path).unwrap();
        assert_eq!(c.min_accepted().unwrap(), 5);
        c.confirm_boot(6).unwrap();
        assert_eq!(c.min_accepted().unwrap(), 6);
    }

    #[cfg(unix)]
    #[test]
    fn rollback_counter_file_is_private_and_atomically_swapped() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let path = dir.path().join("state").join("rollback.json");
        let mut c = FileRollbackCounter::open(&path).unwrap();
        c.confirm_boot(3).unwrap();
        // The counter file is created private (0600) and stays that way.
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Torn-write safety: temp file is renamed into place, none left behind.
        let leftovers: Vec<String> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn manifest_rejects_bad_hex() {
        let pubkey = [7u8; 32];
        let manifest = OtaManifest {
            bundle_sha256_hex: "not-hex-at-all".into(),
            firmware_version: 1,
            released_unix: 0,
            manufacturer: "acme-uav".into(),
            signature_hex: hex::encode([0u8; 64]),
        };
        let err = manifest.verify(&pubkey).unwrap_err();
        assert!(matches!(err, AxiomError::Crypto(ref m) if m.contains("bundle_sha256")));

        // Bad signature hex is likewise a crypto error, not a silent rejection.
        let manifest = OtaManifest {
            bundle_sha256_hex: hex::encode(sha256_bytes(b"x")),
            signature_hex: "zz".into(),
            ..manifest
        };
        let err = manifest.verify(&pubkey).unwrap_err();
        assert!(matches!(err, AxiomError::Crypto(ref m) if m.contains("signature")));
    }

    #[test]
    fn sign_manifest_rejects_unsignable_before_signing() {
        let dir = tempdir().unwrap();
        let mut keys = SoftKeyBackend::open(dir.path().join("keys").join("keys.json")).unwrap();
        let base = |sha_hex: &str| OtaManifest {
            bundle_sha256_hex: sha_hex.into(),
            firmware_version: 1,
            released_unix: 1_700_000_000,
            manufacturer: "acme-uav".into(),
            signature_hex: String::new(),
        };

        // Non-hex digest: a signer must never fall back to signing_bytes()'s
        // zero-fill path and mint a manifest attesting [0u8; 32].
        let err = sign_manifest(base("not-hex-at-all"), &mut keys, OTA_KEY_ID).unwrap_err();
        assert!(
            matches!(err, AxiomError::Crypto(ref m) if m.contains("bundle_sha256")),
            "unexpected error: {err:?}"
        );

        // Hex but not 32 bytes (62 chars).
        let err = sign_manifest(base(&hex::encode([0u8; 31])), &mut keys, OTA_KEY_ID).unwrap_err();
        assert!(
            matches!(err, AxiomError::Crypto(ref m) if m.contains("length")),
            "unexpected error: {err:?}"
        );

        // Version 0 manifests are meaningless: refuse at signing time.
        let err = sign_manifest(
            OtaManifest {
                firmware_version: 0,
                ..base(&hex::encode([1u8; 32]))
            },
            &mut keys,
            OTA_KEY_ID,
        )
        .unwrap_err();
        assert!(
            matches!(err, AxiomError::Config(ref m) if m.contains("firmware_version")),
            "unexpected error: {err:?}"
        );

        // Empty manufacturer and a pre-1970 release date are operator data
        // errors, caught before any signature is produced.
        let err = sign_manifest(
            OtaManifest {
                manufacturer: String::new(),
                ..base(&hex::encode([1u8; 32]))
            },
            &mut keys,
            OTA_KEY_ID,
        )
        .unwrap_err();
        assert!(matches!(err, AxiomError::Config(ref m) if m.contains("manufacturer")));
        let err = sign_manifest(
            OtaManifest {
                released_unix: -1,
                ..base(&hex::encode([1u8; 32]))
            },
            &mut keys,
            OTA_KEY_ID,
        )
        .unwrap_err();
        assert!(matches!(err, AxiomError::Config(ref m) if m.contains("released_unix")));

        // The well-formed path signs and fills the signature in place.
        let signed = sign_manifest(base(&hex::encode([1u8; 32])), &mut keys, OTA_KEY_ID).unwrap();
        assert_eq!(signed.signature_hex.len(), 128);
    }

    #[test]
    fn apply_returns_error_when_applied_audit_fails() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"good firmware").unwrap();
        let manifest = sign_manifest_sidecar(&mut mfr, &bundle, 1).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit).unwrap();
        let result = eng.apply(
            &bundle,
            &mut TestAudit {
                calls: 0,
                fail_at: Some(2),
            },
        );
        assert!(result.is_err());
        assert_eq!(eng.active_slot(), "A");
        assert!(dir.path().join("slots/rootfsB.img").exists());
    }

    #[test]
    fn register_requires_authorized_manifest() {
        let dir = tempdir().unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        let manifest = signed_manifest(&mut mfr, &bundle, 1).unwrap();
        let hash = manifest.bundle_sha256_hex.clone();

        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();

        // Fail closed: without a provisioned manufacturer key nothing may
        // register, not even a validly signed manifest.
        let mut audit = RecordingAudit::default();
        let err = eng.register_authorized(&manifest, &mut audit).unwrap_err();
        assert!(
            matches!(err, AxiomError::OtaRejected(ref m) if m == "manufacturer_key_not_provisioned"),
            "unexpected error: {err:?}"
        );
        assert!(!allowlist_contains(dir.path(), &hash));
    }

    #[test]
    fn register_authorized_verifies_signature() {
        let dir = tempdir().unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        let manifest = signed_manifest(&mut mfr, &bundle, 1).unwrap();
        let hash = manifest.bundle_sha256_hex.clone();

        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());

        // An unsigned manifest is never a registration: Err, allowlist
        // untouched.
        let unsigned = OtaManifest {
            signature_hex: String::new(),
            ..manifest.clone()
        };
        let mut audit = RecordingAudit::default();
        assert!(eng.register_authorized(&unsigned, &mut audit).is_err());
        assert!(!allowlist_contains(dir.path(), &hash));

        // The correctly signed manifest is the only path into the allowlist.
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&manifest, &mut audit).unwrap();
        assert!(allowlist_contains(dir.path(), &hash));
    }

    #[test]
    fn register_authorized_rejects_wrong_key() {
        let dir = tempdir().unwrap();
        // Provisioned key belongs to the real manufacturer...
        let mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();

        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());

        // ...but the registration manifest is signed by an impostor key.
        let mut impostor =
            SoftKeyBackend::open(dir.path().join("impostor").join("keys.json")).unwrap();
        let manifest = signed_manifest(&mut impostor, &bundle, 1).unwrap();
        let hash = manifest.bundle_sha256_hex.clone();

        let mut audit = RecordingAudit::default();
        let err = eng.register_authorized(&manifest, &mut audit).unwrap_err();
        assert!(
            matches!(err, AxiomError::OtaRejected(ref m) if m == "manifest signature invalid"),
            "unexpected error: {err:?}"
        );
        assert!(!allowlist_contains(dir.path(), &hash));
    }

    #[test]
    fn register_authorized_emits_audited_event() {
        let dir = tempdir().unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        let manifest = signed_manifest(&mut mfr, &bundle, 1).unwrap();
        let hash = manifest.bundle_sha256_hex.clone();

        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());

        // Failure paths emit nothing.
        let unsigned = OtaManifest {
            signature_hex: String::new(),
            ..manifest.clone()
        };
        let mut audit = RecordingAudit::default();
        assert!(eng.register_authorized(&unsigned, &mut audit).is_err());
        assert!(
            audit.events.is_empty(),
            "failed registration must not audit"
        );

        // Success emits exactly one ota_registered event with the manifest
        // identity fields.
        eng.register_authorized(&manifest, &mut audit).unwrap();
        assert_eq!(audit.events.len(), 1);
        let (cat, payload) = &audit.events[0];
        assert_eq!(*cat, EventCategory::OtaRegistered);
        assert_eq!(payload["hash"], hash);
        assert_eq!(payload["version"], 1);
        assert_eq!(payload["manufacturer"], manifest.manufacturer);
    }

    // --- AXIOM-SEC-006: rollback floor is reachable and required-mode proof ---

    #[test]
    fn sec006_missing_counter_is_error_in_required_mode() {
        let dir = tempdir().unwrap();
        let counter = dir.path().join("rollback.json");
        let err = FileRollbackCounter::open_required(&counter).unwrap_err();
        assert!(
            err.to_string().contains("required"),
            "unexpected error: {err}"
        );
        let err = match AxotaEngine::open_required(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            &counter,
        ) {
            Ok(_) => panic!("engine must refuse to open without a provisioned counter"),
            Err(error) => error,
        };
        assert!(
            err.to_string().contains("required"),
            "engine must refuse to open without a provisioned counter: {err}"
        );
    }

    #[test]
    fn sec006_init_creates_zero_floor_once_and_is_private() {
        let dir = tempdir().unwrap();
        let counter = dir.path().join("rollback.json");
        FileRollbackCounter::initialize(&counter).unwrap();
        assert_eq!(
            FileRollbackCounter::open(&counter)
                .unwrap()
                .min_accepted()
                .unwrap(),
            0
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&counter).unwrap().permissions().mode() & 0o777,
                0o600,
                "provisioned counter must be private"
            );
        }
        // One-time: a second init must not silently clobber the floor.
        let err = FileRollbackCounter::initialize(&counter).unwrap_err();
        assert!(
            err.to_string().contains("already initialized"),
            "unexpected error: {err}"
        );
        // Required-mode engine opens cleanly once provisioned.
        AxotaEngine::open_required(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            &counter,
        )
        .unwrap();
    }

    #[test]
    fn sec006_deleted_counter_never_resets_to_zero_in_required_mode() {
        let dir = tempdir().unwrap();
        let counter = dir.path().join("rollback.json");
        FileRollbackCounter::initialize(&counter).unwrap();
        let counter_backend = FileRollbackCounter::open_required(&counter).unwrap();
        assert_eq!(counter_backend.min_accepted().unwrap(), 0);
        fs::remove_file(&counter).unwrap();
        let err = counter_backend.min_accepted().unwrap_err();
        assert!(
            err.to_string().contains("required"),
            "deleting the counter must not yield floor 0 in required mode: {err}"
        );
    }

    #[test]
    fn sec006_confirm_raises_floor_and_lower_registered_bundle_rejected() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let mut mfr = SoftKeyBackend::open(dir.path().join("mfr").join("keys.json")).unwrap();
        eng.with_manufacturer_public_key(mfr.public_key(OTA_KEY_ID).unwrap());

        let bundle_v1 = dir.path().join("v1.raucb");
        fs::write(&bundle_v1, b"firmware v1").unwrap();
        let m1 = sign_manifest_sidecar(&mut mfr, &bundle_v1, 1).unwrap();
        let bundle_v2 = dir.path().join("v2.raucb");
        fs::write(&bundle_v2, b"firmware v2").unwrap();
        let m2 = sign_manifest_sidecar(&mut mfr, &bundle_v2, 2).unwrap();
        let mut audit = RecordingAudit::default();
        eng.register_authorized(&m1, &mut audit).unwrap();
        eng.register_authorized(&m2, &mut audit).unwrap();

        // Boot confirmation for v2 advances the floor.
        eng.confirm_boot(2, &m2.bundle_sha256_hex, &mut RecordingAudit::default())
            .unwrap();
        assert_eq!(
            FileRollbackCounter::open(dir.path().join("rollback.json"))
                .unwrap()
                .min_accepted()
                .unwrap(),
            2
        );

        // The still-registered v1 bundle is now below the floor and cannot
        // stage, even though its hash is allowlisted.
        let d = eng.check_bundle(&bundle_v1).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "below_min_version");
        let mut recording = RecordingAudit::default();
        let d = eng.apply(&bundle_v1, &mut recording).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "below_min_version");
        assert!(
            !dir.path().join("slots/rootfsB.img").exists(),
            "below-floor bundle must not stage"
        );
    }

    // --- AXIOM-SEC-007: no verify/copy TOCTOU ---

    #[test]
    fn sec007_staged_bytes_are_the_verified_bytes_not_a_path_reopen() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let original = fs::read(&bundle).unwrap();

        // Stage from one no-follow open: this is the bytes and digest that
        // will be installed.
        let staged = StagedBundle::stage(&bundle, &dir.path().join("slots")).unwrap();
        assert_eq!(
            staged.hash_hex,
            hex::encode(AxotaEngine::bundle_hash(&bundle).unwrap())
        );

        // Swap the source after staging. A path-based copy would install the
        // rogue bytes under the verified decision; the staged file must not.
        fs::write(&bundle, b"rogue firmware").unwrap();

        let decision = eng.decide_staged(&staged).unwrap();
        assert!(decision.accepted, "{}", decision.reason);
        assert_eq!(decision.manifest_version, Some(1));

        let dest = dir.path().join("slots/rootfsB.img");
        staged.commit(&dest).unwrap();
        assert_eq!(
            fs::read(&dest).unwrap(),
            original,
            "installed bytes must be the bytes that were hashed and verified"
        );
        assert_ne!(fs::read(&dest).unwrap(), b"rogue firmware");
    }

    #[test]
    fn sec007_rejected_bundle_leaves_no_staging_file() {
        let dir = tempdir().unwrap();
        let mut eng = AxotaEngine::open(
            dir.path().join("allow.json"),
            dir.path().join("slots"),
            dir.path().join("rollback.json"),
        )
        .unwrap();
        let bundle = dir.path().join("rogue.raucb");
        fs::write(&bundle, b"rogue firmware").unwrap();

        let mut audit = RecordingAudit::default();
        let d = eng.apply(&bundle, &mut audit).unwrap();
        assert!(!d.accepted);
        assert_eq!(d.reason, "hash_not_registered");
        assert!(!dir.path().join("slots/rootfsB.img").exists());
        let leftovers: Vec<String> = fs::read_dir(dir.path().join("slots"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".staging."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a rejected bundle must not leave staging files: {leftovers:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sec007_symlinked_bundle_is_refused() {
        let dir = tempdir().unwrap();
        let (mut eng, real) = fail_closed_setup(dir.path()).unwrap();
        let link = dir.path().join("linked.raucb");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut audit = TestAudit {
            calls: 0,
            fail_at: None,
        };
        assert!(
            eng.apply(&link, &mut audit).is_err(),
            "O_NOFOLLOW must refuse a symlinked bundle"
        );
        assert!(!dir.path().join("slots/rootfsB.img").exists());
    }

    // --- AXIOM-SEC-008: EV profile wiring ---

    struct TestEvState {
        gate: Option<EvOtaGate>,
    }
    impl EvStateProvider for TestEvState {
        fn snapshot(&self) -> Result<EvOtaGate> {
            match self.gate {
                Some(gate) => Ok(gate),
                None => Err(AxiomError::Other("state source unavailable".into())),
            }
        }
    }

    #[test]
    fn sec008_ev_profile_blocks_apply_without_a_state_source() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        let err = eng
            .apply_with_profile(OtaProfile::Ev, &bundle, &UnknownEvStateProvider, &mut audit)
            .unwrap_err();
        assert!(err.to_string().contains("ev_gate_unknown_state"), "{err}");
        assert!(
            !dir.path().join("slots/rootfsB.img").exists(),
            "unknown EV state must stage nothing"
        );
        // Only the attempt is audited: a blocked gate emits no apply event.
        assert_eq!(audit.events.len(), 1);
        assert_eq!(audit.events[0].0, EventCategory::OtaAttempt);
    }

    #[test]
    fn sec008_ev_profile_applies_with_a_known_stationary_state() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        let provider = TestEvState {
            gate: Some(EvOtaGate::new(false, false)),
        };
        let decision = eng
            .apply_with_profile(OtaProfile::Ev, &bundle, &provider, &mut audit)
            .unwrap();
        assert!(decision.accepted, "{}", decision.reason);
        assert!(dir.path().join("slots/rootfsB.img").exists());
        assert_eq!(
            audit
                .events
                .iter()
                .filter(|(category, _)| *category == EventCategory::EvUpdateApply)
                .count(),
            1
        );
        assert!(!audit
            .events
            .iter()
            .any(|(category, _)| *category == EventCategory::OtaApplied));
    }

    #[test]
    fn sec008_ev_profile_blocks_when_the_provider_errors() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        let provider = TestEvState { gate: None };
        let err = eng
            .apply_with_profile(OtaProfile::Ev, &bundle, &provider, &mut audit)
            .unwrap_err();
        assert!(
            err.to_string().contains("state source unavailable"),
            "{err}"
        );
        assert!(!dir.path().join("slots/rootfsB.img").exists());
        // The state source is consulted before the attempt is opened; no
        // apply event may be emitted.
        assert!(
            audit.events.is_empty(),
            "no apply event on a provider error"
        );
    }

    #[test]
    fn sec008_standard_profile_does_not_consult_the_provider() {
        let dir = tempdir().unwrap();
        let (mut eng, bundle) = fail_closed_setup(dir.path()).unwrap();
        let mut audit = RecordingAudit::default();
        // The fail-closed provider must not affect the non-EV profile.
        let decision = eng
            .apply_with_profile(
                OtaProfile::Standard,
                &bundle,
                &UnknownEvStateProvider,
                &mut audit,
            )
            .unwrap();
        assert!(decision.accepted, "{}", decision.reason);
        assert!(dir.path().join("slots/rootfsB.img").exists());
        assert!(audit
            .events
            .iter()
            .any(|(category, _)| *category == EventCategory::OtaApplied));
    }

    // --- AXIOM-SEC-019: atomic allowlist write ---

    #[test]
    fn sec019_register_leaves_no_temp_files_and_stays_private() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("allow.json");
        let mut allow = FileAllowlist::open(&path).unwrap();
        allow.register(&"ab".repeat(32), 3).unwrap();
        let leftovers: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(allow.contains(&"ab".repeat(32)).unwrap());
    }

    #[test]
    fn sec019_failed_write_keeps_previous_allowlist_intact() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("allow.json");
        let mut allow = FileAllowlist::open(&path).unwrap();
        allow.register(&"aa".repeat(32), 1).unwrap();

        // Block every temp candidate the atomic writer tries (pid.attempt
        // suffixes) with directories: the write must fail before any rename,
        // so the previous allowlist is untouched — the crash-safety property.
        let mut temps = Vec::new();
        for attempt in 0..8u32 {
            let temp = dir.path().join(format!(
                ".allow.json.{}.{}.tmp",
                std::process::id(),
                attempt
            ));
            fs::create_dir(&temp).unwrap();
            temps.push(temp);
        }
        let result = allow.register(&"bb".repeat(32), 2);
        for temp in &temps {
            let _ = fs::remove_dir(temp);
        }
        assert!(result.is_err(), "blocked temp creation must fail the write");
        let reloaded = FileAllowlist::open(&path).unwrap();
        assert!(reloaded.contains(&"aa".repeat(32)).unwrap());
        assert!(!reloaded.contains(&"bb".repeat(32)).unwrap());
    }
    #[test]
    fn bundle_hash_rejects_oversized_file() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("huge.raucb");
        let file = fs::File::create(&bundle).unwrap();
        // Sparse file: reports the length without writing the bytes.
        file.set_len(MAX_BUNDLE_BYTES + 1).unwrap();
        let err = AxotaEngine::bundle_hash(&bundle).unwrap_err();
        assert!(
            matches!(&err, AxiomError::OtaRejected(message) if message == "bundle_too_large"),
            "{err}"
        );
    }

    #[test]
    fn bundle_hash_rejects_non_regular_file() {
        let dir = tempdir().unwrap();
        // A directory is a stable non-regular stand-in that cannot block.
        let err = AxotaEngine::bundle_hash(dir.path()).unwrap_err();
        assert!(
            matches!(&err, AxiomError::OtaRejected(message) if message == "bundle_not_regular_file"),
            "{err}"
        );
    }

    #[test]
    fn bundle_hash_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target.raucb");
        fs::write(&target, b"firmware").unwrap();
        let link = dir.path().join("link.raucb");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = AxotaEngine::bundle_hash(&link).unwrap_err();
        assert!(
            matches!(&err, AxiomError::OtaRejected(message) if message == "bundle_not_regular_file"),
            "{err}"
        );
    }

    #[test]
    fn bundle_hash_hashes_regular_file() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("update.raucb");
        fs::write(&bundle, b"firmware v1").unwrap();
        assert_eq!(
            AxotaEngine::bundle_hash(&bundle).unwrap(),
            sha256_bytes(b"firmware v1")
        );
    }
}
