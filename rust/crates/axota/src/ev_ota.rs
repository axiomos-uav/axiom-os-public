//! EV OTA charging/driving interlocks (S-EV Cluster 5).
//!
//! An update must never be applied while the vehicle is charging or
//! driving, and "unknown" charging/driving state blocks apply exactly like
//! a definite yes (fail closed): the gate fields are `Option<bool>` where
//! `None` means the state source has not provisioned a value. Only an
//! explicitly provisioned `EvOtaGate::new(false, false)` may apply.
//!
//! The gate is passed to [`crate::AxotaEngine::apply_with_ev_gate`] as a
//! snapshot at apply time — deliberately not stored in the engine, where
//! charging/driving state would go stale between provisioning and apply.

use axiom_types::{AxiomError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvOtaGate {
    charging: Option<bool>,
    driving: Option<bool>,
}

impl EvOtaGate {
    /// No state provisioned: every apply is blocked until the charging /
    /// driving sources are explicitly read.
    pub fn unknown() -> Self {
        Self {
            charging: None,
            driving: None,
        }
    }

    /// Explicitly provisioned state snapshot.
    pub fn new(charging: bool, driving: bool) -> Self {
        Self {
            charging: Some(charging),
            driving: Some(driving),
        }
    }

    pub fn charging(&self) -> Option<bool> {
        self.charging
    }

    pub fn driving(&self) -> Option<bool> {
        self.driving
    }

    /// `(charging, driving)` if both are provisioned.
    pub fn state(&self) -> Result<(bool, bool)> {
        match (self.charging, self.driving) {
            (Some(charging), Some(driving)) => Ok((charging, driving)),
            _ => Err(AxiomError::OtaRejected("ev_gate_unknown_state".into())),
        }
    }

    /// `Err` unless the vehicle is known to be neither charging nor driving.
    pub fn may_apply(&self, _bundle_hash: &str) -> Result<()> {
        let (charging, driving) = self.state()?;
        if charging {
            return Err(AxiomError::OtaRejected(
                "ev_apply_blocked_while_charging".into(),
            ));
        }
        if driving {
            return Err(AxiomError::OtaRejected(
                "ev_apply_blocked_while_driving".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ev_ota_rejects_while_charging() {
        let gate = EvOtaGate::new(true, false);
        let err = gate.may_apply("bundle_hash").unwrap_err();
        assert!(err.to_string().contains("while_charging"), "{err}");
    }

    #[test]
    fn ev_ota_rejects_while_driving() {
        let gate = EvOtaGate::new(false, true);
        let err = gate.may_apply("bundle_hash").unwrap_err();
        assert!(err.to_string().contains("while_driving"), "{err}");
    }

    #[test]
    fn ev_ota_rejects_unknown_state() {
        // Unknown is not "safe": unprovisioned and partially known block.
        assert!(EvOtaGate::unknown().may_apply("bundle_hash").is_err());
        let partial = EvOtaGate {
            charging: Some(false),
            driving: None,
        };
        assert!(partial.may_apply("bundle_hash").is_err());
    }

    #[test]
    fn ev_ota_allows_when_known_stationary_and_unplugged() {
        let gate = EvOtaGate::new(false, false);
        gate.may_apply("bundle_hash").unwrap();
        assert_eq!(gate.state().unwrap(), (false, false));
    }
}
