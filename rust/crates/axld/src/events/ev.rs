//! EV vehicle audit events (S-EV Cluster 4).
//!
//! Wire names and payload fields are the table in this module. The categories themselves live on
//! `axiom_types::EventCategory` (the enum `AuditSink::append` consumes);
//! this module holds the EV alias, the wire-name table, and payload
//! validation for emitters.

use axiom_types::{AxiomError, EventCategory, Result};

/// EV profile categories are the shared `EventCategory` variants.
pub type EvCategory = EventCategory;

/// Frozen wire names for the EV-profile variants added by this profile.
pub const EV_WIRE_NAMES: [(&str, EvCategory); 8] = [
    ("confirm_boot", EvCategory::ConfirmBoot),
    ("ev_update_apply", EvCategory::EvUpdateApply),
    ("charge_session_start", EvCategory::ChargeStart),
    ("charge_session_stop", EvCategory::ChargeStop),
    ("diagnostic_access", EvCategory::DiagnosticAccess),
    ("fault_logged", EvCategory::FaultLogged),
    ("safe_state_entered", EvCategory::SafeStateEnter),
    ("safe_state_exited", EvCategory::SafeStateExit),
];

fn req_str(payload: &serde_json::Value, field: &str) -> Result<()> {
    match payload.get(field) {
        Some(v) if v.is_string() && !v.as_str().unwrap().is_empty() => Ok(()),
        _ => Err(AxiomError::Other(format!(
            "ev payload missing string field: {field}"
        ))),
    }
}

fn req_hex64(payload: &serde_json::Value, field: &str) -> Result<()> {
    let v = payload
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| AxiomError::Other(format!("ev payload missing field: {field}")))?;
    if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AxiomError::Other(format!(
            "ev payload field {field} must be a 64-char hex sha256"
        )));
    }
    Ok(())
}

fn req_bool(payload: &serde_json::Value, field: &str) -> Result<()> {
    match payload.get(field) {
        Some(v) if v.is_boolean() => Ok(()),
        _ => Err(AxiomError::Other(format!(
            "ev payload missing boolean field: {field}"
        ))),
    }
}

fn req_number(payload: &serde_json::Value, field: &str) -> Result<()> {
    match payload.get(field) {
        Some(v) if v.is_number() => Ok(()),
        _ => Err(AxiomError::Other(format!(
            "ev payload missing numeric field: {field}"
        ))),
    }
}

/// Validate an EV-category payload against the wire-name table in this module.
/// Non-EV categories pass through.
pub fn validate_ev_payload(category: EventCategory, payload: &serde_json::Value) -> Result<()> {
    match category {
        EvCategory::ConfirmBoot => {
            req_number(payload, "firmware_version")?;
            req_hex64(payload, "bundle_sha256")
        }
        EvCategory::EvUpdateApply => {
            req_hex64(payload, "bundle_sha256")?;
            req_number(payload, "firmware_version")?;
            req_bool(payload, "charging")?;
            req_bool(payload, "driving")
        }
        EvCategory::ChargeStart => {
            req_hex64(payload, "session_ref")?;
            req_str(payload, "interface")
        }
        EvCategory::ChargeStop => {
            req_hex64(payload, "session_ref")?;
            req_str(payload, "reason")
        }
        EvCategory::DiagnosticAccess => {
            req_str(payload, "interface")?;
            req_str(payload, "outcome")?;
            req_hex64(payload, "session_ref")
        }
        EvCategory::FaultLogged => {
            req_hex64(payload, "fault_ref")?;
            req_str(payload, "source")?;
            req_str(payload, "severity")
        }
        EvCategory::SafeStateEnter => {
            req_str(payload, "reason")?;
            req_str(payload, "from_state")
        }
        EvCategory::SafeStateExit => {
            req_str(payload, "reason")?;
            req_number(payload, "valid_frames")
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ev_wire_names_are_frozen() {
        for (wire, category) in EV_WIRE_NAMES {
            assert_eq!(
                serde_json::to_string(&category).unwrap(),
                format!("\"{wire}\"")
            );
            let parsed: EventCategory = serde_json::from_str(&format!("\"{wire}\"")).unwrap();
            assert_eq!(parsed, category);
        }
        assert_eq!(
            serde_json::to_string(&EvCategory::ChargeStart).unwrap(),
            "\"charge_session_start\""
        );
    }

    #[test]
    fn ev_payload_validation_accepts_and_rejects() {
        let hex64 = "a".repeat(64);
        validate_ev_payload(
            EvCategory::ChargeStart,
            &json!({"session_ref": hex64, "interface": "can"}),
        )
        .unwrap();
        assert!(
            validate_ev_payload(EvCategory::ChargeStart, &json!({"interface": "can"})).is_err()
        );
        assert!(
            validate_ev_payload(EvCategory::SafeStateExit, &json!({"reason": "recovered"}))
                .is_err()
        );
        validate_ev_payload(EvCategory::CmdReceived, &json!({})).unwrap();
    }
}
