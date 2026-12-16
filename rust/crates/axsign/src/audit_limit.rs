//! Rate-limited audit sink — bounds `cmd_rejected` growth from unauthenticated
//! ingress without ever limiting accepted-command audit.
//!
//! The bucket is keyed by reject `reason` (AXIOM-SEC-005): a flood of unsigned
//! frames can no longer starve the audit of replay/bad-signature events or of
//! `fc_unreachable` for authenticated commands (which is always audited).
//! Suppressed rejects are accounted for with a signed `SecurityAlert` summary
//! (`{suppressed, by_reason, window_ms}`) the next time the bucket admits an
//! event, so the Merkle log records that suppression happened.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axiom_ports::AuditSink;
use axiom_types::{EventCategory, Result};

/// Burst capacity of the reject bucket.
pub const REJECT_AUDIT_CAPACITY: u32 = 10;
/// Sustained reject-audit rate (tokens per second).
pub const REJECT_AUDIT_REFILL_PER_S: f64 = 10.0;

/// Reject reason that is never rate-limited: it is only emitted after a valid
/// signature and nonce advance, i.e. for an authenticated command.
pub const EXEMPT_REJECT_REASON: &str = "fc_unreachable";

#[derive(Debug)]
struct RejectBucket {
    tokens: f64,
    last_ms: u64,
    /// Rejects suppressed since the last admitted event for this reason.
    pending_dropped: u64,
}

pub struct RateLimitedAudit {
    inner: Box<dyn AuditSink>,
    capacity: f64,
    refill_per_s: f64,
    buckets: HashMap<String, RejectBucket>,
    /// Lifetime suppression count (what [`Self::dropped`] reports).
    dropped: AtomicU64,
    /// Suppressed rejects not yet covered by a summary event.
    pending_suppressed: u64,
    pending_since_ms: Option<u64>,
    now_ms: Box<dyn Fn() -> u64 + Send>,
}

impl RateLimitedAudit {
    pub fn new(
        inner: Box<dyn AuditSink>,
        capacity: u32,
        refill_per_s: f64,
        now_ms: Box<dyn Fn() -> u64 + Send>,
    ) -> Self {
        Self {
            inner,
            capacity: capacity as f64,
            refill_per_s,
            buckets: HashMap::new(),
            dropped: AtomicU64::new(0),
            pending_suppressed: 0,
            pending_since_ms: None,
            now_ms,
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::SeqCst)
    }

    fn reason_of(payload: &serde_json::Value) -> String {
        payload
            .get("reason")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string()
    }

    /// Emit one signed summary for everything suppressed so far, before the
    /// admitted event that follows it.
    fn flush_suppression_summary(&mut self, now: u64) -> Result<()> {
        let suppressed = std::mem::take(&mut self.pending_suppressed);
        if suppressed == 0 {
            return Ok(());
        }
        let since = self.pending_since_ms.take().unwrap_or(now);
        let by_reason: serde_json::Map<String, serde_json::Value> = self
            .buckets
            .iter()
            .filter(|(_, bucket)| bucket.pending_dropped > 0)
            .map(|(reason, bucket)| {
                (
                    reason.clone(),
                    serde_json::Value::from(bucket.pending_dropped),
                )
            })
            .collect();
        for bucket in self.buckets.values_mut() {
            bucket.pending_dropped = 0;
        }
        self.inner.append(
            EventCategory::SecurityAlert,
            serde_json::json!({
                "suppressed": suppressed,
                "by_reason": by_reason,
                "window_ms": now.saturating_sub(since),
            }),
        )?;
        Ok(())
    }
}

pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl AuditSink for RateLimitedAudit {
    fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
        if category != EventCategory::CmdRejected {
            return self.inner.append(category, payload);
        }
        let reason = Self::reason_of(&payload);
        // Authenticated-command rejects are never suppressed.
        if reason == EXEMPT_REJECT_REASON {
            return self.inner.append(category, payload);
        }
        let now = (self.now_ms)();
        let capacity = self.capacity;
        let refill_per_s = self.refill_per_s;
        let bucket = self
            .buckets
            .entry(reason.clone())
            .or_insert_with(|| RejectBucket {
                tokens: capacity,
                last_ms: now,
                pending_dropped: 0,
            });
        let elapsed_s = now.saturating_sub(bucket.last_ms) as f64 / 1000.0;
        bucket.last_ms = now;
        bucket.tokens = (bucket.tokens + elapsed_s * refill_per_s).min(capacity);
        if bucket.tokens < 1.0 {
            bucket.pending_dropped += 1;
            self.pending_suppressed += 1;
            self.pending_since_ms.get_or_insert(now);
            let n = self.dropped.fetch_add(1, Ordering::SeqCst) + 1;
            tracing::warn!(
                dropped = n,
                reason = %reason,
                "cmd_rejected audit dropped (rate limit)"
            );
            return Ok(n);
        }
        bucket.tokens -= 1.0;
        self.flush_suppression_summary(now)?;
        self.inner.append(category, payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    struct CountingAudit {
        count: Arc<AtomicU64>,
    }

    impl AuditSink for CountingAudit {
        fn append(&mut self, _category: EventCategory, _payload: serde_json::Value) -> Result<u64> {
            Ok(self.count.fetch_add(1, Ordering::SeqCst) + 1)
        }
    }

    fn fake_clock(start: u64) -> (Box<dyn Fn() -> u64 + Send>, Arc<AtomicU64>) {
        let cell = Arc::new(AtomicU64::new(start));
        let c1 = cell.clone();
        (Box::new(move || c1.load(Ordering::SeqCst)), cell)
    }

    fn audited(counter: &Arc<AtomicU64>) -> u64 {
        counter.load(Ordering::SeqCst)
    }

    #[test]
    fn reject_burst_within_capacity_audited() {
        let (now, _cell) = fake_clock(1_000);
        let counter = Arc::new(AtomicU64::new(0));
        let mut a = RateLimitedAudit::new(
            Box::new(CountingAudit {
                count: counter.clone(),
            }),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        for _ in 0..REJECT_AUDIT_CAPACITY {
            a.append(EventCategory::CmdRejected, json!({})).unwrap();
        }
        assert_eq!(audited(&counter), REJECT_AUDIT_CAPACITY as u64);
        assert_eq!(a.dropped(), 0);
    }

    #[test]
    fn reject_burst_over_capacity_dropped() {
        let (now, _cell) = fake_clock(1_000);
        let counter = Arc::new(AtomicU64::new(0));
        let mut a = RateLimitedAudit::new(
            Box::new(CountingAudit {
                count: counter.clone(),
            }),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        for _ in 0..REJECT_AUDIT_CAPACITY {
            let _ = a.append(EventCategory::CmdRejected, json!({}));
        }
        let _ = a.append(EventCategory::CmdRejected, json!({}));
        assert_eq!(audited(&counter), REJECT_AUDIT_CAPACITY as u64);
        assert_eq!(a.dropped(), 1);
    }

    #[test]
    fn bucket_refills_over_time() {
        let (now, cell) = fake_clock(1_000);
        let counter = Arc::new(AtomicU64::new(0));
        let mut a = RateLimitedAudit::new(
            Box::new(CountingAudit {
                count: counter.clone(),
            }),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        for _ in 0..REJECT_AUDIT_CAPACITY {
            let _ = a.append(EventCategory::CmdRejected, json!({}));
        }
        let _ = a.append(EventCategory::CmdRejected, json!({}));
        cell.store(2_000, Ordering::SeqCst); // 1 s later at 10/s → 1 token refilled
        a.append(EventCategory::CmdRejected, json!({})).unwrap();
        // The admitted event is preceded by the suppression summary for the
        // reject dropped during the burst (AXIOM-SEC-005).
        assert_eq!(audited(&counter), REJECT_AUDIT_CAPACITY as u64 + 2);
        assert_eq!(a.dropped(), 1);
    }

    #[test]
    fn accepted_commands_never_limited() {
        let (now, _cell) = fake_clock(1_000);
        let counter = Arc::new(AtomicU64::new(0));
        let mut a = RateLimitedAudit::new(
            Box::new(CountingAudit {
                count: counter.clone(),
            }),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        for _ in 0..REJECT_AUDIT_CAPACITY {
            let _ = a.append(EventCategory::CmdRejected, json!({}));
        }
        for _ in 0..25 {
            a.append(EventCategory::CmdReceived, json!({})).unwrap();
        }
        assert_eq!(audited(&counter), REJECT_AUDIT_CAPACITY as u64 + 25);
        assert_eq!(a.dropped(), 0);
    }

    // --- AXIOM-SEC-005: reason-aware limiter ---

    #[derive(Clone, Default)]
    struct RecordingAudit {
        events: Arc<std::sync::Mutex<Vec<(EventCategory, serde_json::Value)>>>,
    }

    impl AuditSink for RecordingAudit {
        fn append(&mut self, category: EventCategory, payload: serde_json::Value) -> Result<u64> {
            let mut events = self.events.lock().unwrap();
            events.push((category, payload));
            Ok(events.len() as u64)
        }
    }

    fn recording_audit() -> RecordingAudit {
        RecordingAudit::default()
    }

    fn recorded(sink: &RecordingAudit) -> Vec<(EventCategory, serde_json::Value)> {
        sink.events.lock().unwrap().clone()
    }

    fn push_rejects(audit: &mut RateLimitedAudit, reason: &str, count: u32) {
        for _ in 0..count {
            audit
                .append(EventCategory::CmdRejected, json!({ "reason": reason }))
                .unwrap();
        }
    }

    #[test]
    fn sec005_unsigned_flood_does_not_starve_a_different_reason() {
        let (now, _cell) = fake_clock(1_000);
        let sink = recording_audit();
        let mut audit = RateLimitedAudit::new(
            Box::new(sink.clone()),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        // "bad_signature" floods its own bucket...
        push_rejects(&mut audit, "bad_signature", REJECT_AUDIT_CAPACITY + 5);
        // ...but a replay attempt still reaches the signed log.
        audit
            .append(EventCategory::CmdRejected, json!({"reason": "replay"}))
            .unwrap();
        let events = recorded(&sink);
        let last = events.last().expect("replay reject recorded");
        assert_eq!(last.0, EventCategory::CmdRejected);
        assert_eq!(last.1["reason"], "replay");
        assert_eq!(
            audit.dropped(),
            5,
            "only the flooding reason's overflow is suppressed"
        );
    }

    #[test]
    fn sec005_fc_unreachable_always_audited() {
        let (now, _cell) = fake_clock(1_000);
        let sink = recording_audit();
        let mut audit = RateLimitedAudit::new(
            Box::new(sink.clone()),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        // Exhaust the replay bucket first.
        push_rejects(&mut audit, "replay", REJECT_AUDIT_CAPACITY + 20);
        // Authenticated-command reject (valid signature + nonce advance) is
        // never suppressed, regardless of other buckets.
        push_rejects(&mut audit, EXEMPT_REJECT_REASON, 25);
        let fc_events = recorded(&sink)
            .into_iter()
            .filter(|(_, payload)| payload["reason"] == EXEMPT_REJECT_REASON)
            .count();
        assert_eq!(fc_events, 25, "fc_unreachable must never be rate-limited");
        assert_eq!(audit.dropped(), 20, "only the replay flood is suppressed");
    }

    #[test]
    fn sec005_suppression_summary_records_counts_and_window() {
        let (now, cell) = fake_clock(1_000);
        let sink = recording_audit();
        let mut audit = RateLimitedAudit::new(
            Box::new(sink.clone()),
            REJECT_AUDIT_CAPACITY,
            REJECT_AUDIT_REFILL_PER_S,
            now,
        );
        push_rejects(&mut audit, "bad_signature", REJECT_AUDIT_CAPACITY + 5);
        assert_eq!(recorded(&sink).len(), REJECT_AUDIT_CAPACITY as usize);

        // 2 s later: the bucket admits again; the summary precedes the event.
        cell.store(3_000, Ordering::SeqCst);
        audit
            .append(
                EventCategory::CmdRejected,
                json!({"reason": "bad_signature"}),
            )
            .unwrap();

        let events = recorded(&sink);
        assert_eq!(events.len(), REJECT_AUDIT_CAPACITY as usize + 2);
        let (summary_category, summary) = &events[REJECT_AUDIT_CAPACITY as usize];
        assert_eq!(*summary_category, EventCategory::SecurityAlert);
        assert_eq!(summary["suppressed"], 5);
        assert_eq!(summary["by_reason"]["bad_signature"], 5);
        assert_eq!(summary["window_ms"], 2_000);
        let (event_category, event) = &events[REJECT_AUDIT_CAPACITY as usize + 1];
        assert_eq!(*event_category, EventCategory::CmdRejected);
        assert_eq!(event["reason"], "bad_signature");
        // Lifetime counter still reports every suppressed reject.
        assert_eq!(audit.dropped(), 5);
    }
}
