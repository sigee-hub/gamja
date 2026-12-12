//! Deterministic cluster feature extraction for Plane 1 Decision AI.

mod placement;
use crate::{coalescer::AlertEvent, playbooks::EvidenceBundle};
use contracts::{events::EventSeverity, security_shield::RansomwareAlertPayload};
pub(super) use placement::Placement;
use serde::{Deserialize, Serialize};

/// Deterministic feature vector extracted from alerts, Tier-0 evidence, and optional snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterFeatureVector {
    pub degraded_nodes: u32,
    pub offline_nodes: u32,
    pub max_disk_pressure_pct: u32,
    pub max_mem_pressure_pct: u32,
    pub p99_latency_ms: u64,
    pub credit_stalls: u64,
    pub sub_quorum_groups: u32,
    pub scrub_lag_pct: u32,
    pub subject: String,
    pub severity: EventSeverity,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_replica_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    #[serde(default)]
    pub observed_ratio_pct: u32,
    #[serde(default)]
    pub pre_infection_generation: u64,
    #[serde(default)]
    pub burst_ops: u32,
    #[serde(default)]
    pub burst_bytes: u64,
    #[serde(default)]
    pub overwrite_ops: u32,
    #[serde(default)]
    pub delete_ops: u32,
    #[serde(default)]
    pub extension_mutated_ops: u32,
    #[serde(default)]
    pub ransom_note_detected: bool,
    #[serde(default)]
    pub definite_ransomware_signal: bool,
}

impl ClusterFeatureVector {
    /// Extract a deterministic feature vector from an alert, optional preflight evidence,
    /// and optional cluster telemetry snapshot JSON.
    pub fn extract(
        alert: &AlertEvent,
        evidence: Option<&EvidenceBundle>,
        snapshot: Option<&serde_json::Value>,
    ) -> Self {
        Self::extract_with_placement(alert, evidence, snapshot).0
    }

    pub(super) fn extract_with_placement(
        alert: &AlertEvent,
        evidence: Option<&EvidenceBundle>,
        snapshot: Option<&serde_json::Value>,
    ) -> (Self, Placement) {
        let mut placement = Placement::default();
        let mut features = Self {
            subject: alert.subject.clone(),
            severity: alert.severity,
            kind: normalize_kind(&alert.event_type),
            ..Self::default()
        };

        let mut has_latency = features.merge_input(&alert.details, &mut placement);

        if let Some(bundle) = evidence {
            for item in &bundle.items {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&item.summary) {
                    has_latency |= features.merge_input(&parsed, &mut placement);
                }
            }
        }

        if let Some(snap) = snapshot {
            has_latency |= features.merge_input(snap, &mut placement);
        }

        if !has_latency {
            features.p99_latency_ms = parse_latency_hint_ms(&alert.summary).unwrap_or_default();
        }
        features.max_disk_pressure_pct = features.max_disk_pressure_pct.min(100);
        features.max_mem_pressure_pct = features.max_mem_pressure_pct.min(100);
        features.scrub_lag_pct = features.scrub_lag_pct.min(100);
        (features, placement)
    }

    /// Merge numeric telemetry and placement identifiers from an arbitrary JSON object.
    /// Returns whether this input supplied a numeric latency, including zero.
    pub fn merge_json(&mut self, value: &serde_json::Value) -> bool {
        self.merge_input(value, &mut Placement::default())
    }

    fn merge_input(&mut self, value: &serde_json::Value, placement: &mut Placement) -> bool {
        let Some(obj) = value.as_object() else {
            return false;
        };

        if let Some(v) = read_u32(obj, &["degraded_nodes", "degraded_count"]) {
            self.degraded_nodes = self.degraded_nodes.max(v);
        }
        if let Some(v) = read_u32(obj, &["offline_nodes", "offline_count"]) {
            self.offline_nodes = self.offline_nodes.max(v);
        }
        if let Some(v) = read_u32(
            obj,
            &[
                "max_disk_pressure_pct",
                "disk_pressure_pct",
                "disk_usage_pct",
            ],
        ) {
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(v.min(100));
        }
        if let Some(v) = read_u32(
            obj,
            &["max_mem_pressure_pct", "mem_pressure_pct", "mem_usage_pct"],
        ) {
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(v.min(100));
        }
        let latency = read_u64(
            obj,
            &["p99_latency_ms", "nvme_p99_ms", "latency_p99_ms", "p99_ms"],
        );
        if let Some(v) = latency {
            self.p99_latency_ms = self.p99_latency_ms.max(v);
        }
        if let Some(v) = read_u64(obj, &["credit_stalls", "io_credit_stalls", "stalls"]) {
            self.credit_stalls = self.credit_stalls.max(v);
        }
        if let Some(v) = read_u32(obj, &["scrub_lag_pct", "scrub_behind_pct"]) {
            self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
        }

        placement.observe(obj, self);
        if self.sub_quorum_groups > 0 {
            (self.group_id, self.standby_replica_id) = placement
                .selected(self.sub_quorum_groups, None, None)
                .map(|(id, standby)| (id.to_owned(), standby.to_owned()))
                .unzip();
        } else {
            if self.group_id.is_none() {
                self.group_id = read_str(obj, &["group_id", "replica_group_id"]);
            }
            if self.standby_replica_id.is_none() {
                self.standby_replica_id =
                    read_str(obj, &["standby_replica_id", "target_replica_id"]);
            }
        }
        if self.principal_id.is_none() {
            self.principal_id = read_str(obj, &["principal_id", "principal"]);
        }
        if self.bucket.is_none() {
            self.bucket = read_str(obj, &["bucket", "scope", "target_scope"]);
        }
        if let Some(v) = read_u32(obj, &["observed_ratio_pct"]) {
            self.observed_ratio_pct = self.observed_ratio_pct.max(v.min(100));
        }
        if let Some(v) = read_u64(obj, &["pre_infection_generation", "base_generation"]) {
            self.pre_infection_generation = self.pre_infection_generation.max(v);
        }
        if let Some(v) = read_u32(obj, &["burst_ops"]) {
            self.burst_ops = self.burst_ops.max(v);
        }
        if let Some(v) = read_u64(obj, &["burst_bytes"]) {
            self.burst_bytes = self.burst_bytes.max(v);
        }
        if let Some(v) = read_u32(obj, &["overwrite_ops"]) {
            self.overwrite_ops = self.overwrite_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["delete_ops"]) {
            self.delete_ops = self.delete_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["extension_mutated_ops"]) {
            self.extension_mutated_ops = self.extension_mutated_ops.max(v);
        }
        if let Some(flag) = obj.get("ransom_note_detected").and_then(|v| v.as_bool()) {
            self.ransom_note_detected |= flag;
        }
        if obj.contains_key("burst_ops")
            && let Ok(payload) = RansomwareAlertPayload::deserialize(value)
        {
            self.definite_ransomware_signal |= payload.has_ransomware_signal();
        }
        self.definite_ransomware_signal |= self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0));

        self.merge_disk_and_mem_ratios(obj);
        let node_latency = self.merge_nodes_array(obj.get("nodes").or_else(|| obj.get("agents")));
        self.merge_scrub_array(obj.get("scrub"));
        latency.is_some() || node_latency
    }

    fn merge_disk_and_mem_ratios(&mut self, obj: &serde_json::Map<String, serde_json::Value>) {
        if let (Some(used), Some(cap)) = (
            read_u64(obj, &["committed_bytes", "disk_used_bytes"]),
            read_u64(obj, &["capacity_bytes", "disk_capacity_bytes"]),
        ) {
            let pct = bounded_percent(used, u128::from(cap));
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(pct);
        }
        if let (Some(used), Some(budget)) = (
            read_u64(obj, &["mem_used_bytes"]),
            read_u64(obj, &["mem_budget_bytes"]),
        ) {
            let pct = bounded_percent(used, u128::from(budget));
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(pct);
        }
    }

    fn merge_nodes_array(&mut self, maybe_arr: Option<&serde_json::Value>) -> bool {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return false;
        };
        let mut has_latency = false;
        let mut degraded = 0u32;
        let mut offline = 0u32;
        for entry in arr {
            let Some(node) = entry.as_object() else {
                continue;
            };
            self.merge_disk_and_mem_ratios(node);
            if let Some(v) = read_u64(node, &["p99_latency_ms", "nvme_p99_ms"]) {
                has_latency = true;
                self.p99_latency_ms = self.p99_latency_ms.max(v);
            }
            if let Some(v) = read_u64(node, &["credit_stalls", "stalls"]) {
                self.credit_stalls = self.credit_stalls.max(v);
            }
            if let Some(state) = node
                .get("state")
                .or_else(|| node.get("node_state"))
                .and_then(|v| v.as_str())
            {
                let norm = state.trim().to_ascii_lowercase();
                if matches!(norm.as_str(), "degraded" | "suspect") {
                    degraded = degraded.saturating_add(1);
                } else if matches!(norm.as_str(), "offline" | "down" | "dead") {
                    offline = offline.saturating_add(1);
                }
            }
        }
        self.degraded_nodes = self.degraded_nodes.max(degraded);
        self.offline_nodes = self.offline_nodes.max(offline);
        has_latency
    }

    fn merge_scrub_array(&mut self, maybe_arr: Option<&serde_json::Value>) {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return;
        };
        for entry in arr {
            let Some(item) = entry.as_object() else {
                continue;
            };
            if let Some(v) = read_u32(item, &["scrub_lag_pct", "scrub_behind_pct"]) {
                self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
            }
            let healthy = read_u64(item, &["stripes_healthy"]).unwrap_or(0);
            let degraded = read_u64(item, &["stripes_degraded"]).unwrap_or(0);
            if degraded > 0 {
                let total = u128::from(healthy) + u128::from(degraded);
                let pct = bounded_percent(degraded, total).max(1);
                self.scrub_lag_pct = self.scrub_lag_pct.max(pct);
            }
        }
    }
}

// A zero denominator contributes no pressure to the running maximum.
fn bounded_percent(used: u64, total: u128) -> u32 {
    (u128::from(used) * 100)
        .checked_div(total)
        .map_or(0, |pct| pct.min(100) as u32)
}

fn normalize_kind(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn read_str(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn read_u64(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(f) = v.as_f64()
                && f.is_finite()
                && f >= 0.0
            {
                return Some(f.round().min(u64::MAX as f64) as u64);
            }
        }
    }
    None
}

fn read_u32(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u32> {
    read_u64(obj, keys).map(|n| u32::try_from(n).unwrap_or(u32::MAX))
}

fn parse_latency_hint_ms(summary: &str) -> Option<u64> {
    // Only a label immediately followed by a duration (e.g. "p99 > 200ms")
    // can supply latency. Any intervening word cancels the pending label.
    let mut labeled = false;
    for token in summary.split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '>' | '<')) {
        if token.is_empty() {
            continue;
        }
        if labeled {
            let value = token.trim_end_matches([',', '.', ';', ')', ']']);
            if let Some((digits, unit)) = value.split_at_checked(value.len().saturating_sub(2))
                && unit.eq_ignore_ascii_case("ms")
                && digits.bytes().all(|b| b.is_ascii_digit())
                && let Ok(ms) = digits.parse::<u64>()
            {
                return Some(ms);
            }
        }
        let label = token.trim_start_matches(['(', '[']);
        labeled = label.eq_ignore_ascii_case("p99") || label.eq_ignore_ascii_case("latency");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::playbooks::{EvidenceItem, PlaybookKind};
    use serde_json::json;

    fn mk_alert(subject: &str, event_type: &str, details: serde_json::Value) -> AlertEvent {
        AlertEvent {
            event_id: "evt".into(),
            cluster: "prod".into(),
            zone: "az-a".into(),
            subject: subject.into(),
            event_type: event_type.into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "s".into(),
            details,
        }
    }

    #[test]
    fn pressure_percentages_preserve_large_counters_and_bounds() {
        for (used, capacity, expected) in [
            (u64::MAX, u64::MAX, 100),
            (u64::MAX - 1, u64::MAX, 99),
            (u64::MAX, 1, 100),
            (u64::MAX, 0, 0),
            (1, 3, 33),
        ] {
            let mut features = ClusterFeatureVector::default();
            features.merge_json(&json!({
                "committed_bytes": used, "capacity_bytes": capacity,
                "nodes": [{"mem_used_bytes": used, "mem_budget_bytes": capacity}]
            }));
            assert_eq!(features.max_disk_pressure_pct, expected);
            assert_eq!(features.max_mem_pressure_pct, expected);
        }
    }

    #[test]
    fn scrub_lag_widens_the_stripe_total_and_keeps_nonzero_lag_visible() {
        for (healthy, degraded, expected) in [
            (u64::MAX, u64::MAX, 50),
            (0, u64::MAX, 100),
            (u64::MAX, 1, 1),
            (0, 0, 0),
        ] {
            let mut features = ClusterFeatureVector::default();
            features.merge_json(&json!({"scrub": [{
                "stripes_healthy": healthy, "stripes_degraded": degraded
            }]}));
            assert_eq!(features.scrub_lag_pct, expected);
        }
    }

    #[test]
    fn latency_regression_is_strictly_above_one_and_a_half_times_baseline() {
        let baseline = u64::MAX / 3 * 2 - 2;
        for (before, after, passes) in [
            (u64::MAX, u64::MAX, true),
            (baseline, u64::MAX - 3, true),
            (baseline, u64::MAX - 2, false),
            (3, 4, true),
            (3, 5, false),
            (0, u64::MAX, true),
        ] {
            let pre = ClusterFeatureVector {
                p99_latency_ms: before,
                ..Default::default()
            };
            let check = crate::decision::verify_post_action_snapshot(
                &pre,
                &json!({}),
                &json!({"p99_latency_ms": after}),
            );
            assert_eq!(
                check.passed, passes,
                "{before} -> {after}: {}",
                check.reason
            );
        }
    }

    #[test]
    fn latency_requires_an_adjacent_metric_label() {
        for (summary, expected) in [
            ("retry 5ms p99 180ms", 180),
            ("retry 350ms latency 5ms", 5),
            ("nvme0 P99 > 200ms", 200),
            ("(Latency: 100MS), retry 2ms", 100),
            ("p99=99ms", 99),
            ("p99 unavailable retry 240ms", 0),
            ("retry 240ms p99", 0),
            ("p999 240ms nonlatency 120ms", 0),
            ("p99 -180ms latency 1.2ms", 0),
            ("p99 18446744073709551616ms retry 200ms", 0),
            ("p99 3s latency:180ms", 180),
        ] {
            let mut alert = mk_alert("node", "sample", json!({}));
            alert.summary = summary.into();
            let features = ClusterFeatureVector::extract(&alert, None, None);
            assert_eq!(features.p99_latency_ms, expected, "{summary}");
        }
    }

    #[test]
    fn numeric_latency_precedes_summary_even_when_zero() {
        let mut alert = mk_alert("node", "sample", json!({"p99_ms": 42}));
        alert.summary = "retry 5ms p99 180ms".into();
        assert_eq!(
            ClusterFeatureVector::extract(&alert, None, None).p99_latency_ms,
            42
        );
        alert.details = json!({});
        for snapshot in [
            json!({"latency_p99_ms": 0}),
            json!({"nodes":[{"nvme_p99_ms": 0}]}),
        ] {
            assert_eq!(
                ClusterFeatureVector::extract(&alert, None, Some(&snapshot)).p99_latency_ms,
                0
            );
        }
    }

    #[test]
    fn burst_features_survive_unrelated_node_telemetry() {
        let mut value = json!({
            "principal_id": "user:test", "bucket": "docs", "burst_ops": 32,
            "burst_bytes": 1048576, "observed_ratio_pct": 99, "window_secs": 30,
            "pre_infection_generation": 42, "sample_keys": ["report"],
            "detected_at_ms": 1700000000000u64, "delete_ops": 1, "extension_mutated_ops": 1
        });
        let mut expected = ClusterFeatureVector::default();
        expected.merge_json(&value);
        assert!(expected.definite_ransomware_signal);
        assert_eq!((expected.burst_ops, expected.delete_ops), (32, 1));

        // Extra keys invalidate the strict payload but must preserve field-wise extraction.
        value["nodes"] = serde_json::Value::Array(vec![
            json!({"state": "offline", "metrics": {"samples": [1, 2, 3]}});
            256
        ]);
        let mut actual = ClusterFeatureVector::default();
        actual.merge_json(&value);
        expected.offline_nodes = 256;
        assert_eq!(actual, expected);
    }

    #[test]
    fn partial_burst_merges_valid_fields_without_inventing_a_signal() {
        let mut features = ClusterFeatureVector::default();
        features.merge_json(&json!({
            "burst_ops": u64::MAX, "delete_ops": 1, "extension_mutated_ops": "invalid",
            "ransom_note_detected": "true"
        }));
        assert_eq!(features.burst_ops, u32::MAX);
        assert!(!features.definite_ransomware_signal);

        features.merge_json(&json!({"burst_ops": null, "extension_mutated_ops": 1}));
        assert_eq!(features.burst_ops, u32::MAX);
        assert!(features.definite_ransomware_signal);
    }

    #[test]
    fn extracts_cluster_and_ransomware_features() {
        let alert = mk_alert(
            "node-03",
            "io.gamja.disk.io_slow",
            json!({"credit_stalls": 7, "scrub_lag_pct": 30}),
        );
        let ev = EvidenceBundle {
            playbook: PlaybookKind::DiskIoSlow,
            items: vec![EvidenceItem {
                tool: "get_node_metrics".into(),
                summary: json!({"nodes":[{"node_id":"node-03","state":"degraded","committed_bytes":850,"capacity_bytes":1000,"mem_used_bytes":600,"mem_budget_bytes":1000,"p99_latency_ms":310}]}).to_string(),
            }],
            truncated: false, zero_data_payload_reads: true,
        };
        let fv = ClusterFeatureVector::extract(
            &alert,
            Some(&ev),
            Some(&json!({"offline_nodes": 1, "sub_quorum_groups": 2})),
        );
        assert_eq!(
            (
                fv.degraded_nodes,
                fv.offline_nodes,
                fv.max_disk_pressure_pct,
                fv.max_mem_pressure_pct
            ),
            (1, 1, 85, 60)
        );
        assert_eq!(
            (
                fv.p99_latency_ms,
                fv.credit_stalls,
                fv.sub_quorum_groups,
                fv.scrub_lag_pct
            ),
            (310, 7, 2, 30)
        );
        assert_eq!(
            (fv.subject.as_str(), fv.severity, fv.kind.as_str()),
            ("node-03", EventSeverity::Critical, "io.gamja.disk.io_slow")
        );

        let rw = contracts::security_shield::RANSOMWARE_EVENT;
        let leg = ClusterFeatureVector::extract(
            &mk_alert(
                "user:b",
                rw,
                json!({"principal_id":"user:b","bucket":"b","burst_ops":32,"burst_bytes":1048576,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":10,"sample_keys":["a"],"detected_at_ms":1700000000000u64}),
            ),
            None,
            None,
        );
        assert!(
            !leg.definite_ransomware_signal
                && leg.overwrite_ops == 0
                && leg.delete_ops == 0
                && !leg.ransom_note_detected
        );
        let def = ClusterFeatureVector::extract(
            &mk_alert(
                "user:m",
                rw,
                json!({"principal_id":"user:m","bucket":"f","burst_ops":32,"burst_bytes":1048576,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":42,"sample_keys":["a"],"detected_at_ms":1700000000000u64,"overwrite_ops":12,"delete_ops":0,"extension_mutated_ops":12,"ransom_note_detected":false}),
            ),
            None,
            None,
        );
        assert!(
            def.definite_ransomware_signal
                && def.overwrite_ops == 12
                && def.extension_mutated_ops == 12
        );
    }
}
