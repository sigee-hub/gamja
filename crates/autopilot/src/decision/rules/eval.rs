//! Rule predicate evaluation, rule matching, and action template materialization.

use super::catalog::{DecisionRule, RuleSet, Tier2Template};
use crate::{
    decision::features::ClusterFeatureVector,
    policy::{
        MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS, Tier1Action,
        Tier2Action,
    },
};
use contracts::events::EventSeverity;
use serde::{Deserialize, Serialize};

/// Numeric feature metrics inspectable by [`RuleCondition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureMetric {
    DegradedNodes,
    OfflineNodes,
    MaxDiskPressurePct,
    MaxMemPressurePct,
    P99LatencyMs,
    CreditStalls,
    SubQuorumGroups,
    ScrubLagPct,
    ObservedRatioPct,
    BurstOps,
    DefiniteRansomwareSignal,
}

impl FeatureMetric {
    pub fn value(self, features: &ClusterFeatureVector) -> u64 {
        match self {
            Self::DegradedNodes => u64::from(features.degraded_nodes),
            Self::OfflineNodes => u64::from(features.offline_nodes),
            Self::MaxDiskPressurePct => u64::from(features.max_disk_pressure_pct),
            Self::MaxMemPressurePct => u64::from(features.max_mem_pressure_pct),
            Self::P99LatencyMs => features.p99_latency_ms,
            Self::CreditStalls => features.credit_stalls,
            Self::SubQuorumGroups => u64::from(features.sub_quorum_groups),
            Self::ScrubLagPct => u64::from(features.scrub_lag_pct),
            Self::ObservedRatioPct => u64::from(features.observed_ratio_pct),
            Self::BurstOps => u64::from(features.burst_ops),
            Self::DefiniteRansomwareSignal => u64::from(features.definite_ransomware_signal),
        }
    }
}

/// Comparison operators for numeric thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    #[serde(alias = ">=")]
    Gte,
    #[serde(alias = ">")]
    Gt,
    #[serde(alias = "<=")]
    Lte,
    #[serde(alias = "<")]
    Lt,
    #[serde(alias = "==")]
    Eq,
}

impl CompareOp {
    pub const fn eval(self, lhs: u64, rhs: u64) -> bool {
        match self {
            Self::Gte => lhs >= rhs,
            Self::Gt => lhs > rhs,
            Self::Lte => lhs <= rhs,
            Self::Lt => lhs < rhs,
            Self::Eq => lhs == rhs,
        }
    }
}

/// Composable deterministic predicate evaluated against a [`ClusterFeatureVector`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RuleCondition {
    KindContains {
        value: String,
    },
    MinSeverity {
        severity: EventSeverity,
    },
    MetricThreshold {
        metric: FeatureMetric,
        cmp: CompareOp,
        value: u64,
    },
    All {
        conditions: Vec<RuleCondition>,
    },
    Any {
        conditions: Vec<RuleCondition>,
    },
}

impl RuleCondition {
    pub fn matches(&self, features: &ClusterFeatureVector) -> bool {
        match self {
            Self::KindContains { value } => {
                let needle = value.trim().as_bytes();
                !needle.is_empty()
                    && features
                        .kind
                        .as_bytes()
                        .windows(needle.len())
                        .any(|window| window.eq_ignore_ascii_case(needle))
            }
            Self::MinSeverity { severity } => features.severity >= *severity,
            Self::MetricThreshold { metric, cmp, value } => {
                cmp.eval(metric.value(features), *value)
            }
            Self::All { conditions } => conditions.iter().all(|c| c.matches(features)),
            Self::Any { conditions } => conditions.iter().any(|c| c.matches(features)),
        }
    }

    pub(super) fn validate(&self) -> Result<(), String> {
        match self {
            Self::KindContains { value } => {
                if value.trim().is_empty() {
                    return Err("KindContains value must not be empty".to_owned());
                }
            }
            Self::MinSeverity { .. } | Self::MetricThreshold { .. } => {}
            Self::All { conditions } | Self::Any { conditions } => {
                if conditions.is_empty() {
                    return Err("composite rule condition must not be empty".to_owned());
                }
                for cond in conditions {
                    cond.validate()?;
                }
            }
        }
        Ok(())
    }
}

impl Tier1Action<Option<String>> {
    pub fn materialize(&self, features: &ClusterFeatureVector, incident_id: &str) -> Tier1Action {
        let subject = fallback_non_empty(&features.subject, "cluster");
        match self {
            Self::AdjustScrubIops {
                node_id,
                iops_limit,
            } => Tier1Action::AdjustScrubIops {
                node_id: pick_non_empty(node_id.as_deref(), subject),
                iops_limit: (*iops_limit).clamp(MIN_SCRUB_IOPS, MAX_SCRUB_IOPS),
            },
            Self::SetRebalanceThrottle { target, mbps } => Tier1Action::SetRebalanceThrottle {
                target: pick_non_empty(target.as_deref(), subject),
                mbps: (*mbps).clamp(MIN_REBALANCE_MBPS, MAX_REBALANCE_MBPS),
            },
            Self::PromoteHealthyStandby {
                group_id,
                standby_replica_id,
            } => Tier1Action::PromoteHealthyStandby {
                group_id: group_id
                    .as_deref()
                    .or(features.group_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                standby_replica_id: standby_replica_id
                    .as_deref()
                    .or(features.standby_replica_id.as_deref())
                    .unwrap_or("standby-auto")
                    .to_owned(),
            },
            Self::AcknowledgeResolvedAlert {
                incident_id: tpl_incident_id,
                reason,
            } => Tier1Action::AcknowledgeResolvedAlert {
                incident_id: pick_non_empty(tpl_incident_id.as_deref(), incident_id),
                reason: reason.clone(),
            },
            Self::SealWormSnapshot {
                scope,
                snapshot_id,
                base_generation,
                retain_secs,
                principal_id,
                reason,
            } => Tier1Action::SealWormSnapshot {
                scope: scope
                    .as_deref()
                    .or(features.bucket.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                snapshot_id: snapshot_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("worm-snap-{incident_id}")),
                base_generation: if *base_generation == 0 {
                    features.pre_infection_generation
                } else {
                    *base_generation
                },
                retain_secs: (*retain_secs)
                    .clamp(1, contracts::security_shield::MAX_WORM_RETAIN_SECS),
                principal_id: principal_id
                    .as_deref()
                    .or(features.principal_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::QuarantinePrincipal {
                principal_id,
                incident_id: tpl_incident_id,
                worm_lock_id,
                reason,
            } => Tier1Action::QuarantinePrincipal {
                principal_id: principal_id
                    .as_deref()
                    .or(features.principal_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                incident_id: pick_non_empty(tpl_incident_id.as_deref(), incident_id),
                worm_lock_id: worm_lock_id
                    .clone()
                    .or_else(|| Some(format!("worm-{incident_id}"))),
                reason: reason.clone(),
            },
        }
    }
}

impl Tier2Template {
    pub fn materialize(&self, features: &ClusterFeatureVector) -> Tier2Action {
        let subject = fallback_non_empty(&features.subject, "unspecified");
        match self {
            Self::DecommissionNode { node_id, reason } => Tier2Action::DecommissionNode {
                node_id: pick_non_empty(node_id.as_deref(), subject),
                reason: reason.clone(),
            },
            Self::ForceFailover {
                group_id,
                target_replica_id,
                reason,
            } => Tier2Action::ForceFailover {
                group_id: group_id
                    .as_deref()
                    .or(features.group_id.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                target_replica_id: target_replica_id
                    .as_deref()
                    .or(features.standby_replica_id.as_deref())
                    .unwrap_or("healthy-replica")
                    .to_owned(),
                reason: reason.clone(),
            },
            Self::DrainRack { rack_id, reason } => Tier2Action::DrainRack {
                rack_id: pick_non_empty(rack_id.as_deref(), subject),
                reason: reason.clone(),
            },
            Self::ChangeErasurePolicy {
                target,
                policy,
                reason,
            } => Tier2Action::ChangeErasurePolicy {
                target: pick_non_empty(target.as_deref(), subject),
                policy: policy.clone(),
                reason: reason.clone(),
            },
            Self::DeleteBucketOrVolume { target, reason } => Tier2Action::DeleteBucketOrVolume {
                target: pick_non_empty(target.as_deref(), subject),
                reason: reason.clone(),
            },
            Self::UpgradeCommit {
                target_version,
                reason,
            } => Tier2Action::UpgradeCommit {
                target_version: target_version.clone(),
                reason: reason.clone(),
            },
            Self::RestoreWormSnapshot {
                lock_id,
                target_scope,
                reason,
            } => Tier2Action::RestoreWormSnapshot {
                lock_id: pick_non_empty(lock_id.as_deref(), "worm-latest"),
                target_scope: target_scope
                    .as_deref()
                    .or(features.bucket.as_deref())
                    .unwrap_or(subject)
                    .to_owned(),
                target_generation: features.pre_infection_generation,
                reason: reason.clone(),
            },
        }
    }
}

impl DecisionRule {
    pub fn matches(&self, features: &ClusterFeatureVector) -> bool {
        self.condition.matches(features)
    }
}

impl crate::decision::engine::ValidatedRules {
    /// Select the highest-priority rule matching `features`.
    pub fn match_rule(&self, features: &ClusterFeatureVector) -> Option<&DecisionRule> {
        let RuleSet { rules, .. } = self.as_set();
        rules.iter().find(|r| r.matches(features))
    }
}

fn pick_non_empty(candidate: Option<&str>, fallback: &str) -> String {
    candidate
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn fallback_non_empty<'a>(val: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_contains_reuses_trimmed_ascii_case_insensitive_term() {
        let condition = RuleCondition::KindContains {
            value: "\u{2003}DiSk FuLL\t".into(),
        };
        for (kind, expected) in [
            ("disk full", true),
            ("node.disk full.alert", true),
            ("disk  full", false),
            ("disk", false),
            ("", false),
            ("alert.disk full", true),
        ] {
            let features = ClusterFeatureVector {
                kind: kind.into(),
                ..Default::default()
            };
            assert_eq!(condition.matches(&features), expected, "{kind:?}");
        }
    }

    #[test]
    fn kind_contains_rejects_blank_terms_and_only_folds_ascii() {
        let features = ClusterFeatureVector {
            kind: "café.disk".into(),
            ..Default::default()
        };
        for (value, expected) in [("", false), (" \t\n", false), ("é.D", true), ("É.D", false)] {
            let condition = RuleCondition::KindContains {
                value: value.into(),
            };
            assert_eq!(condition.validate().is_ok(), !value.trim().is_empty());
            assert_eq!(condition.matches(&features), expected, "{value:?}");
        }
    }
}
