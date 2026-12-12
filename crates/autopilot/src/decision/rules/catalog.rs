//! Declarative decision rule catalog, bounds clamping, JSON loading, and validation.

use super::eval::RuleCondition;
use crate::policy::{ActionTier, Tier1Action};
use contracts::serde_defaults::default_true;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

mod tier1_template_serde {
    use crate::policy::{Tier1Action, normalize_name};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
    use serde_json::{Map, Value};

    fn snake_to_pascal(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for part in s.split('_').filter(|part| !part.is_empty()) {
            let mut chars = part.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                for ch in chars {
                    out.push(ch.to_ascii_lowercase());
                }
            }
        }
        out
    }

    fn to_tagged_map(action: &Tier1Action<Option<String>>) -> Result<Map<String, Value>, String> {
        let Value::Object(outer) = serde_json::to_value(action).map_err(|e| e.to_string())? else {
            return Err("expected JSON object for Tier1Action".to_owned());
        };
        let Some((variant, Value::Object(fields))) = outer.into_iter().next() else {
            return Err("expected single externally-tagged variant object".to_owned());
        };
        let mut tagged = Map::with_capacity(fields.len() + 1);
        tagged.insert("kind".to_owned(), Value::String(normalize_name(&variant)));
        for (k, v) in fields {
            if !v.is_null() {
                tagged.insert(k, v);
            }
        }
        Ok(tagged)
    }

    fn from_tagged_map(mut map: Map<String, Value>) -> Result<Tier1Action<Option<String>>, String> {
        let kind = map
            .remove("kind")
            .and_then(|v| match v {
                Value::String(s) => Some(s),
                _ => None,
            })
            .ok_or_else(|| "missing string field `kind` in Tier-1 rule action".to_owned())?;
        let mut wrapped = Map::with_capacity(1);
        wrapped.insert(snake_to_pascal(&kind), Value::Object(map));
        serde_json::from_value(Value::Object(wrapped)).map_err(|e| e.to_string())
    }

    pub fn serialize<S>(
        action: &Tier1Action<Option<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        to_tagged_map(action)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Tier1Action<Option<String>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        from_tagged_map(map).map_err(D::Error::custom)
    }

    pub mod option {
        use super::*;

        pub fn serialize<S>(
            action: &Option<Tier1Action<Option<String>>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            match action {
                Some(inner) => super::serialize(inner, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D>(
            deserializer: D,
        ) -> Result<Option<Tier1Action<Option<String>>>, D::Error>
        where
            D: Deserializer<'de>,
        {
            let opt = Option::<Map<String, Value>>::deserialize(deserializer)?;
            opt.map(from_tagged_map)
                .transpose()
                .map_err(D::Error::custom)
        }
    }

    pub mod vec {
        use super::*;

        pub fn serialize<S>(
            actions: &[Tier1Action<Option<String>>],
            serializer: S,
        ) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let items = actions
                .iter()
                .map(to_tagged_map)
                .collect::<Result<Vec<_>, _>>()
                .map_err(serde::ser::Error::custom)?;
            items.serialize(serializer)
        }

        pub fn deserialize<'de, D>(
            deserializer: D,
        ) -> Result<Vec<Tier1Action<Option<String>>>, D::Error>
        where
            D: Deserializer<'de>,
        {
            let maps = Vec::<Map<String, Value>>::deserialize(deserializer)?;
            maps.into_iter()
                .map(from_tagged_map)
                .collect::<Result<Vec<_>, _>>()
                .map_err(D::Error::custom)
        }
    }
}

/// Template for Tier-2 high-impact actions requiring human approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Tier2Template {
    DecommissionNode {
        #[serde(default)]
        node_id: Option<String>,
        reason: String,
    },
    ForceFailover {
        #[serde(default)]
        group_id: Option<String>,
        #[serde(default)]
        target_replica_id: Option<String>,
        reason: String,
    },
    DrainRack {
        #[serde(default)]
        rack_id: Option<String>,
        reason: String,
    },
    ChangeErasurePolicy {
        #[serde(default)]
        target: Option<String>,
        policy: String,
        reason: String,
    },
    DeleteBucketOrVolume {
        #[serde(default)]
        target: Option<String>,
        reason: String,
    },
    UpgradeCommit {
        target_version: String,
        reason: String,
    },
    RestoreWormSnapshot {
        #[serde(default)]
        lock_id: Option<String>,
        #[serde(default)]
        target_scope: Option<String>,
        reason: String,
    },
}

/// Action specification attached to a [`DecisionRule`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum RuleActionSpec {
    Tier1 {
        #[serde(with = "tier1_template_serde")]
        action: Tier1Action<Option<String>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "tier1_template_serde::option"
        )]
        rollback_action: Option<Tier1Action<Option<String>>>,
        #[serde(default = "default_true")]
        verify_after_exec: bool,
    },
    Tier2 {
        action: Tier2Template,
    },
    Tier1AndTier2 {
        #[serde(with = "tier1_template_serde::vec")]
        tier1_actions: Vec<Tier1Action<Option<String>>>,
        tier2_action: Tier2Template,
        #[serde(default = "default_true")]
        verify_after_exec: bool,
    },
    Advisory {
        recommendation: String,
    },
}

impl RuleActionSpec {
    pub const fn action_tier(&self) -> ActionTier {
        match self {
            Self::Tier1 { .. } => ActionTier::Tier1SafeAutonomous,
            Self::Tier2 { .. } | Self::Tier1AndTier2 { .. } => {
                ActionTier::Tier2HumanApprovalRequired
            }
            Self::Advisory { .. } => ActionTier::Tier0ReadOnly,
        }
    }

    fn clamp_and_validate(&mut self) -> Result<(), String> {
        match self {
            Self::Tier1 {
                action,
                rollback_action,
                ..
            } => {
                action.clamp_bounds();
                if let Some(rb) = rollback_action {
                    rb.clamp_bounds();
                }
            }
            Self::Tier2 { .. } => {}
            Self::Tier1AndTier2 { tier1_actions, .. } => {
                if tier1_actions.is_empty() {
                    return Err("Tier1AndTier2 requires at least one Tier-1 action".to_owned());
                }
                for act in tier1_actions {
                    act.clamp_bounds();
                }
            }
            Self::Advisory { recommendation } => {
                if recommendation.trim().is_empty() {
                    return Err("Advisory recommendation must not be empty".to_owned());
                }
            }
        }
        Ok(())
    }
}

/// One deterministic storage decision rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRule {
    pub rule_id: String,
    pub title: String,
    pub root_cause: String,
    pub priority: u32,
    pub confidence_pct: u8,
    pub condition: RuleCondition,
    pub action: RuleActionSpec,
    #[serde(default)]
    pub rollback_hint: String,
}

impl DecisionRule {
    fn validate_and_clamp(&mut self) -> Result<(), String> {
        if self.rule_id.trim().is_empty() {
            return Err("DecisionRule rule_id must not be empty".to_owned());
        }
        if self.title.trim().is_empty() {
            return Err(format!(
                "DecisionRule '{}' title must not be empty",
                self.rule_id
            ));
        }
        if self.confidence_pct == 0 || self.confidence_pct > 100 {
            return Err(format!(
                "DecisionRule '{}' confidence_pct must be in 1..=100",
                self.rule_id
            ));
        }
        self.condition.validate()?;
        self.action.clamp_and_validate()?;
        Ok(())
    }
}

/// Editable input. Only an engine with validated rules can select a match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleSet {
    pub version: u32,
    pub rules: Vec<DecisionRule>,
}

impl<'de> Deserialize<'de> for RuleSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "RuleSet")]
        struct Input {
            version: u32,
            rules: Vec<DecisionRule>,
        }

        let Input { version, rules } = Input::deserialize(deserializer)?;
        Self { version, rules }
            .validate_and_clamp()
            .map_err(serde::de::Error::custom)
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::default_builtin()
    }
}

impl RuleSet {
    /// Built-in storage operational rules for scrub/GC lag, rebalance throttling,
    /// node degradation/sub-quorum failover, and tail-latency diagnostics.
    pub fn default_builtin() -> Self {
        Self {
            version: 1,
            rules: crate::decision::builtin::builtin_rules(),
        }
        .validate_and_clamp()
        .unwrap_or_else(|error| panic!("invalid built-in decision rules: {error}"))
    }

    /// Parse, validate, and clamp bounds on a JSON [`RuleSet`].
    pub fn from_json_str(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| format!("invalid decision rules JSON: {e}"))
    }

    /// Consume the candidate so a failed validation cannot publish partial changes.
    pub fn validate_and_clamp(mut self) -> Result<Self, String> {
        if self.version == 0 {
            return Err("RuleSet version must be >= 1".to_owned());
        }
        let mut seen_ids = HashSet::with_capacity(self.rules.len());
        for rule in &mut self.rules {
            rule.validate_and_clamp()?;
            if !seen_ids.insert(rule.rule_id.as_str()) {
                return Err(format!("duplicate DecisionRule id '{}'", rule.rule_id));
            }
        }

        self.rules.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{MAX_REBALANCE_MBPS, MIN_SCRUB_IOPS};

    #[test]
    fn json_reload_clamps_bounds_and_sorts_priority() {
        let raw = serde_json::json!({
            "version": 1,
            "rules": [
                {
                    "rule_id": "low-pri-rebalance",
                    "title": "Throttle rebalance",
                    "root_cause": "high disk pressure",
                    "priority": 10,
                    "confidence_pct": 85,
                    "condition": { "op": "metric_threshold", "metric": "max_disk_pressure_pct", "cmp": "gte", "value": 80 },
                    "action": {
                        "tier": "tier1",
                        "action": { "kind": "set_rebalance_throttle", "mbps": 99999 },
                        "verify_after_exec": true
                    }
                },
                {
                    "rule_id": "high-pri-scrub",
                    "title": "Scrub clamp",
                    "root_cause": "scrub lag",
                    "priority": 90,
                    "confidence_pct": 95,
                    "condition": { "op": "metric_threshold", "metric": "scrub_lag_pct", "cmp": ">=", "value": 20 },
                    "action": {
                        "tier": "tier1",
                        "action": { "kind": "adjust_scrub_iops", "iops_limit": 1 },
                        "verify_after_exec": true
                    }
                }
            ]
        })
        .to_string();

        let rs = RuleSet::from_json_str(&raw).unwrap();
        assert_eq!(rs.rules[0].rule_id, "high-pri-scrub");
        assert_eq!(rs.rules[1].rule_id, "low-pri-rebalance");
        match &rs.rules[0].action {
            RuleActionSpec::Tier1 {
                action: Tier1Action::AdjustScrubIops { iops_limit, .. },
                ..
            } => assert_eq!(*iops_limit, MIN_SCRUB_IOPS),
            other => panic!("unexpected action: {other:?}"),
        }
        match &rs.rules[1].action {
            RuleActionSpec::Tier1 {
                action: Tier1Action::SetRebalanceThrottle { mbps, .. },
                ..
            } => assert_eq!(*mbps, MAX_REBALANCE_MBPS),
            other => panic!("unexpected action: {other:?}"),
        }
    }

    #[test]
    fn builtin_ruleset_round_trips_through_json() {
        let builtin = RuleSet::default_builtin();
        let json = serde_json::to_string(&builtin).unwrap();
        let decoded = RuleSet::from_json_str(&json).unwrap();
        assert_eq!(decoded, builtin);
    }

    #[test]
    fn all_tier1_template_kinds_round_trip_and_reject_unknown_kind() {
        let raw = serde_json::json!({
            "version": 1,
            "rules": [
                {
                    "rule_id": "r1",
                    "title": "promote",
                    "root_cause": "test",
                    "priority": 50,
                    "confidence_pct": 80,
                    "condition": { "op": "kind_contains", "value": "standby" },
                    "action": {
                        "tier": "tier1",
                        "action": { "kind": "promote_healthy_standby" },
                        "rollback_action": { "kind": "acknowledge_resolved_alert", "reason": "cleared" },
                        "verify_after_exec": false
                    }
                },
                {
                    "rule_id": "r2",
                    "title": "shield",
                    "root_cause": "test",
                    "priority": 60,
                    "confidence_pct": 90,
                    "condition": { "op": "kind_contains", "value": "ransomware" },
                    "action": {
                        "tier": "tier1_and_tier2",
                        "tier1_actions": [
                            { "kind": "seal_worm_snapshot", "reason": "freeze" },
                            { "kind": "quarantine_principal", "reason": "block" }
                        ],
                        "tier2_action": { "kind": "restore_worm_snapshot", "reason": "restore" }
                    }
                }
            ]
        })
        .to_string();

        let parsed = RuleSet::from_json_str(&raw).unwrap();
        let reencoded = serde_json::to_string(&parsed).unwrap();
        assert_eq!(RuleSet::from_json_str(&reencoded).unwrap(), parsed);

        let bad = raw.replace("promote_healthy_standby", "unknown_tier1_action");
        assert!(RuleSet::from_json_str(&bad).is_err());
    }
}
