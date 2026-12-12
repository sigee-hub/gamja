//! Per-evaluation placement evidence. Never retain the cluster map in history or dossiers.
use super::{ClusterFeatureVector, read_u32};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Default)]
pub(in crate::decision) struct Placement {
    groups: BTreeMap<String, Group>,
    requested: Option<String>,
    target: Option<String>,
    has_groups: bool,
    invalid: bool,
}

#[derive(Default)]
struct Group {
    affected: bool,
    healthy: bool,
    flat_alert: bool,
    standby: Option<String>,
    leader: Option<String>,
    members: Option<Vec<String>>,
    conflict: bool,
}

const REPLICA_KEYS: [&str; 2] = ["standby_replica_id", "target_replica_id"];

type Object = Map<String, Value>;

fn merge_id(slot: &mut Option<String>, value: &Value) -> bool {
    let Some(id) = value.as_str().map(str::trim).filter(|id| !id.is_empty()) else {
        return false;
    };
    match slot {
        Some(previous) => previous == id,
        None => {
            *slot = Some(id.to_owned());
            true
        }
    }
}

impl Placement {
    pub(super) fn observe(&mut self, obj: &Object, features: &mut ClusterFeatureVector) {
        let mut count = None;
        for key in [
            "sub_quorum_groups",
            "degraded_groups",
            "sub_quorum_fail_closed_count",
        ] {
            if !obj.contains_key(key) {
                continue;
            }
            let Some(value) = read_u32(obj, &[key]) else {
                self.invalid = true;
                continue;
            };
            self.invalid |= value == 0 || count.is_some_and(|prior| prior != value);
            // Preserve the strongest signal for rule matching even on disagreement.
            count = Some(value.max(count.unwrap_or_default()));
        }
        // Root hints constrain selection but cannot supply a group's missing standby.
        for key in REPLICA_KEYS {
            if let Some(value) = obj.get(key) {
                self.invalid |= !merge_id(&mut self.target, value);
            }
        }
        for key in ["replica_groups", "matching_groups"] {
            let Some(value) = obj.get(key) else { continue };
            self.has_groups = true;
            let Some(groups) = value.as_array() else {
                self.invalid = true;
                continue;
            };
            for entry in groups {
                if let Some(group) = entry.as_object() {
                    self.record(group, false, false);
                } else {
                    self.invalid = true;
                }
            }
        }
        // A flat, single-group alert can carry its own health and standby together.
        self.record(obj, true, !self.invalid && count == Some(1));
        let affected = self.affected_ids().count();
        features.sub_quorum_groups = features
            .sub_quorum_groups
            .max(count.unwrap_or_default())
            .max(u32::try_from(affected).unwrap_or(u32::MAX));
    }

    fn record(&mut self, obj: &Object, root: bool, single: bool) {
        let mut id = None;
        for key in ["group_id", "replica_group_id"] {
            if let Some(value) = obj.get(key) {
                self.invalid |= !merge_id(&mut id, value);
            }
        }
        let Some(id) = id else {
            self.invalid |= !root || obj.contains_key("sub_quorum_fail_closed");
            return;
        };
        if root {
            self.invalid |= self.requested.as_ref().is_some_and(|prev| prev != &id);
            self.requested = Some(id.clone());
        }
        let group = self.groups.entry(id).or_default();
        match obj.get("sub_quorum_fail_closed") {
            Some(Value::Bool(true)) => group.affected = true,
            Some(Value::Bool(false)) => group.healthy = true,
            None if root => {
                group.flat_alert |= single && REPLICA_KEYS.iter().any(|key| obj.contains_key(*key))
            }
            _ => group.conflict = true,
        }
        for key in REPLICA_KEYS {
            if let Some(value) = obj.get(key) {
                group.conflict |= !merge_id(&mut group.standby, value);
            }
        }
        if let Some(leader) = obj.get("leader_replica") {
            group.conflict |= !merge_id(&mut group.leader, leader);
        }
        if let Some(members) = obj.get("members") {
            let Some(mut ids) = members.as_array().and_then(|items| {
                items
                    .iter()
                    .map(|id| id.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            }) else {
                group.conflict = true;
                return;
            };
            ids.sort_unstable();
            group.conflict |= ids.iter().any(|id| id.trim().is_empty())
                || ids.windows(2).any(|pair| pair[0] == pair[1]);
            group.conflict |= group.members.as_ref().is_some_and(|prior| prior != &ids);
            group.members = Some(ids);
        }
    }

    // Aggregate counts cannot identify a group when per-group health is available.
    fn affected_ids(&self) -> impl Iterator<Item = &str> {
        self.groups
            .iter()
            .filter(|(_, g)| g.affected || (!self.has_groups && g.flat_alert))
            .map(|(id, _)| id.as_str())
    }

    /// Only an explicit matching group can disambiguate multiple affected groups.
    pub(super) fn selected(
        &self,
        count: u32,
        requested: Option<&str>,
        target: Option<&str>,
    ) -> Option<(&str, &str)> {
        let hint = self.requested.as_deref();
        if self.invalid || requested.zip(hint).is_some_and(|(a, b)| a != b) {
            return None;
        }
        let mut ids = self.affected_ids();
        let id = match requested.or(hint) {
            Some(id) => ids.find(|candidate| *candidate == id)?,
            None if count == 1 => ids.next()?,
            None => return None,
        };
        let group = self.groups.get(id)?;
        let standby = group.standby.as_deref()?;
        if group.healthy
            || group.conflict
            || matches!(id, "unspecified" | "cluster")
            || matches!(standby, "healthy-replica" | "standby-auto" | "unspecified")
            || target.is_some_and(|t| t != standby)
            || self.target.as_deref().is_some_and(|t| t != standby)
            || group.leader.as_deref() == Some(standby)
            || group.members.as_ref().is_some_and(|members| {
                !members.iter().any(|m| m == standby)
                    || group
                        .leader
                        .as_ref()
                        .is_some_and(|leader| !members.contains(leader))
            })
        {
            return None;
        }
        Some((id, standby))
    }

    pub(in crate::decision) fn resolve(
        &self,
        count: u32,
        requested: Option<&str>,
        target: Option<&str>,
    ) -> Result<(String, String), String> {
        self.selected(count, requested, target)
            .map(|(id, standby)| (id.to_owned(), standby.to_owned()))
            .ok_or_else(|| {
                // BTreeMap order makes the advisory independent of wire order.
                let affected = self.affected_ids().collect::<Vec<_>>().join(", ");
                if affected.is_empty() {
                    "Verify group health and standby placement before failover".to_owned()
                } else {
                    format!("Verify failover placement for affected groups [{affected}] before proceeding")
                }
            })
    }
}
