//! Bounded `ShardedWeightedClockCache` caches for compiled IAM policies and `EffectiveSet`s.

use contracts::authz::{CompiledPolicy, EffectiveSet, PolicyKind, compile_policy};
use model::{Result, cache::ShardedWeightedClockCache};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const MIN_SUBCACHE_BYTES: usize = 4096;
pub(super) const MIN_EFFECTIVE_CACHE_BYTES: usize = 2 * MIN_SUBCACHE_BYTES;
// Allow for fixed cache-slot, key and hash-table metadata in addition to the
// retained value allocations accounted for by their owning contracts.
const CACHE_ENTRY_OVERHEAD_BYTES: usize = 512;

/// Cache key for pre-indexed [`EffectiveSet`] instances.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectiveCacheKey {
    pub principal_or_role_id: String,
    pub policy_epoch: u64,
    pub resource_epoch: u64,
    pub session_doc_digest: [u8; 32],
    pub resource_bucket: Option<String>,
}

/// Cached pre-indexed [`EffectiveSet`].
#[derive(Clone, Debug)]
pub struct CachedEffectiveSet {
    pub set: Arc<EffectiveSet>,
}

#[derive(Clone)]
pub(super) struct CachedAuthorization {
    pub set: Arc<EffectiveSet>,
    pub owner: Option<contracts::s3_events::S3EventOwner>,
}

/// Bounded byte-budgeted cache of compiled IAM policies and role [`EffectiveSet`]s.
pub struct EffectiveSetCache {
    effective: ShardedWeightedClockCache<EffectiveCacheKey, CachedAuthorization>,
    policies: ShardedWeightedClockCache<[u8; 32], Arc<CompiledPolicy>>,
}

impl EffectiveSetCache {
    pub fn new(max_bytes: usize) -> Self {
        // Validated configurations leave both caches at least MIN_SUBCACHE_BYTES;
        // even direct construction with smaller budgets must not inflate them.
        let policy_bytes = (max_bytes / 4).max(MIN_SUBCACHE_BYTES).min(max_bytes / 2);
        let eff_bytes = max_bytes - policy_bytes;
        Self {
            effective: ShardedWeightedClockCache::with_shards_and_min(
                eff_bytes,
                16,
                MIN_SUBCACHE_BYTES,
            ),
            policies: ShardedWeightedClockCache::with_shards_and_min(
                policy_bytes,
                16,
                MIN_SUBCACHE_BYTES,
            ),
        }
    }

    pub fn get_effective(&self, key: &EffectiveCacheKey) -> Option<CachedEffectiveSet> {
        self.authorization(key)
            .map(|entry| CachedEffectiveSet { set: entry.set })
    }

    pub fn insert_effective(&self, key: EffectiveCacheKey, set: Arc<EffectiveSet>) {
        self.insert_authorization(key, CachedAuthorization { set, owner: None });
    }

    pub(super) fn authorization(&self, key: &EffectiveCacheKey) -> Option<CachedAuthorization> {
        self.effective.get(key)
    }

    pub(super) fn insert_authorization(&self, key: EffectiveCacheKey, entry: CachedAuthorization) {
        let key_heap_bytes = key
            .principal_or_role_id
            .capacity()
            .saturating_add(key.resource_bucket.as_ref().map_or(0, String::capacity));
        // CLOCK owns a key in both its slot and lookup map.
        let owner_heap_bytes = match &entry.owner {
            Some(contracts::s3_events::S3EventOwner::Verified {
                namespace,
                bucket_generation,
            }) => namespace.capacity() + bucket_generation.capacity(),
            Some(contracts::s3_events::S3EventOwner::Unverified) | None => 0,
        };
        let weight = entry
            .set
            .estimated_retained_bytes()
            .saturating_add(key_heap_bytes.saturating_mul(2))
            .saturating_add(owner_heap_bytes)
            .saturating_add(CACHE_ENTRY_OVERHEAD_BYTES);
        let _ = self.effective.insert(key, entry, weight);
    }

    pub fn compile_cached(&self, json: &str, kind: PolicyKind) -> Result<Arc<CompiledPolicy>> {
        let key = policy_cache_digest(kind, json);
        if let Some(hit) = self.policies.get(&key) {
            return Ok(hit);
        }
        let compiled = Arc::new(compile_policy(json, kind)?);
        let weight = compiled
            .estimated_retained_bytes()
            .saturating_add(CACHE_ENTRY_OVERHEAD_BYTES);
        let _ = self.policies.insert(key, Arc::clone(&compiled), weight);
        Ok(compiled)
    }

    pub fn clear(&self) {
        self.effective.clear();
        self.policies.clear();
    }

    pub fn effective_len(&self) -> usize {
        self.effective.len()
    }
}

pub(crate) fn policy_cache_digest(kind: PolicyKind, json: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    let tag = match kind {
        PolicyKind::Managed => 1u8,
        PolicyKind::Inline => 2u8,
        PolicyKind::Boundary => 3u8,
        PolicyKind::Resource => 4u8,
        PolicyKind::Session => 5u8,
        PolicyKind::RoleTrust => 6u8,
    };
    h.update([tag]);
    h.update(json.as_bytes());
    h.finalize().into()
}

pub(crate) fn session_digest(
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
    resource_policy_json: Option<&str>,
    resource_policy_namespace: Option<&str>,
) -> [u8; 32] {
    if inline_policy_json.is_none()
        && session_policy_json.is_none()
        && resource_policy_json.is_none()
        && resource_policy_namespace.is_none()
    {
        return [0u8; 32];
    }
    let mut h = Sha256::new();
    if let Some(inline) = inline_policy_json {
        h.update([PolicyKind::Inline as u8]);
        h.update((inline.len() as u64).to_be_bytes());
        h.update(inline.as_bytes());
    }
    if let Some(sess) = session_policy_json {
        h.update([0xff, PolicyKind::Session as u8]);
        h.update((sess.len() as u64).to_be_bytes());
        h.update(sess.as_bytes());
    }
    if let Some(res_pol) = resource_policy_json {
        h.update([0xfe, PolicyKind::Resource as u8]);
        let ns = resource_policy_namespace.unwrap_or("root");
        h.update((ns.len() as u64).to_be_bytes());
        h.update(ns.as_bytes());
        h.update((res_pol.len() as u64).to_be_bytes());
        h.update(res_pol.as_bytes());
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authz::types::AuthzConfig;
    use contracts::{
        authz::{AuthzDoc, EffectiveSetInput},
        iam_actions::s3::{DELETE_OBJECT, GET_OBJECT, PUT_OBJECT},
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn policy_json(
        id: &str,
        actions: &[&str],
        resource_count: usize,
        condition_count: usize,
        value_count: usize,
    ) -> String {
        let resources: Vec<_> = (0..resource_count)
            .map(|i| {
                format!("arn:aws:s3:::cache-fixture/{i}/${{aws:PrincipalTag/team}}/part-???-*")
            })
            .collect();
        let conditions: BTreeMap<_, _> = (0..condition_count)
            .map(|i| {
                let values: Vec<_> = (0..value_count)
                    .map(|j| format!("value-{j}-${{gamja:claim/team}}"))
                    .collect();
                (format!("aws:PrincipalTag/tag-{i}"), values)
            })
            .collect();
        json!({
            "Id": id,
            "Statement": [{
                "Effect": "Allow",
                "Action": actions,
                "Resource": resources,
                "Condition": { "StringLike": conditions },
            }]
        })
        .to_string()
    }

    fn effective_set(policy: &Arc<CompiledPolicy>, copies: usize) -> Arc<EffectiveSet> {
        Arc::new(
            EffectiveSet::build(EffectiveSetInput {
                identity_docs: (0..copies)
                    .map(|i| AuthzDoc {
                        doc_id: format!("doc-{i}"),
                        authoring_namespace: "root".to_owned(),
                        kind: policy.kind,
                        policy: Arc::clone(policy),
                    })
                    .collect(),
                ..Default::default()
            })
            .unwrap(),
        )
    }

    fn key(id: &str) -> EffectiveCacheKey {
        EffectiveCacheKey {
            principal_or_role_id: id.to_owned(),
            policy_epoch: 1,
            resource_epoch: 0,
            session_doc_digest: [0; 32],
            resource_bucket: None,
        }
    }

    #[test]
    fn retained_weight_grows_with_actions_resources_and_conditions() {
        let actions = [
            GET_OBJECT,
            PUT_OBJECT,
            DELETE_OBJECT,
            "s3:*",
            "s3:Get*",
            "*",
        ];
        let cache = EffectiveSetCache::new(64 * 1024);
        let mut weights = Vec::new();
        for (action_count, resource_count, condition_count, value_count) in [
            (1, 1, 1, 1),
            (actions.len(), 1, 1, 1),
            (1, 8, 1, 1),
            (1, 1, 4, 1),
            (1, 1, 1, 8),
        ] {
            let json = policy_json(
                "test",
                &actions[..action_count],
                resource_count,
                condition_count,
                value_count,
            );
            let policy = cache.compile_cached(&json, PolicyKind::Managed).unwrap();
            let set = effective_set(&policy, 1);
            assert_eq!((set.total_docs(), set.total_statements()), (1, 1));
            let policy_bytes = policy.estimated_retained_bytes();
            assert!(cache.policies.used_bytes() >= policy_bytes);
            cache.insert_effective(key("role"), Arc::clone(&set));
            let set_bytes = cache.effective.used_bytes();
            assert!(cache.get_effective(&key("role")).is_some());
            assert!(set_bytes >= set.estimated_retained_bytes());
            assert!(set.estimated_retained_bytes() > policy_bytes);
            weights.push((policy_bytes, set_bytes));
            cache.clear();
        }
        let (base_policy, base_set) = weights[0];
        for &(policy_bytes, set_bytes) in &weights[1..] {
            assert!(policy_bytes > base_policy);
            assert!(set_bytes - base_set >= policy_bytes - base_policy);
        }
        // Additional exact/service-wildcard keys and fallback indices are
        // retained by the effective set, beyond the compiled action patterns.
        assert!(weights[1].1 - base_set > weights[1].0 - base_policy);
    }

    #[test]
    fn every_effective_document_slot_charges_its_policy() {
        let build = |width| {
            let doc = |id: &str, kind| {
                let json = policy_json("test", &[GET_OBJECT], width, 1, 1);
                let policy = if kind == PolicyKind::Resource {
                    let mut raw: serde_json::Value = serde_json::from_str(&json).unwrap();
                    raw["Statement"][0]["Principal"] = json!({
                        "AWS": (0..width).map(|i| format!("arn:gamja:iam::root:role/member-{i}")).collect::<Vec<_>>(),
                    });
                    compile_policy(&raw.to_string(), kind).unwrap()
                } else {
                    compile_policy(&json, kind).unwrap()
                };
                AuthzDoc {
                    doc_id: id.to_owned(),
                    authoring_namespace: "root".to_owned(),
                    kind,
                    policy: Arc::new(policy),
                }
            };
            let identity = doc("identity", PolicyKind::Managed);
            let namespace = doc("namespace", PolicyKind::Boundary);
            let permission = doc("permission", PolicyKind::Boundary);
            let session = doc("session", PolicyKind::Session);
            let resource = doc("resource", PolicyKind::Resource);
            let policy_bytes: usize = [&identity, &namespace, &permission, &session, &resource]
                .into_iter()
                .map(|doc| doc.policy.estimated_retained_bytes())
                .sum();
            let set = EffectiveSet::build(EffectiveSetInput {
                identity_docs: vec![identity],
                namespace_boundaries: BTreeMap::from([("root".to_owned(), namespace)]),
                permission_boundary: Some(permission),
                session_policy: Some(session),
                resource_policy: Some(resource),
            })
            .unwrap();
            assert_eq!(set.total_docs(), 5);
            assert!(set.estimated_retained_bytes() > policy_bytes);
            (policy_bytes, set.estimated_retained_bytes())
        };
        let (narrow_policy, narrow_set) = build(1);
        let (wide_policy, wide_set) = build(4);
        assert!(wide_policy > narrow_policy);
        // The action indices and document metadata are unchanged; every
        // additional retained policy byte must be reflected by the set.
        assert_eq!(wide_set - narrow_set, wide_policy - narrow_policy);
    }

    #[test]
    fn effective_entries_remain_charged_after_compiled_policy_eviction() {
        let first_json = policy_json("first", &[GET_OBJECT], 16, 3, 8);
        let second_json = policy_json("other", &[GET_OBJECT], 16, 3, 8);
        let policy_bytes = compile_policy(&first_json, PolicyKind::Managed)
            .unwrap()
            .estimated_retained_bytes();
        let cache = EffectiveSetCache::new(4 * (policy_bytes + CACHE_ENTRY_OVERHEAD_BYTES));
        // Keep eviction deterministic: each subcache has a single shard.
        assert_eq!(cache.policies.shard_count(), 1);
        assert_eq!(cache.effective.shard_count(), 1);

        let first = cache
            .compile_cached(&first_json, PolicyKind::Managed)
            .unwrap();
        let first_digest = policy_cache_digest(PolicyKind::Managed, &first_json);
        assert!(cache.policies.get(&first_digest).is_some());
        let retained = Arc::downgrade(&first);
        // Both strong references are charged even though they share an Arc.
        cache.insert_effective(key("first"), effective_set(&first, 2));
        drop(first);
        let first_weight = cache.effective.used_bytes();
        assert!(first_weight >= 2 * policy_bytes);
        assert!(first_weight > cache.effective.max_bytes() / 2);
        assert!(cache.get_effective(&key("first")).is_some());

        let second = cache
            .compile_cached(&second_json, PolicyKind::Managed)
            .unwrap();
        assert!(cache.policies.get(&first_digest).is_none());
        assert!(retained.upgrade().is_some());
        assert!(cache.get_effective(&key("first")).is_some());
        assert_eq!(cache.effective.used_bytes(), first_weight);

        cache.insert_effective(key("other"), effective_set(&second, 2));
        assert!(cache.get_effective(&key("first")).is_none());
        assert!(cache.get_effective(&key("other")).is_some());
        assert!(retained.upgrade().is_none());
        assert_eq!(cache.effective_len(), 1);
        assert!(cache.effective.used_bytes() <= cache.effective.max_bytes());
    }

    #[test]
    fn oversized_retained_set_is_not_admitted() {
        let cache = EffectiveSetCache::new(MIN_EFFECTIVE_CACHE_BYTES);
        let narrow = Arc::new(
            compile_policy(&policy_json("test", &["*"], 1, 1, 1), PolicyKind::Managed).unwrap(),
        );
        cache.insert_effective(key("small"), effective_set(&narrow, 1));
        assert!(cache.get_effective(&key("small")).is_some());
        let used = cache.effective.used_bytes();

        let wide_json = policy_json("wide", &[GET_OBJECT], 16, 3, 8);
        let wide = cache
            .compile_cached(&wide_json, PolicyKind::Managed)
            .unwrap();
        assert!(wide.estimated_retained_bytes() > cache.policies.max_bytes());
        assert!(cache.policies.is_empty());
        let set = effective_set(&wide, 1);
        assert!(set.estimated_retained_bytes() > cache.effective.max_bytes());
        cache.insert_effective(key("wide"), set);
        assert!(cache.get_effective(&key("wide")).is_none());
        assert!(cache.get_effective(&key("small")).is_some());
        assert_eq!(cache.effective.used_bytes(), used);
    }

    #[test]
    fn validated_budget_covers_both_subcache_allocations() {
        for budget in [
            0,
            4096,
            MIN_EFFECTIVE_CACHE_BYTES - 1,
            MIN_EFFECTIVE_CACHE_BYTES,
            MIN_EFFECTIVE_CACHE_BYTES + 1,
            4 * MIN_SUBCACHE_BYTES,
            16 * 1024 * 1024 + 3,
        ] {
            let config = AuthzConfig {
                effective_cache_bytes: budget,
                ..Default::default()
            };
            assert_eq!(
                config.validate().is_ok(),
                budget >= MIN_EFFECTIVE_CACHE_BYTES
            );
            let cache = EffectiveSetCache::new(budget);
            assert_eq!(
                cache.effective.max_bytes() + cache.policies.max_bytes(),
                budget
            );
            if budget >= MIN_EFFECTIVE_CACHE_BYTES {
                assert!(cache.effective.max_bytes() >= MIN_SUBCACHE_BYTES);
                assert!(cache.policies.max_bytes() >= MIN_SUBCACHE_BYTES);
            }
        }
        assert_eq!(MIN_EFFECTIVE_CACHE_BYTES, 8192);
    }
}
