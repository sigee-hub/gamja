//! SaaS-scale indexed role-only `AuthzStore` backed by `StateStore` (`authz` & `authz-resource`).
//!
//! Enforces `AuthzQuotas` via atomic `u64` counters (`O(1)` — zero prefix scans), CAS-bumps
//! `authz/v1/epoch` atomically on every mutation, supports cursor-paginated listing (`<= 1000`),
//! enforces root-authored namespace boundaries & non-root delegation, and refuses startup if
//! legacy `auth/v1/rbac/policy` or `auth/v1/mapping/*` keys exist.

mod bucket_owner;
mod entities;
mod listing;

use super::types::{
    ActorAuthority, MAX_AUTHZ_RECORD_BYTES, NamespaceCounts, NamespaceRecord, PolicyInput,
    UpsertNamespaceInput, validate_optional_text,
};
use crate::{
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, AuthTable, AuthTableKind, RecordCondition},
};
use contracts::{
    authz::{AuthzQuotas, MAX_AUTHZ_LIST_PAGE_SIZE, PolicyKind, validate_namespace},
    table::PlatformTableClient,
};
use model::{ChunkId, Error, Result, time::now_secs};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Canonical `authz` state key storing the monotonic 8-byte big-endian `u64` authz epoch.
pub const AUTHZ_EPOCH_KEY: &str = "authz/v1/epoch";
/// Monotonic 8-byte big-endian `u64` resource-policy epoch stored in `_gamja.auth.resource_policies`.
///
/// Kept in the resource-policy table so least-privilege S3 gateways (read-only on
/// `_gamja.auth.policies`, read-write on `_gamja.auth.resource_policies`) can mutate bucket
/// policies and bump the global authz epoch atomically in a single CAS transaction.
pub const AUTHZ_RESOURCE_EPOCH_KEY: &str = "authz-resource/v1/epoch";
/// Atomic `O(1)` cluster namespace count key (`u64` big-endian).
pub const AUTHZ_NS_COUNT_KEY: &str = "authz/v1/meta/ns_count";
pub(super) const NS_PREFIX: &str = "authz/v1/ns/";
pub(super) const RESOURCE_S3_PREFIX: &str = "authz-resource/v1/s3/";
pub(super) const BUCKET_OWNER_S3_PREFIX: &str = "authz-bucket-owner/v1/s3/";
const LEGACY_RBAC_POLICY_KEY: &str = "auth/v1/rbac/policy";
const LEGACY_MAPPING_PREFIX: &str = "auth/v1/mapping/";

/// Decode an 8-byte big-endian `u64` `authz/v1/epoch` record.
pub fn decode_authz_epoch(bytes: &[u8]) -> Result<u64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("authz epoch record must be exactly 8 bytes".into()))?;
    Ok(u64::from_be_bytes(arr))
}

pub(super) fn ns_key(ns: &str) -> String {
    format!("{NS_PREFIX}{ns}")
}

pub(super) fn ns_counts_key(ns: &str) -> String {
    format!("{NS_PREFIX}{ns}/meta/counts")
}

pub(super) fn policy_key(ns: &str, name: &str) -> String {
    format!("{NS_PREFIX}{ns}/policy/{name}")
}

pub(super) fn role_key(ns: &str, name: &str) -> String {
    format!("{NS_PREFIX}{ns}/role/{name}")
}

pub(super) fn resource_s3_key(bucket: &str) -> String {
    format!("{RESOURCE_S3_PREFIX}{bucket}")
}

pub(super) fn bucket_owner_s3_key(bucket: &str) -> String {
    format!("{BUCKET_OWNER_S3_PREFIX}{bucket}")
}

pub(super) fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(Error::backend)?;
    if bytes.len() > MAX_AUTHZ_RECORD_BYTES {
        return Err(Error::InvalidArgument(
            "authz record exceeds 128 KiB limit".into(),
        ));
    }
    Ok(bytes)
}

pub(super) fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_AUTHZ_RECORD_BYTES {
        return Err(Error::Corruption("authz record exceeds 128 KiB".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("corrupt authz JSON record".into()))
}

pub(super) fn load_u64_counter(store: &AuthTable, key: &str) -> Result<(u64, Option<Vec<u8>>)> {
    match store.load(key)? {
        Some(raw) => Ok((decode_authz_epoch(&raw)?, Some(raw))),
        None => Ok((0, None)),
    }
}

pub(super) fn condition_for(raw: Option<&Vec<u8>>) -> RecordCondition {
    match raw {
        Some(bytes) => RecordCondition::Revision(ChunkId::from_bytes(bytes)),
        None => RecordCondition::Missing,
    }
}

/// Fail-closed startup guard refusing legacy `auth/v1/rbac/policy` or `auth/v1/mapping/*` keys.
pub fn verify_no_legacy_rbac_keys(tables: &PlatformTableClient) -> Result<()> {
    let policies = AuthTable::new(tables.clone(), AuthTableKind::Policies);
    let sessions = AuthTable::new(tables.clone(), AuthTableKind::Sessions);
    for store in [&policies, &sessions] {
        if store.load(LEGACY_RBAC_POLICY_KEY)?.is_some() {
            return Err(Error::InvalidArgument(
                "legacy auth/v1/rbac/policy key detected; pure role-only authz refuses startup"
                    .into(),
            ));
        }
        if !store.list(LEGACY_MAPPING_PREFIX, None, 1)?.keys.is_empty() {
            return Err(Error::InvalidArgument(
                "legacy auth/v1/mapping/* key detected; pure role-only authz refuses startup"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Monotonic tracker for committed policy and resource-policy store epochs.
///
/// Both counters advance exclusively via `fetch_max` from committed store values (local CAS
/// commits or remote `sync_authz_epoch` observations), preventing concurrent mutation/sync
/// races from ever regressing or drifting the local generation.
#[derive(Debug, Default)]
pub struct AuthzEpochTracker {
    policy_epoch: AtomicU64,
    resource_epoch: AtomicU64,
}

impl AuthzEpochTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_pair(&self) -> (u64, u64) {
        (
            self.policy_epoch.load(Ordering::Acquire),
            self.resource_epoch.load(Ordering::Acquire),
        )
    }

    pub fn observe_policy(&self, committed: u64) -> bool {
        committed > self.policy_epoch.fetch_max(committed, Ordering::AcqRel)
    }

    pub fn observe_resource(&self, committed: u64) -> bool {
        committed > self.resource_epoch.fetch_max(committed, Ordering::AcqRel)
    }

    pub fn observe_pair(&self, policy: u64, resource: u64) -> bool {
        let p = self.observe_policy(policy);
        let r = self.observe_resource(resource);
        p || r
    }
}

pub(super) trait CommittedEpoch {
    fn committed_epoch(&self) -> u64;
}

impl CommittedEpoch for u64 {
    fn committed_epoch(&self) -> u64 {
        *self
    }
}

impl<T> CommittedEpoch for (T, u64) {
    fn committed_epoch(&self) -> u64 {
        self.1
    }
}

/// Indexed pure role-only authorization store backed by `_gamja.auth.{policies, resource_policies}`.
pub struct AuthzStore {
    pub(super) tables: PlatformTableClient,
    pub(super) authz: AuthTable,
    pub(super) resources: AuthTable,
    pub(super) quotas: AuthzQuotas,
    local_epochs: Arc<AuthzEpochTracker>,
}

impl AuthzStore {
    pub fn new(tables: PlatformTableClient, quotas: AuthzQuotas) -> Result<Self> {
        quotas.validate()?;
        Ok(Self {
            authz: AuthTable::new(tables.clone(), AuthTableKind::Policies),
            resources: AuthTable::new(tables.clone(), AuthTableKind::ResourcePolicies),
            tables,
            quotas,
            local_epochs: Arc::new(AuthzEpochTracker::new()),
        })
    }

    pub(crate) fn tables(&self) -> &PlatformTableClient {
        &self.tables
    }

    pub fn local_epochs_handle(&self) -> Arc<AuthzEpochTracker> {
        Arc::clone(&self.local_epochs)
    }

    pub(super) fn commit_policy_cas_epoch<T: CommittedEpoch>(
        &self,
        msg: &'static str,
        step: impl FnMut() -> Result<CasStep<T>>,
    ) -> Result<T> {
        let out = cas_mutate(&self.authz, DEFAULT_CAS_RETRIES, msg, step)?;
        self.local_epochs.observe_policy(out.committed_epoch());
        Ok(out)
    }

    pub(super) fn commit_resource_cas_epoch(
        &self,
        msg: &'static str,
        step: impl FnMut() -> Result<CasStep<(u64, u64)>>,
    ) -> Result<u64> {
        let (combined, next_resource) =
            cas_mutate(&self.resources, DEFAULT_CAS_RETRIES, msg, step)?;
        self.local_epochs.observe_resource(next_resource);
        Ok(combined)
    }

    pub fn quotas(&self) -> AuthzQuotas {
        self.quotas
    }

    pub fn verify_no_legacy_rbac_keys(&self) -> Result<()> {
        verify_no_legacy_rbac_keys(&self.tables)
    }

    pub fn epoch_pair(&self) -> Result<(u64, u64)> {
        let policy_epoch = load_u64_counter(&self.authz, AUTHZ_EPOCH_KEY)?.0;
        let resource_epoch = load_u64_counter(&self.resources, AUTHZ_RESOURCE_EPOCH_KEY)?.0;
        Ok((policy_epoch, resource_epoch))
    }

    pub fn epoch(&self) -> Result<u64> {
        let (policy_epoch, resource_epoch) = self.epoch_pair()?;
        Ok(policy_epoch.saturating_add(resource_epoch))
    }

    #[cfg(test)]
    pub fn namespace_count(&self) -> Result<u64> {
        Ok(load_u64_counter(&self.authz, AUTHZ_NS_COUNT_KEY)?.0)
    }

    #[cfg(test)]
    pub fn namespace_counts(&self, ns: &str) -> Result<Option<NamespaceCounts>> {
        validate_namespace(ns)?;
        self.load_json(&ns_counts_key(ns))
    }

    pub(super) fn load_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        self.authz
            .load(key)?
            .map(|raw| decode_json(&raw))
            .transpose()
    }

    pub(crate) fn load_ns_boundary_cached(
        &self,
        ns: &str,
        out: &mut std::collections::BTreeMap<String, Arc<NamespaceRecord>>,
    ) -> Result<()> {
        if out.contains_key(ns) {
            return Ok(());
        }
        if let Some(rec) = self.get_namespace(ns)? {
            out.insert(ns.to_owned(), Arc::new(rec));
        }
        Ok(())
    }

    pub(super) fn load_json_with_raw<T: DeserializeOwned>(
        &self,
        store: &AuthTable,
        key: &str,
    ) -> Result<Option<(T, Vec<u8>)>> {
        store
            .load(key)?
            .map(|raw| decode_json(&raw).map(|v| (v, raw)))
            .transpose()
    }

    pub(super) fn bump_epoch_mutation(&self) -> Result<(u64, AuthRecordMutation)> {
        let (cur, raw) = load_u64_counter(&self.authz, AUTHZ_EPOCH_KEY)?;
        let next = cur.saturating_add(1);
        Ok((
            next,
            AuthRecordMutation::put(
                AUTHZ_EPOCH_KEY,
                condition_for(raw.as_ref()),
                next.to_be_bytes().to_vec(),
            )
            .with_epoch(next),
        ))
    }

    pub(super) fn bump_resource_epoch_mutation(&self) -> Result<(u64, u64, AuthRecordMutation)> {
        let policy_epoch = load_u64_counter(&self.authz, AUTHZ_EPOCH_KEY)?.0;
        let (cur_res, raw_res) = load_u64_counter(&self.resources, AUTHZ_RESOURCE_EPOCH_KEY)?;
        let next_res = cur_res.saturating_add(1);
        let combined = policy_epoch.saturating_add(next_res);
        Ok((
            next_res,
            combined,
            AuthRecordMutation::put(
                AUTHZ_RESOURCE_EPOCH_KEY,
                condition_for(raw_res.as_ref()),
                next_res.to_be_bytes().to_vec(),
            )
            .with_epoch(combined),
        ))
    }

    pub(super) fn effective_page_limit(&self, limit: usize) -> usize {
        limit
            .clamp(1, MAX_AUTHZ_LIST_PAGE_SIZE)
            .min(self.quotas.max_list_page_size.max(1))
    }

    /// Create or update a namespace with atomic `O(1)` `ns_count` quota enforcement and epoch bump.
    pub fn upsert_namespace(
        &self,
        actor: &ActorAuthority,
        input: UpsertNamespaceInput,
    ) -> Result<(NamespaceRecord, u64)> {
        self.upsert_namespace_with_policy(
            actor,
            input.namespace,
            input.display_name,
            input.description,
            input.boundary_policy_json.map(PolicyInput::Raw),
        )
    }

    pub(crate) fn upsert_namespace_with_policy(
        &self,
        actor: &ActorAuthority,
        namespace: String,
        display_name: Option<String>,
        description: Option<String>,
        boundary_policy: Option<PolicyInput>,
    ) -> Result<(NamespaceRecord, u64)> {
        validate_namespace(&namespace)?;
        if !actor.can_mutate_namespace(&namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(display_name.as_deref(), 128, "invalid display_name")?;
        validate_optional_text(description.as_deref(), 512, "invalid description")?;
        let boundary_policy_json = if let Some(boundary) = boundary_policy {
            if !actor.is_root_admin {
                return Err(Error::Unauthorized);
            }
            Some(boundary.into_validated_json(PolicyKind::Boundary)?)
        } else {
            None
        };

        let nkey = ns_key(&namespace);
        let ckey = ns_counts_key(&namespace);
        let now = now_secs();

        self.commit_policy_cas_epoch("authz namespace CAS contention", || {
            let existing = self.load_json_with_raw::<NamespaceRecord>(&self.authz, &nkey)?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

            if let Some((mut prev, prev_raw)) = existing {
                if !actor.is_root_admin && prev.boundary_policy_json != boundary_policy_json {
                    return Err(Error::Unauthorized);
                }
                prev.display_name = display_name.clone();
                prev.description = description.clone();
                prev.boundary_policy_json = boundary_policy_json.clone();
                prev.updated_at = now;
                return Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            nkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                            encode_json(&prev)?,
                        )
                        .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: (prev, next_epoch),
                });
            }

            let (ns_count, count_raw) = load_u64_counter(&self.authz, AUTHZ_NS_COUNT_KEY)?;
            if self.quotas.max_namespaces > 0 && ns_count >= self.quotas.max_namespaces {
                return Err(Error::ResourceExhausted(
                    "authz namespace quota exceeded".into(),
                ));
            }
            let next_count = ns_count
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("namespace counter overflow".into()))?;
            let record = NamespaceRecord {
                namespace: namespace.clone(),
                display_name: display_name.clone(),
                description: description.clone(),
                boundary_policy_json: boundary_policy_json.clone(),
                created_at: now,
                updated_at: now,
            };
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        AUTHZ_NS_COUNT_KEY,
                        condition_for(count_raw.as_ref()),
                        next_count.to_be_bytes().to_vec(),
                    ),
                    AuthRecordMutation::put(
                        nkey.clone(),
                        RecordCondition::Missing,
                        encode_json(&record)?,
                    )
                    .with_epoch(next_epoch),
                    AuthRecordMutation::put(
                        ckey.clone(),
                        RecordCondition::Missing,
                        encode_json(&NamespaceCounts::default())?,
                    ),
                    epoch_mut,
                ],
                output: (record, next_epoch),
            })
        })
    }

    /// Root-only helper to set or clear a namespace boundary policy (`authz/v1/ns/<ns>`).
    pub fn set_namespace_boundary(
        &self,
        actor: &ActorAuthority,
        namespace: &str,
        boundary_policy_json: Option<String>,
    ) -> Result<(NamespaceRecord, u64)> {
        self.set_namespace_boundary_with_policy(
            actor,
            namespace,
            boundary_policy_json.map(PolicyInput::Raw),
        )
    }

    pub(crate) fn set_namespace_boundary_with_policy(
        &self,
        actor: &ActorAuthority,
        namespace: &str,
        boundary_policy: Option<PolicyInput>,
    ) -> Result<(NamespaceRecord, u64)> {
        if !actor.is_root_admin {
            return Err(Error::Unauthorized);
        }
        validate_namespace(namespace)?;
        let boundary_policy_json = boundary_policy
            .map(|p| p.into_validated_json(PolicyKind::Boundary))
            .transpose()?;
        let nkey = ns_key(namespace);
        let now = now_secs();
        self.commit_policy_cas_epoch("authz boundary CAS contention", || {
            let Some((mut record, raw)) =
                self.load_json_with_raw::<NamespaceRecord>(&self.authz, &nkey)?
            else {
                return Err(Error::NotFound);
            };
            record.boundary_policy_json = boundary_policy_json.clone();
            record.updated_at = now;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        nkey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encode_json(&record)?,
                    )
                    .with_epoch(next_epoch),
                    epoch_mut,
                ],
                output: (record, next_epoch),
            })
        })
    }

    pub fn get_namespace(&self, ns: &str) -> Result<Option<NamespaceRecord>> {
        validate_namespace(ns)?;
        self.load_json(&ns_key(ns))
    }

    /// Delete an empty non-root namespace, decrementing `ns_count` and bumping `epoch` atomically.
    pub fn delete_namespace(&self, actor: &ActorAuthority, ns: &str) -> Result<u64> {
        validate_namespace(ns)?;
        if !actor.is_root_admin {
            return Err(Error::Unauthorized);
        }
        if ns == "root" {
            return Err(Error::InvalidArgument(
                "cannot delete root namespace".into(),
            ));
        }
        let nkey = ns_key(ns);
        let ckey = ns_counts_key(ns);

        self.commit_policy_cas_epoch("authz namespace delete contention", || {
            let Some((_, ns_raw)) =
                self.load_json_with_raw::<NamespaceRecord>(&self.authz, &nkey)?
            else {
                return Err(Error::NotFound);
            };
            let (counts, counts_raw) = self
                .load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
            if counts.policies > 0 || counts.roles > 0 {
                return Err(Error::Conflict(
                    "namespace still contains policies or roles".into(),
                ));
            }
            let (ns_count, ns_count_raw) = load_u64_counter(&self.authz, AUTHZ_NS_COUNT_KEY)?;
            let next_count = ns_count
                .checked_sub(1)
                .ok_or_else(|| Error::Corruption("namespace counter underflow".into()))?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        AUTHZ_NS_COUNT_KEY,
                        condition_for(ns_count_raw.as_ref()),
                        next_count.to_be_bytes().to_vec(),
                    ),
                    AuthRecordMutation::delete(
                        nkey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&ns_raw)),
                    ),
                    AuthRecordMutation::delete(
                        ckey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                    ),
                    epoch_mut,
                ],
                output: next_epoch,
            })
        })
    }
}
