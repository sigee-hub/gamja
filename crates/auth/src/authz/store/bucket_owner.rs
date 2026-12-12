//! Identity-checked, leased two-phase persistent S3 bucket ownership lifecycle in `AuthzStore`.

use super::{AuthzStore, bucket_owner_s3_key, condition_for, decode_json, encode_json};
use crate::{
    authz::types::{BucketOwnerRecord, BucketOwnerState},
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, RecordCondition},
};
use contracts::{authz::validate_namespace, validation::validate_bucket_name};
use model::{
    ChunkId, Error, Result,
    time::{now_ms, now_secs},
};

/// Default lease duration (ms) protecting an in-flight `Creating` or `Deleting` transition from
/// being superseded by a concurrent request.
pub const DEFAULT_BUCKET_OWNER_LEASE_MS: u64 = 30_000;

impl AuthzStore {
    /// Phase 1 of `CreateBucket`: reserve ownership with a monotonic `generation`, shared
    /// `creation_token`, and lease BEFORE publishing the bucket in the catalog.
    pub fn reserve_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
    ) -> Result<BucketOwnerRecord> {
        self.reserve_bucket_owner_at(
            bucket,
            owner_namespace,
            live_bucket_id,
            now_ms(),
            DEFAULT_BUCKET_OWNER_LEASE_MS,
        )
    }

    /// Time-parameterized [`Self::reserve_bucket_owner`] for deterministic lease tests.
    ///
    /// Rejects with `Error::Conflict` if an in-flight `Creating` reservation has an unexpired
    /// lease. Each reservation receives a unique `creation_token` that is also passed into
    /// catalog `Create.creation_token` so recovery and activation prove exact identity match.
    pub fn reserve_bucket_owner_at(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
        current_ms: u64,
        lease_ms: u64,
    ) -> Result<BucketOwnerRecord> {
        validate_bucket_name(bucket)?;
        validate_namespace(owner_namespace)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner reserve CAS contention",
            || {
                let existing =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?;
                let (generation, attempt_id, creation_token, condition) = match existing {
                    Some((rec, raw)) => {
                        if let Some(live_id) = live_bucket_id
                            && rec.state == BucketOwnerState::Active
                            && rec.bucket_id.as_deref() == Some(live_id)
                        {
                            return Err(Error::Conflict("bucket already exists".into()));
                        }
                        if rec.state == BucketOwnerState::Creating
                            && rec.lease_expires_at_ms.is_some_and(|exp| current_ms < exp)
                        {
                            return Err(Error::Conflict(
                                "bucket creation is already in progress".into(),
                            ));
                        }
                        let next_attempt = rec.attempt_id.unwrap_or(0).saturating_add(1).max(1);
                        if rec.state == BucketOwnerState::Creating
                            && rec.owner_namespace == owner_namespace
                            && let Some(existing_token) = rec.creation_token
                        {
                            // Same-owner retry after failed/abandoned create: preserve the
                            // original generation and creation_token so the catalog's pending
                            // `creating` record can be resumed without token mismatch.
                            (
                                rec.generation,
                                next_attempt,
                                existing_token,
                                condition_for(Some(&raw)),
                            )
                        } else {
                            let next_gen = rec.generation.saturating_add(1).max(1);
                            let token = format!("{bucket}:{next_gen}:{next_attempt}");
                            (next_gen, next_attempt, token, condition_for(Some(&raw)))
                        }
                    }
                    None => (1, 1, format!("{bucket}:1:1"), RecordCondition::Missing),
                };
                let record = BucketOwnerRecord {
                    bucket: bucket.to_owned(),
                    owner_namespace: owner_namespace.to_owned(),
                    bucket_id: None,
                    creation_token: Some(creation_token),
                    generation,
                    state: BucketOwnerState::Creating,
                    attempt_id: Some(attempt_id),
                    lease_expires_at_ms: Some(current_ms.saturating_add(lease_ms)),
                    created_at: now_secs(),
                };
                let encoded = encode_json(&record)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(key.clone(), condition, encoded)],
                    output: record,
                })
            },
        )
    }

    /// Phase 2 of `CreateBucket`: bind a reserved `Creating` ownership record to the published
    /// catalog `bucket_id` and transition it to `Active`, verifying exact `(generation,
    /// creation_token)` match. Idempotent if already healed to `Active` for the exact same
    /// `(generation, bucket_id, creation_token)`.
    pub fn activate_bucket_owner(
        &self,
        bucket: &str,
        generation: u64,
        bucket_id: &str,
        creation_token: &str,
    ) -> Result<BucketOwnerRecord> {
        validate_bucket_name(bucket)?;
        if bucket_id.is_empty() || creation_token.is_empty() {
            return Err(Error::InvalidArgument(
                "bucket_id and creation_token must not be empty".into(),
            ));
        }
        let key = bucket_owner_s3_key(bucket);
        self.commit_bucket_owner_visibility("authz bucket owner activate CAS contention", || {
            let Some((mut rec, raw)) =
                self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
            else {
                return Err(Error::Conflict(
                    "bucket ownership reservation missing during activation".into(),
                ));
            };
            if rec.state == BucketOwnerState::Active
                && rec.generation == generation
                && rec.bucket_id.as_deref() == Some(bucket_id)
                && rec.creation_token.as_deref() == Some(creation_token)
            {
                return Ok(CasStep::Done(rec));
            }
            if rec.generation != generation
                || rec.state != BucketOwnerState::Creating
                || rec.creation_token.as_deref() != Some(creation_token)
            {
                return Err(Error::Conflict(
                    "bucket ownership reservation superseded during activation".into(),
                ));
            }
            rec.bucket_id = Some(bucket_id.to_owned());
            rec.state = BucketOwnerState::Active;
            rec.attempt_id = None;
            rec.lease_expires_at_ms = None;
            let encoded = encode_json(&rec)?;
            Ok(CasStep::Apply {
                changes: vec![AuthRecordMutation::put(
                    key.clone(),
                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    encoded,
                )],
                output: rec,
            })
        })
    }

    /// Recover a create that crashed AFTER catalog publication (`dir.create`) and BEFORE
    /// `activate_bucket_owner`: heals `Creating` -> `Active` **ONLY IF** the live catalog
    /// bucket's `creation_token` exactly matches the `Creating` record's `creation_token`.
    ///
    /// Refuses (`Ok(None)`) when `live_creation_token` is absent or does not match the current
    /// `Creating` record, preventing a superseded or unrelated reservation from claiming a live
    /// bucket published by an earlier create.
    pub fn reconcile_published_bucket_owner(
        &self,
        bucket: &str,
        live_bucket_id: &str,
        live_creation_token: Option<&str>,
    ) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        if live_bucket_id.is_empty() {
            return Err(Error::InvalidArgument("bucket_id must not be empty".into()));
        }
        let Some(live_token) = live_creation_token else {
            return Ok(None);
        };
        let key = bucket_owner_s3_key(bucket);
        self.commit_bucket_owner_visibility("authz bucket owner reconcile CAS contention", || {
            let Some((mut rec, raw)) =
                self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
            else {
                return Ok(CasStep::Done(None));
            };
            if rec.state != BucketOwnerState::Creating
                || rec.bucket_id.is_some()
                || rec.creation_token.as_deref() != Some(live_token)
            {
                return Ok(CasStep::Done(None));
            }
            rec.bucket_id = Some(live_bucket_id.to_owned());
            rec.state = BucketOwnerState::Active;
            rec.attempt_id = None;
            rec.lease_expires_at_ms = None;
            let encoded = encode_json(&rec)?;
            Ok(CasStep::Apply {
                changes: vec![AuthRecordMutation::put(
                    key.clone(),
                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    encoded,
                )],
                output: Some(rec),
            })
        })
    }

    /// Release the in-flight lease on a `Creating` reservation while preserving its
    /// `(generation, creation_token, owner_namespace)` when catalog creation fails after the
    /// catalog may have durably persisted a pending `creating` record. Fenced by `attempt_id` so
    /// a delayed failure from a superseded attempt cannot clear a replacement attempt's lease.
    pub fn release_bucket_owner_create_lease(
        &self,
        bucket: &str,
        generation: u64,
        attempt_id: u64,
        creation_token: &str,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner release-lease CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.generation != generation
                    || rec.state != BucketOwnerState::Creating
                    || rec.attempt_id != Some(attempt_id)
                    || rec.creation_token.as_deref() != Some(creation_token)
                {
                    return Ok(CasStep::Done(()));
                }
                rec.lease_expires_at_ms = Some(0);
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: (),
                })
            },
        )
    }

    /// Roll back an uncommitted `Creating` reservation ONLY if `(generation, attempt_id,
    /// creation_token)` still matches. No-op if superseded.
    pub fn abort_bucket_owner_create(
        &self,
        bucket: &str,
        generation: u64,
        attempt_id: u64,
        creation_token: &str,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner abort CAS contention",
            || {
                let Some((rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.generation != generation
                    || rec.state != BucketOwnerState::Creating
                    || rec.attempt_id != Some(attempt_id)
                    || rec.creation_token.as_deref() != Some(creation_token)
                {
                    return Ok(CasStep::Done(()));
                }
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::delete(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    )],
                    output: (),
                })
            },
        )
    }

    /// Phase 1 of `DeleteBucket`: exclusively mark `bucket_id`'s ownership as `Deleting` with a
    /// unique per-attempt token (`attempt_id`) and lease BEFORE removing the bucket from the
    /// catalog.
    pub fn mark_bucket_owner_deleting(
        &self,
        bucket: &str,
        bucket_id: &str,
        live_creation_token: Option<&str>,
    ) -> Result<Option<(u64, u64)>> {
        self.mark_bucket_owner_deleting_at(
            bucket,
            bucket_id,
            live_creation_token,
            now_ms(),
            DEFAULT_BUCKET_OWNER_LEASE_MS,
        )
    }

    /// Time-parameterized [`Self::mark_bucket_owner_deleting`] for deterministic concurrency tests.
    pub fn mark_bucket_owner_deleting_at(
        &self,
        bucket: &str,
        bucket_id: &str,
        live_creation_token: Option<&str>,
        current_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<(u64, u64)>> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        self.commit_bucket_owner_visibility(
            "authz bucket owner mark-deleting CAS contention",
            || {
                let Some((mut rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(None));
                };
                let matches_instance = rec.bucket_id.as_deref() == Some(bucket_id)
                    || (rec.state == BucketOwnerState::Creating
                        && rec.bucket_id.is_none()
                        && live_creation_token.is_some()
                        && rec.creation_token.as_deref() == live_creation_token);
                if !matches_instance {
                    return Ok(CasStep::Done(None));
                }
                if rec.state == BucketOwnerState::Deleting
                    && rec.lease_expires_at_ms.is_some_and(|exp| current_ms < exp)
                {
                    return Err(Error::Conflict(
                        "bucket deletion is already in progress".into(),
                    ));
                }
                let attempt_id = rec.attempt_id.unwrap_or(0).saturating_add(1).max(1);
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Deleting;
                rec.attempt_id = Some(attempt_id);
                rec.lease_expires_at_ms = Some(current_ms.saturating_add(lease_ms));
                let generation = rec.generation;
                let encoded = encode_json(&rec)?;
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        encoded,
                    )],
                    output: Some((generation, attempt_id)),
                })
            },
        )
    }

    /// Roll back `mark_bucket_owner_deleting` ONLY for the exact `(bucket_id, generation,
    /// attempt_id)` that failed AND only after the caller confirmed `bucket_id` is still live.
    pub fn restore_bucket_owner_active(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
        attempt_id: u64,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        self.commit_bucket_owner_visibility("authz bucket owner restore CAS contention", || {
            let Some((mut rec, raw)) =
                self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
            else {
                return Ok(CasStep::Done(()));
            };
            if rec.state != BucketOwnerState::Deleting
                || rec.generation != generation
                || rec.attempt_id != Some(attempt_id)
                || rec.bucket_id.as_deref() != Some(bucket_id)
            {
                return Ok(CasStep::Done(()));
            }
            rec.state = BucketOwnerState::Active;
            rec.attempt_id = None;
            rec.lease_expires_at_ms = None;
            let encoded = encode_json(&rec)?;
            Ok(CasStep::Apply {
                changes: vec![AuthRecordMutation::put(
                    key.clone(),
                    RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    encoded,
                )],
                output: (),
            })
        })
    }

    /// Phase 3 of `DeleteBucket`: remove the `Deleting` ownership record ONLY if its
    /// `(bucket_id, generation, attempt_id)` still matches.
    pub fn finalize_delete_bucket_owner(
        &self,
        bucket: &str,
        bucket_id: &str,
        generation: u64,
        attempt_id: u64,
    ) -> Result<()> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "authz bucket owner finalize-delete CAS contention",
            || {
                let Some((rec, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if rec.state != BucketOwnerState::Deleting
                    || rec.generation != generation
                    || rec.attempt_id != Some(attempt_id)
                    || rec.bucket_id.as_deref() != Some(bucket_id)
                {
                    return Ok(CasStep::Done(()));
                }
                Ok(CasStep::Apply {
                    changes: vec![AuthRecordMutation::delete(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    )],
                    output: (),
                })
            },
        )
    }

    fn commit_bucket_owner_visibility<T>(
        &self,
        msg: &'static str,
        mut step: impl FnMut() -> Result<CasStep<T>>,
    ) -> Result<T> {
        let (out, next_epoch) = cas_mutate(&self.resources, DEFAULT_CAS_RETRIES, msg, || {
            Ok(match step()? {
                CasStep::Done(out) => CasStep::Done((out, None)),
                CasStep::Apply {
                    mut changes,
                    output,
                } => {
                    let (next, _, epoch_change) = self.bump_resource_epoch_mutation()?;
                    changes.push(epoch_change);
                    CasStep::Apply {
                        changes,
                        output: (output, Some(next)),
                    }
                }
            })
        })?;
        if let Some(next) = next_epoch {
            self.local_epochs.observe_resource(next);
        }
        Ok(out)
    }

    /// Convenience helper for recording an active bucket ownership entry for a known `bucket_id`.
    pub fn record_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        bucket_id: &str,
    ) -> Result<BucketOwnerRecord> {
        let reserved = self.reserve_bucket_owner(bucket, owner_namespace, None)?;
        let token = reserved
            .creation_token
            .as_deref()
            .ok_or_else(|| Error::Corruption("missing creation token".into()))?;
        self.activate_bucket_owner(bucket, reserved.generation, bucket_id, token)
    }

    /// Load active persistent S3 bucket ownership. Fails closed (`None`) when no record exists or
    /// when the bucket is in `Creating` or `Deleting` state.
    pub fn get_bucket_owner(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        let record = self
            .resources
            .load(&bucket_owner_s3_key(bucket))?
            .map(|raw| decode_json::<BucketOwnerRecord>(&raw))
            .transpose()?;
        Ok(record.filter(|rec| rec.state == BucketOwnerState::Active && rec.bucket_id.is_some()))
    }

    /// Load the raw `BucketOwnerRecord` regardless of lifecycle state (for recovery diagnostics
    /// and tests).
    pub fn get_bucket_owner_record(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        self.resources
            .load(&bucket_owner_s3_key(bucket))?
            .map(|raw| decode_json::<BucketOwnerRecord>(&raw))
            .transpose()
    }
}
