#![forbid(unsafe_code)]
//! Resumable key-ordered bucket backfill, generation `n -> n+1` reindex with atomic catalog swap,
//! bounded concurrency (default 4 per bucket), drain-gated retirement, and periodic 6h reconcile.

use super::{
    reader::{AutoRagListedObject, AutoRagObjectReader},
    runtime::AutoRagRuntime,
};
use contracts::{
    auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, BucketAutoIndexJobRecord,
        DocChunkIndexRecord, GenerationRetirement, MAX_AUTO_RAG_OBJECT_BYTES, PendingGeneration,
        RetiringGeneration, auto_index_legacy_table_not_owned,
    },
    table::{MAX_BATCH_WRITE_ITEMS, TableId, TableName},
};
use model::{Error, Result, exec::global_fanout_pool, io, time::now_ms};
use std::sync::Arc;
use table::auto_rag::{AutoRagWorker, PolicyRevisionSuperseded, StagedBackfillChunk};

/// Default listing page size per backfill checkpoint step.
pub const DEFAULT_BACKFILL_PAGE_LIMIT: usize = 64;

pub(super) enum BucketBinding {
    Active,
    Recovered,
    Broken(Error),
}

impl AutoRagRuntime {
    /// Execute one bounded backfill / generation-reindex / retirement-drain / periodic-reconcile
    /// step across all persisted bucket auto-index jobs under `io::Class::Background`.
    pub fn step_bucket_jobs(&self, page_limit: usize) -> Result<usize> {
        let _guard = self.process_lock.lock();
        self.step_bucket_jobs_locked(page_limit)
    }

    pub(super) fn step_bucket_jobs_locked(&self, page_limit: usize) -> Result<usize> {
        if self.enrolled {
            return Ok(0);
        }
        io::with_class(io::Class::Background, || {
            let jobs = self.zero_egress_worker().list_bucket_jobs()?;
            let mut work_done = 0usize;
            let mut first_error = None;
            for job in jobs {
                match self.advance_single_job(job, page_limit) {
                    Ok(work) => work_done = work_done.saturating_add(work),
                    Err(err) => {
                        first_error.get_or_insert(err);
                    }
                }
            }
            first_error.map_or(Ok(work_done), Err)
        })
    }

    /// Drive all pending backfills and generation swaps to completion (useful for deterministic tests).
    pub fn drain_bucket_jobs(&self, page_limit: usize) -> Result<usize> {
        let mut total = 0usize;
        loop {
            let n = self.step_bucket_jobs(page_limit)?;
            total = total.saturating_add(n);
            if n == 0 {
                return Ok(total);
            }
        }
    }

    fn advance_single_job(
        &self,
        mut job: BucketAutoIndexJobRecord,
        page_limit: usize,
    ) -> Result<usize> {
        let mut work = 0usize;
        let now = now_ms();

        let expected_epoch = *self.policy_gate.read();
        let Some(policy) = self.get_policy(&job.policy_id)? else {
            return Ok(work);
        };
        match self.recover_bucket_binding(&policy, &mut job)? {
            BucketBinding::Active => {}
            BucketBinding::Recovered => return Ok(1),
            BucketBinding::Broken(_) => return Ok(0),
        }

        work += self.drain_retired_generations(&mut job, now)?;

        if !policy.enabled {
            return Ok(work);
        }

        let Some(reader_arc) = self.reader.load_full() else {
            return Ok(work);
        };
        let reader = Arc::clone(reader_arc.as_ref());

        // 2. Prioritize pending generation `n+1` reindex (writing to hidden table while `n` serves queries).
        if let Some(mut pending) = job.pending_generation.clone() {
            let page_sz = page_limit.max(1);
            let (objects, next_cursor) = reader.list_objects(
                &job.bucket,
                "",
                pending.cursor_after_key.as_deref(),
                page_sz,
            )?;
            let worker = Arc::new(self.worker_for_policy(&policy, expected_epoch)?);
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                &objects,
                (pending.table_id, pending.generation),
                false,
            )?;
            if fail_count > 0 {
                // Keep this page's checkpoint until all eligible objects are indexed.
                // Matching ETags skip writes already committed by a partial attempt.
                if pending.failed != fail_count {
                    pending.failed = fail_count;
                    job.pending_generation = Some(pending);
                    job.updated_at_ms = now_ms();
                    self.zero_egress_worker().put_bucket_job(&job)?;
                }
                return Ok(work);
            }
            pending.failed = 0;
            pending.indexed = pending.indexed.saturating_add(ok_count);
            work = work.saturating_add(ok_count as usize);
            let next = next_cursor.or_else(|| {
                (objects.len() >= page_sz).then(|| objects.last().map(|o| o.key.clone()))?
            });
            pending.cursor_after_key = next
                .clone()
                .or_else(|| objects.last().map(|obj| obj.key.clone()))
                .or(pending.cursor_after_key);
            pending.pending = u64::from(next.is_some());
            job.pending_generation = Some(pending.clone());
            job.updated_at_ms = now_ms();
            self.zero_egress_worker().put_bucket_job(&job)?;
            if next.is_some() {
                return Ok(work.max(1));
            }

            // Dispatch cannot interleave between the final empty check and
            // binding. Errors leave the marker durable and the old table live.
            if !catch_up_page(&policy, &worker, reader.as_ref(), &pending, page_sz)? {
                return Ok(work.max(1));
            }

            let table_name = TableName::parse(&job.target_table)?;
            self.catalog_port().swap_table_generation(
                &table_name,
                job.active_table_id,
                pending.table_id,
                &|| self.generation_activation_time().max(job.activated_at),
            )?;
            self.checkpoint_generation_swap(&mut job, pending)?;
            return Ok(work.max(1));
        }

        // 3. Initial resumable backfill into active generation `0`.
        if !job.backfill_done {
            let page_sz = page_limit.max(1);
            let (objects, next_cursor) = reader.list_objects(
                &job.bucket,
                "",
                job.backfill_cursor_after_key.as_deref(),
                page_sz,
            )?;
            let worker = Arc::new(self.worker_for_policy(&policy, expected_epoch)?);
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                &objects,
                (job.active_table_id, job.active_generation),
                !job.owned,
            )?;
            job.backfill_indexed = job.backfill_indexed.saturating_add(ok_count);
            job.backfill_failed = job.backfill_failed.saturating_add(fail_count);
            work = work.saturating_add((ok_count + fail_count) as usize);

            if let Some(next_key) = next_cursor.or_else(|| {
                (objects.len() >= page_sz).then(|| objects.last().map(|o| o.key.clone()))?
            }) {
                job.backfill_cursor_after_key = Some(next_key);
                job.backfill_pending = 1;
            } else {
                job.backfill_cursor_after_key = objects
                    .last()
                    .map(|o| o.key.clone())
                    .or(job.backfill_cursor_after_key);
                job.backfill_pending = 0;
                job.backfill_done = true;
            }
            job.updated_at_ms = now_ms();
            self.zero_egress_worker().put_bucket_job(&job)?;
            return Ok(work.max(usize::from(!job.backfill_done || !objects.is_empty())));
        }

        // 4. Periodic 6h reconciliation once backfill is complete.
        let interval = self.reconcile_interval_ms();
        let baseline = job.last_reconciled_ms.unwrap_or(job.updated_at_ms);
        if interval > 0 && now.saturating_sub(baseline) >= interval {
            let report = self.reconcile_bucket_locked(&job.bucket)?;
            work = work.saturating_add(
                (report.enqueued_missing_or_stale + report.deleted_orphans) as usize,
            );
        }

        Ok(work)
    }

    /// Recover a committed generation binding before relying on the job for writes.
    /// The caller serializes job mutations via the process lock.
    pub(super) fn recover_bucket_binding(
        &self,
        policy: &AutoRagPolicy,
        job: &mut BucketAutoIndexJobRecord,
    ) -> Result<BucketBinding> {
        if job.target_table != policy.target_table
            || job.policy_id != policy.policy_id
            || job.bucket != policy.source_bucket
        {
            return Ok(BucketBinding::Broken(Error::conflict(
                "bucket auto-index job does not match policy",
            )));
        }
        let name = TableName::parse(&job.target_table)?;
        let binding = match self.catalog_port().get_table_by_name(&name) {
            Ok(binding) => binding,
            Err(Error::NotFound) => return Ok(BucketBinding::Broken(Error::NotFound)),
            Err(err) => return Err(err),
        };
        if let Some(pending) = job.pending_generation.clone() {
            if binding.id == pending.table_id {
                self.checkpoint_generation_swap(job, pending)?;
                return Ok(BucketBinding::Recovered);
            }
            // The destination commit can succeed before the router publishes its name cache.
            // Its durable stamp still wins when this process observes the old cached binding.
            if binding.id == job.active_table_id {
                use super::catalog_port::GenerationActivation;
                match self
                    .catalog_port()
                    .read_generation_activation(pending.table_id)
                {
                    GenerationActivation::Activated(_) => {
                        self.checkpoint_generation_swap(job, pending)?;
                        return Ok(BucketBinding::Recovered);
                    }
                    GenerationActivation::NotActivated => {}
                    // Keep the event queued until the committed binding can be proven.
                    GenerationActivation::Unavailable(error) => return Err(error),
                }
            }
        }
        if binding.id != job.active_table_id {
            return Ok(BucketBinding::Broken(Error::conflict(
                "bucket auto-index table binding changed",
            )));
        }
        Ok(BucketBinding::Active)
    }

    fn checkpoint_generation_swap(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        pending: PendingGeneration,
    ) -> Result<()> {
        if !job.owned {
            return Err(auto_index_legacy_table_not_owned(&job.target_table));
        }
        let activated_at = self
            .catalog_port()
            .get_table_generation(pending.table_id)?
            .filter(|meta| meta.n == pending.generation)
            .and_then(|meta| meta.activated_at_ms)
            .ok_or_else(|| {
                Error::corruption(
                    "committed generation swap is missing durable activation timestamp",
                )
            })?;
        self.catalog_port().finish_generation_swap(
            &TableName::parse(&job.target_table)?,
            job.active_table_id,
            pending.table_id,
        )?;
        let checkpoint_at = now_ms();
        let drain_until_ms = checkpoint_at.saturating_add(self.generation_drain_ms());
        job.retiring_generations.push(RetiringGeneration {
            generation: job.active_generation,
            table_id: job.active_table_id,
            activated_at: Some(job.activated_at),
            owned: true,
            state: GenerationRetirement::Pending,
            swapped_at_ms: activated_at,
            drain_until_ms,
        });
        job.activated_at = activated_at;
        job.active_generation = pending.generation;
        job.active_table_id = pending.table_id;
        job.active_provider_fingerprint = pending.provider_fingerprint;
        job.backfill_indexed = pending.indexed;
        job.backfill_failed = pending.failed;
        job.backfill_pending = 0;
        job.backfill_done = true;
        job.pending_generation = None;
        job.updated_at_ms = checkpoint_at;
        self.zero_egress_worker().put_bucket_job(job)
    }

    fn index_backfill_page(
        &self,
        policy: &AutoRagPolicy,
        worker: &Arc<AutoRagWorker>,
        reader: &Arc<dyn AutoRagObjectReader>,
        objects: &[AutoRagListedObject],
        target: (TableId, u64),
        preserve_existing: bool,
    ) -> Result<(u64, u64)> {
        let (target_table_id, generation) = target;
        let matched: Vec<AutoRagListedObject> = objects
            .iter()
            .filter(|o| policy.matches_object(&policy.source_bucket, &o.key))
            .cloned()
            .collect();
        if matched.is_empty() {
            return Ok((0, 0));
        }

        let derivation = worker.backfill_derivation(policy, target_table_id)?;
        let key_refs: Vec<&str> = matched.iter().map(|o| o.key.as_str()).collect();
        let existing = worker.get_index_records_for_generation(
            &policy.policy_id,
            generation,
            &policy.source_bucket,
            &key_refs,
        )?;
        let mut ok_total = 0u64;
        let mut fail_total = 0u64;
        let mut pending: Vec<(AutoRagListedObject, Option<DocChunkIndexRecord>)> =
            Vec::with_capacity(matched.len());
        for (obj, prev) in matched.into_iter().zip(existing) {
            if prev.as_ref().is_some_and(|p| {
                p.derivation == Some(derivation(obj.content_type.as_deref(), &obj.key))
                    && (preserve_existing
                        || (obj.size <= policy.max_object_bytes
                            && p.source_etag.as_deref() == Some(obj.etag.as_str())))
            }) {
                ok_total = ok_total.saturating_add(1);
            } else if obj.size <= policy.max_object_bytes || prev.is_some() {
                pending.push((obj, prev));
            }
        }
        if pending.is_empty() {
            return Ok((ok_total, fail_total));
        }

        // Use each read's enforced maximum, since objects may grow after listing.
        let (concurrency, per_batch) =
            backfill_batch_limits(policy.max_object_bytes, self.backfill_concurrency());
        let mut chunks = Vec::with_capacity(pending.len().div_ceil(per_batch));
        let mut iter = pending.into_iter();
        loop {
            let chunk: Vec<_> = iter.by_ref().take(per_batch).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(chunk);
        }

        let mut staged_all: Vec<StagedBackfillChunk> = Vec::with_capacity(chunks.len());
        let mut chunk_iter = chunks.into_iter();
        loop {
            let wave: Vec<_> = chunk_iter.by_ref().take(concurrency).collect();
            if wave.is_empty() {
                break;
            }
            if wave.len() == 1 || concurrency == 1 {
                for sub_batch in wave {
                    let (staged, read_fail) = stage_backfill_sub_batch(
                        policy,
                        worker.as_ref(),
                        reader.as_ref(),
                        sub_batch,
                        target_table_id,
                        generation,
                    )?;
                    ok_total = ok_total.saturating_add(staged.ok_fallback);
                    fail_total = fail_total
                        .saturating_add(read_fail)
                        .saturating_add(staged.failed);
                    staged_all.push(staged);
                }
            } else {
                let policy_arc = Arc::new(policy.clone());
                let worker_arc = Arc::clone(worker);
                let reader_arc = Arc::clone(reader);
                let results = global_fanout_pool().map(wave, move |sub_batch| {
                    stage_backfill_sub_batch(
                        &policy_arc,
                        worker_arc.as_ref(),
                        reader_arc.as_ref(),
                        sub_batch,
                        target_table_id,
                        generation,
                    )
                })?;
                for res in results {
                    let (staged, read_fail) = res?;
                    ok_total = ok_total.saturating_add(staged.ok_fallback);
                    fail_total = fail_total
                        .saturating_add(read_fail)
                        .saturating_add(staged.failed);
                    staged_all.push(staged);
                }
            }
        }

        let meta_committed =
            worker.commit_backfill_meta_for_generation(policy, staged_all, generation)?;
        ok_total = ok_total.saturating_add(meta_committed);
        Ok((ok_total, fail_total))
    }
}

pub(super) fn backfill_batch_limits(max_object_bytes: u64, concurrency: usize) -> (usize, usize) {
    let slots = (MAX_AUTO_RAG_OBJECT_BYTES / max_object_bytes).max(1) as usize;
    let concurrency = concurrency.min(slots);
    (
        concurrency,
        (slots / concurrency).min(MAX_BATCH_WRITE_ITEMS),
    )
}

fn stage_backfill_sub_batch(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    sub_batch: Vec<(AutoRagListedObject, Option<DocChunkIndexRecord>)>,
    target_table_id: TableId,
    generation: u64,
) -> Result<(StagedBackfillChunk, u64)> {
    let mut events = Vec::with_capacity(sub_batch.len());
    let mut read_fail = 0u64;
    for (obj, prev) in sub_batch {
        let ts = now_ms();
        let read = if obj.size > policy.max_object_bytes {
            Ok(None)
        } else {
            reader.read_object(
                &policy.source_bucket,
                &obj.key,
                None,
                policy.max_object_bytes,
            )
        };
        let (kind, payload) = match read {
            Ok(Some(bytes)) => (AutoRagEventKind::Put, Some(bytes)),
            Ok(None) | Err(Error::NotFound) => {
                if prev.is_none() {
                    continue;
                }
                (AutoRagEventKind::Delete, None)
            }
            Err(err) => {
                let evt = AutoRagObjectEvent {
                    event_id: super::runtime::synthetic_event_id()?,
                    kind: AutoRagEventKind::Put,
                    bucket: policy.source_bucket.clone(),
                    object_key: obj.key,
                    etag: Some(obj.etag),
                    content_type: obj.content_type,
                    timestamp_ms: ts,
                    payload: None,
                    source_chunks: None,
                };
                if generation == 0 {
                    let _ = worker.record_policy_failure(policy, &evt, &err);
                }
                read_fail = read_fail.saturating_add(1);
                continue;
            }
        };
        let evt = AutoRagObjectEvent {
            event_id: super::runtime::synthetic_event_id()?,
            kind,
            bucket: policy.source_bucket.clone(),
            object_key: obj.key,
            etag: Some(obj.etag),
            content_type: obj.content_type,
            timestamp_ms: ts,
            payload,
            source_chunks: None,
        };
        if kind == AutoRagEventKind::Delete {
            let outcome = worker.process_event_for_generation(
                policy,
                &evt,
                Some(target_table_id),
                generation,
                generation == 0,
            )?;
            read_fail = read_fail.saturating_add(u64::from(!outcome.succeeded));
        } else {
            events.push((evt, prev));
        }
    }
    match worker.stage_backfill_chunk_for_generation(
        policy,
        events,
        target_table_id,
        generation,
        generation == 0,
    ) {
        Ok(staged) => Ok((staged, read_fail)),
        Err(err) if PolicyRevisionSuperseded::is_err(&err) => Err(err),
        Err(err) => Err(err),
    }
}

/// Re-read current source state, coalescing multiple changes to the same key.
/// A full page needs another step to prove the work list is empty.
fn catch_up_page(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    pending: &PendingGeneration,
    limit: usize,
) -> Result<bool> {
    let keys = worker.dirty_generation_keys(&policy.policy_id, pending.generation, limit)?;
    let done = keys.len() < limit;
    let bucket = &policy.source_bucket;
    for key in keys {
        // The exact key precedes every longer key sharing its prefix.
        let (page, _) = reader.list_objects(bucket, &key, None, 1)?;
        let object = page.into_iter().next().filter(|obj| obj.key == key);
        let payload = match &object {
            Some(obj) if obj.size <= policy.max_object_bytes => {
                match reader.read_object(bucket, &key, None, policy.max_object_bytes) {
                    Ok(bytes) => bytes,
                    Err(Error::NotFound) => None,
                    Err(err) => return Err(err),
                }
            }
            _ => None,
        };
        let timestamp_ms = now_ms();
        let event = AutoRagObjectEvent {
            event_id: format!("catch-up-{}-{timestamp_ms}", pending.generation),
            kind: if payload.is_some() {
                AutoRagEventKind::Put
            } else {
                AutoRagEventKind::Delete
            },
            bucket: bucket.clone(),
            object_key: key,
            etag: object.as_ref().map(|obj| obj.etag.clone()),
            content_type: object.and_then(|obj| obj.content_type),
            timestamp_ms,
            payload,
            source_chunks: None,
        };
        worker.repair_pending_object(policy, pending, &event)?;
    }
    Ok(done)
}
