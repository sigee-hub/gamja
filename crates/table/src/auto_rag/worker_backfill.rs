#![forbid(unsafe_code)]
//! Batched generation-aware Auto-RAG backfill staging and metadata commits.
//!
//! Coalesces table chunk writes up to [`MAX_BATCH_WRITE_ITEMS`] and commits per-object
//! `\x82rag_idx/` + `\x82rag_doc/` + `\x82rag_stats/` metadata in bounded KV batches so
//! multi-thousand-object backfills avoid per-object WAL sync serialization while preserving
//! restart idempotency, policy revision fencing, and per-object DLQ error isolation.

use super::{
    indexer::{AutoRagIndexer, IndexObjectRequest, PolicyRevisionSuperseded, apply_batch_ops},
    store::{
        doc_key, encode_doc_meta_inline, encode_stats_inline, encode_tagged_index,
        idx_key_for_generation, load_idx_snap_for_generation, load_stats_snap, stats_key,
    },
    worker::{AutoRagWorker, ExecutedOutcome, WORKER_RMW_LOCKS, policy_rmw_shard},
};
use contracts::{
    auto_rag::{
        AutoRagDocMeta, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, DocChunkIndexRecord,
    },
    table::{BatchWriteOp, BatchWriteReq, BatchWriteTableOps, MAX_BATCH_WRITE_ITEMS, TableId},
};
use model::{Error, Result, io, time::now_ms};

/// Output of planning and committing table chunk writes for one backfill sub-batch.
pub struct StagedBackfillChunk {
    committed: Vec<ExecutedOutcome>,
    pub ok_fallback: u64,
    pub failed: u64,
}

struct BackfillStageCtx<'a> {
    policy: &'a AutoRagPolicy,
    target_table_id: TableId,
    generation: u64,
    record_dlq_on_error: bool,
}

impl AutoRagWorker {
    /// Resolve the target schema once per page for the same derivation check as indexing.
    pub fn backfill_derivation<'a>(
        &self,
        policy: &'a AutoRagPolicy,
        target_table_id: TableId,
    ) -> Result<impl Fn(Option<&str>, &str) -> contracts::auto_rag::DerivationFingerprint + 'a>
    {
        let schema = self.table_target.get_table_schema_by_id(target_table_id)?;
        let cdc = self.fastcdc;
        Ok(move |content_type: Option<&str>, key: &str| {
            let format = super::chunker::ContentFormat::detect(content_type, key);
            contracts::auto_rag::DerivationFingerprint::new(
                policy,
                &schema,
                format as u8,
                Some(cdc),
            )
        })
    }

    /// Look up persisted [`DocChunkIndexRecord`]s for a batch of keys using a single snapshot.
    pub fn get_index_records_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_keys: &[&str],
    ) -> Result<Vec<Option<DocChunkIndexRecord>>> {
        let snap = self.engine.store().snapshot()?;
        let slab = self.engine.slab_port();
        let mut out = Vec::with_capacity(object_keys.len());
        for &key in object_keys {
            out.push(load_idx_snap_for_generation(
                &snap,
                slab.as_ref(),
                policy_id,
                generation,
                bucket,
                key,
            )?);
        }
        Ok(out)
    }

    /// Plan, embed, and write chunk rows for a sub-batch of backfill `Put` events into
    /// `(target_table_id, generation)`, packing [`BatchWriteOp`]s up to [`MAX_BATCH_WRITE_ITEMS`].
    ///
    /// Returns staged metadata records to be committed via
    /// [`Self::commit_backfill_meta_for_generation`]. Any multi-object batch write failure falls
    /// back to per-object [`Self::process_event_for_generation`] to preserve DLQ isolation.
    pub fn stage_backfill_chunk_for_generation(
        &self,
        policy: &AutoRagPolicy,
        items: Vec<(AutoRagObjectEvent, Option<DocChunkIndexRecord>)>,
        target_table_id: TableId,
        generation: u64,
        record_dlq_on_error: bool,
    ) -> Result<StagedBackfillChunk> {
        io::with_class(io::Class::Background, || {
            let mut result = StagedBackfillChunk {
                committed: Vec::with_capacity(items.len()),
                ok_fallback: 0,
                failed: 0,
            };
            if items.is_empty() {
                return Ok(result);
            }
            let schema = self.table_target.get_table_schema_by_id(target_table_id)?;
            let indexer = AutoRagIndexer::new(
                self.table_target.as_ref(),
                self.embedder.as_ref(),
                self.fastcdc,
            )
            .with_embed_batch_size(self.embed_batch_size);

            let ctx = BackfillStageCtx {
                policy,
                target_table_id,
                generation,
                record_dlq_on_error,
            };
            let mut pending: Vec<(AutoRagObjectEvent, Vec<BatchWriteOp>, ExecutedOutcome)> =
                Vec::new();
            let mut pending_ops = 0usize;

            for (event, prev) in items {
                let planned =
                    match Self::plan_put_event(&indexer, policy, &event, prev.as_ref(), &schema) {
                        Ok(pair) => pair,
                        Err(err) if PolicyRevisionSuperseded::is_err(&err) => return Err(err),
                        Err(err) => {
                            self.handle_stage_error(policy, &event, &err, record_dlq_on_error)?;
                            result.failed = result.failed.saturating_add(1);
                            continue;
                        }
                    };
                let (ops, outcome) = planned;
                if ops.is_empty() {
                    result.committed.push(outcome);
                    continue;
                }
                if ops.len() > MAX_BATCH_WRITE_ITEMS {
                    self.flush_staged_group(&ctx, &mut pending, &mut pending_ops, &mut result)?;
                    match apply_batch_ops(self.table_target.as_ref(), schema.id, ops) {
                        Ok(()) => {
                            result.committed.push(outcome);
                        }
                        Err(err) if PolicyRevisionSuperseded::is_err(&err) => return Err(err),
                        Err(err) => {
                            self.handle_stage_error(policy, &event, &err, record_dlq_on_error)?;
                            result.failed = result.failed.saturating_add(1);
                        }
                    }
                    continue;
                }
                if pending_ops + ops.len() > MAX_BATCH_WRITE_ITEMS {
                    self.flush_staged_group(&ctx, &mut pending, &mut pending_ops, &mut result)?;
                }
                pending_ops = pending_ops.saturating_add(ops.len());
                pending.push((event, ops, outcome));
            }

            self.flush_staged_group(&ctx, &mut pending, &mut pending_ops, &mut result)?;
            Ok(result)
        })
    }

    /// Commit `\x82rag_idx/`, `\x82rag_doc/`, and `\x82rag_stats/` metadata for staged backfill
    /// chunks in bounded KV transactions under a single per-policy RMW lock acquisition per batch.
    pub fn commit_backfill_meta_for_generation(
        &self,
        policy: &AutoRagPolicy,
        chunks: Vec<StagedBackfillChunk>,
        generation: u64,
    ) -> Result<u64> {
        io::with_class(io::Class::Background, || {
            let total: usize = chunks.iter().map(|c| c.committed.len()).sum();
            if total == 0 {
                return Ok(0);
            }
            let limits = self.engine.store().limits().write_limit();
            let max_items_per_tx = (limits.operations / 4).clamp(16, 256);
            let max_bytes_per_tx = (limits.bytes / 4).max(64 * 1024);

            let mut all_items = Vec::with_capacity(total);
            for chunk in chunks {
                all_items.extend(chunk.committed);
            }
            let committed_count = all_items.len() as u64;
            let skey = stats_key(&policy.policy_id);
            let mut idx = 0usize;

            while idx < all_items.len() {
                let mut batch = Vec::new();
                let mut est_bytes = 0usize;
                while idx < all_items.len() && batch.len() < max_items_per_tx {
                    let outcome = &all_items[idx];
                    let Some(rec) = outcome.new_record.as_ref() else {
                        idx += 1;
                        continue;
                    };
                    let idx_k = idx_key_for_generation(
                        &policy.policy_id,
                        generation,
                        &rec.bucket,
                        &rec.object_key,
                    );
                    let doc_k = doc_key(&policy.policy_id, generation, &rec.object_key);
                    let encoded_rec = encode_tagged_index(rec)?;
                    let sync_ms = rec.updated_at_ms.max(now_ms());
                    let encoded_doc = encode_doc_meta_inline(&AutoRagDocMeta {
                        etag: rec.source_etag.clone(),
                        indexed_at_ms: sync_ms,
                    })?;
                    let entry_bytes = idx_k.len() + doc_k.len() + encoded_doc.len() + 256;
                    if !batch.is_empty() && est_bytes + entry_bytes > max_bytes_per_tx {
                        break;
                    }
                    est_bytes += entry_bytes;
                    batch.push((
                        idx_k,
                        doc_k,
                        encoded_rec,
                        encoded_doc,
                        outcome.indexed_chunks,
                        outcome.skipped_unchanged_chunks,
                        sync_ms,
                    ));
                    idx += 1;
                }
                if batch.is_empty() {
                    continue;
                }

                let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&policy.policy_id)].lock();
                self.engine.commit_auto_rag_tx(|tx| {
                    let snap = tx
                        .snapshot_ref()
                        .ok_or_else(|| Error::backend_message("auto-rag snapshot unavailable"))?;
                    let mut stats = load_stats_snap(snap, &policy.policy_id)?;
                    for (
                        idx_k,
                        doc_k,
                        payload,
                        doc_bytes,
                        indexed_chunks,
                        skipped_chunks,
                        sync_ms,
                    ) in batch
                    {
                        stats.indexed_objects = stats.indexed_objects.saturating_add(1);
                        stats.indexed_chunks = stats.indexed_chunks.saturating_add(indexed_chunks);
                        stats.skipped_unchanged_chunks = stats
                            .skipped_unchanged_chunks
                            .saturating_add(skipped_chunks);
                        stats.last_sync_ms = stats.last_sync_ms.max(sync_ms);

                        let old_idx = tx.get(&idx_k)?;
                        let stored = payload.store_tx(tx, old_idx.as_deref())?;
                        tx.put_auto_rag_kv(&idx_k, stored)?;
                        tx.put_auto_rag_kv(&doc_k, doc_bytes)?;
                    }
                    let encoded_stats = encode_stats_inline(&stats)?;
                    tx.put_auto_rag_kv(&skey, encoded_stats)
                })?;
            }
            Ok(committed_count)
        })
    }

    fn plan_put_event(
        indexer: &AutoRagIndexer<'_>,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        prev: Option<&DocChunkIndexRecord>,
        schema: &contracts::table::TableSchema,
    ) -> Result<(Vec<BatchWriteOp>, ExecutedOutcome)> {
        event.validate()?;
        if event.kind != AutoRagEventKind::Put
            || (event.payload.is_none() && event.source_chunks.is_none())
        {
            return Err(Error::InvalidArgument(
                "Auto-RAG backfill Put event requires payload or source_chunks".into(),
            ));
        }
        let req = IndexObjectRequest {
            policy,
            bucket: &event.bucket,
            object_key: &event.object_key,
            etag: event.etag.as_deref(),
            content_type: event.content_type.as_deref(),
            payload: event.payload.as_deref().unwrap_or(&[]),
            exact_source_chunks: event.source_chunks.as_deref(),
            prev_record: prev,
            now_ms: event.timestamp_ms.max(now_ms()),
        };
        let (ops, res) = indexer.plan_object_write_ops(req, schema)?;
        Ok((
            ops,
            ExecutedOutcome {
                new_record: Some(res.record),
                indexed_chunks: res.indexed_chunks,
                skipped_unchanged_chunks: res.skipped_unchanged_chunks,
                deleted_chunks: 0,
            },
        ))
    }

    fn handle_stage_error(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        err: &Error,
        record_dlq_on_error: bool,
    ) -> Result<()> {
        if record_dlq_on_error {
            let _guard = self.worker_lock.lock();
            let _ = self.record_policy_error_locked(policy, event, err)?;
        }
        Ok(())
    }

    fn flush_staged_group(
        &self,
        ctx: &BackfillStageCtx<'_>,
        pending: &mut Vec<(AutoRagObjectEvent, Vec<BatchWriteOp>, ExecutedOutcome)>,
        pending_ops: &mut usize,
        result: &mut StagedBackfillChunk,
    ) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let group = std::mem::take(pending);
        let op_count = std::mem::take(pending_ops);
        let mut flat_ops = Vec::with_capacity(op_count);
        for (_, ops, _) in &group {
            flat_ops.extend(ops.iter().cloned());
        }
        let req = BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: ctx.target_table_id,
                ops: flat_ops,
            }],
        };
        match self.table_target.batch_write(&req) {
            Ok(resp) if resp.unprocessed.is_empty() => {
                for (_, _, outcome) in group {
                    result.committed.push(outcome);
                }
                Ok(())
            }
            Ok(_) | Err(_) => {
                for (event, _, _) in group {
                    let outcome = self.process_event_for_generation(
                        ctx.policy,
                        &event,
                        Some(ctx.target_table_id),
                        ctx.generation,
                        ctx.record_dlq_on_error,
                    )?;
                    if outcome.succeeded {
                        result.ok_fallback = result.ok_fallback.saturating_add(1);
                    } else {
                        result.failed = result.failed.saturating_add(1);
                    }
                }
                Ok(())
            }
        }
    }
}
