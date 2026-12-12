//! Two-phase commit (`Prepare` / `Commit` / `Abort`), bounded TTL GC reaper, and single-node `TransactWriteItems`.

mod actions;
mod gc;
#[cfg(test)]
mod tests;

pub use self::gc::{TX_DONE_TTL_MS, TX_TOKEN_TTL_MS};

use self::actions::{PlannedAction, extract_action_key, plan_action};
use self::gc::{
    abort_prepared_record_tx, decode_done_marker, decode_token_record, delete_done_marker_tx,
    encode_token_record, gc_prepare_key, gc_token_key, sweep_expired_2pc_state_impl, tx_done_key,
    tx_token_key, write_done_marker_tx,
};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{PreparedTxRecord, decode_lock_holder, encode_lock_holder, hash_opt_item},
        projection::{enforce_split_range_tx, load_row_preimage_tx},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, PartitionId, PrepareTransactReq, PrepareTransactResp,
    TABLE_KEY_PREFIX, TableConflict, TableId, TransactId, TransactWriteAction, TransactWriteReq,
    TransactWriteResp, hash_transact_write_req,
};
use model::{Error, Result};
use std::collections::BTreeSet;

/// Default 2PC prepared-item lock lease TTL (30 seconds).
pub const DEFAULT_2PC_LOCK_TTL_MS: u64 = 30_000;

/// Maximum configurable 2PC prepared-item lock lease TTL (5 minutes).
pub const MAX_2PC_LOCK_TTL_MS: u64 = 300_000;

enum PrepareOutcome {
    Ready(PrepareTransactResp),
    ExpiredAborted,
}

enum CommitOutcome {
    AlreadyCommitted,
    Committed(TableId),
    ExpiredAborted,
}

fn stage_commit_decision(
    tx: &mut TableWriteTx,
    rec: &PreparedTxRecord,
    rec_key: &[u8],
    now_ms: u64,
) -> Result<()> {
    tx.delete(&rec.lock_key)?;
    PreparedTxRecord::delete_tx(tx, rec_key)?;
    tx.delete(&gc_prepare_key(
        rec.expires_at_ms,
        rec.tx_id,
        rec.partition_id,
    )?)?;
    write_done_marker_tx(tx, rec.tx_id, rec.partition_id, rec.table_id, true, now_ms)
}

fn table_id_from_row_key(r_key: &[u8]) -> TableId {
    if r_key.len() >= TABLE_KEY_PREFIX.len() + 8
        && r_key.starts_with(TABLE_KEY_PREFIX)
        && let Ok(id) =
            model::binary::read_u64_be(&r_key[TABLE_KEY_PREFIX.len()..TABLE_KEY_PREFIX.len() + 8])
        && id != 0
    {
        return TableId(id);
    }
    TableId(1)
}

/// Enforces that `r_key` has no active 2PC prepare lock held by another transaction at `now_ms`.
///
/// If a lock exists for another `(holder_tx_id, holder_partition_id)`, loads its `PreparedTxRecord`:
/// - If `now_ms >= rec.expires_at_ms` (or the prepared record is missing/already aborted),
///   atomically aborts and reclaims the expired lock inside `tx` by deleting `lock_key`,
///   `rec_key`, and its `2pc_gc/` index key, and writing `2pc_done = [0, now_ms]` + `2pc_gc/`
///   so any late `Commit` from the dead coordinator fails closed with
///   [`TableConflict::TransactionAborted`].
/// - If the lock is still active (`now_ms < rec.expires_at_ms`), returns
///   [`TableConflict::ItemLocked`].
pub(crate) fn enforce_no_active_2pc_lock(
    tx: &mut TableWriteTx,
    r_key: &[u8],
    current_holder: Option<(TransactId, PartitionId)>,
    now_ms: u64,
) -> Result<()> {
    let lock_key = PreparedTxRecord::global_lock_key(r_key)?;
    let Some((holder_tx_id, holder_partition_id)) = tx.with_value(&lock_key, decode_lock_holder)?
    else {
        return Ok(());
    };
    if current_holder == Some((holder_tx_id, holder_partition_id)) {
        return Ok(());
    }

    let holder_rec_key = PreparedTxRecord::global_record_key(holder_tx_id, holder_partition_id)?;
    let holder_done_key = tx_done_key(holder_tx_id, holder_partition_id)?;
    if tx
        .with_value(&holder_done_key, decode_done_marker)?
        .is_some()
    {
        tx.delete(&lock_key)?;
        if let Some(rec) = PreparedTxRecord::load_tx(tx, &holder_rec_key)? {
            PreparedTxRecord::delete_tx(tx, &holder_rec_key)?;
            tx.delete(&gc_prepare_key(
                rec.expires_at_ms,
                holder_tx_id,
                holder_partition_id,
            )?)?;
        }
        return Ok(());
    }

    match PreparedTxRecord::load_tx(tx, &holder_rec_key)? {
        Some(rec) if now_ms < rec.expires_at_ms => Err(TableConflict::ItemLocked.into()),
        Some(rec) => {
            let expected_holder = encode_lock_holder(holder_tx_id, holder_partition_id);
            abort_prepared_record_tx(tx, &rec, &holder_rec_key, &expected_holder, now_ms)?;
            Ok(())
        }
        None => {
            tx.delete(&lock_key)?;
            write_done_marker_tx(
                tx,
                holder_tx_id,
                holder_partition_id,
                table_id_from_row_key(r_key),
                false,
                now_ms,
            )?;
            Ok(())
        }
    }
}

impl TableEngine {
    /// Caller holds the table write shard. The durable row locks double as the
    /// DDL fence, including after restart, until commit or abort removes them.
    pub(super) fn ensure_no_prepared_rows(&self, id: TableId) -> Result<()> {
        let prefix = PreparedTxRecord::global_lock_key(&keys::row_prefix(id)?)?;
        if !self
            .store
            .snapshot()?
            .scan_prefix(&prefix, None, 1)?
            .entries
            .is_empty()
        {
            return Err(TableConflict::ItemLocked.into());
        }
        Ok(())
    }

    /// Sweeps up to `batch_limit` expired 2PC records (`2pc/` prepare locks, `2pc_done/`
    /// decision tombstones, and 10-minute `tx_token/` idempotency entries) in `O(expired)` via
    /// the time-ordered `2pc_gc/<expires_at_ms>/` index.
    pub fn sweep_expired_2pc_state_once(&self, batch_limit: usize) -> Result<usize> {
        sweep_expired_2pc_state_impl(self, batch_limit)
    }

    pub(crate) fn transact_write_impl(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        req.validate()?;
        for action in &req.items {
            self.bridge.before_write(&WriteContext {
                table_id: action.table_id(),
                kind: WriteOpKind::TransactWrite,
            })?;
        }

        let token_entry = req
            .client_request_token
            .as_deref()
            .map(|token| -> Result<(&str, Vec<u8>, [u8; 32])> {
                Ok((token, tx_token_key(token)?, hash_transact_write_req(req)?))
            })
            .transpose()?;
        let primary_tid = req.items[0].table_id();
        let primary_ctx = WriteContext {
            table_id: primary_tid,
            kind: WriteOpKind::TransactWrite,
        };

        let table_ids: Vec<TableId> = req
            .items
            .iter()
            .map(TransactWriteAction::table_id)
            .collect();
        let committed_at_ms = self
            .execute_write_tx_multi(&table_ids, primary_tid, &primary_ctx, |tx| {
                self.limit_table_write_ops(tx)?;
                let now_ms = (self.now_ms)();
                if let Some((token, tk, req_digest)) = &token_entry
                    && let Some((stored_digest, ts)) = tx.with_value(tk, decode_token_record)?
                {
                    let expires_at_ms = ts.saturating_add(TX_TOKEN_TTL_MS);
                    if now_ms < expires_at_ms {
                        if &stored_digest != req_digest {
                            return Err(TableConflict::ClientRequestTokenReused.into());
                        }
                        return Ok(ts);
                    }
                    // Token window (10 minutes) elapsed: retire stale GC key and allow clean reuse.
                    tx.delete(&gc_token_key(expires_at_ms, token)?)?;
                }

                let mut seen_row_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
                for action in &req.items {
                    let table_id = action.table_id();
                    let schema = self.get_table_schema_for_write(tx, table_id)?;
                    let key = extract_action_key(action, &schema)?;
                    let r_key = keys::row_key(table_id, &key)?;
                    if seen_row_keys.contains(&r_key) {
                        return Err(Error::InvalidArgument(
                            "TransactWriteItems cannot target the same item key twice".into(),
                        ));
                    }
                    enforce_split_range_tx(tx, table_id, &key.pk)?;
                    enforce_no_active_2pc_lock(tx, &r_key, None, now_ms)?;
                    let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
                    seen_row_keys.insert(r_key);
                    let image = plan_action(action, &schema, &key, old.logical_item())?;
                    PlannedAction {
                        action,
                        update_image: image.as_ref(),
                        key: &key,
                        old: &old,
                    }
                    .project(tx, &schema, self.default_partition_id, now_ms)?;
                }

                if let Some((token, tk, req_digest)) = &token_entry {
                    let val = encode_token_record(req_digest, now_ms);
                    tx.put(tk, &val)?;
                    let expires_at_ms = now_ms.saturating_add(TX_TOKEN_TTL_MS);
                    tx.put(
                        &gc_token_key(expires_at_ms, token)?,
                        &primary_tid.get().to_be_bytes(),
                    )?;
                }
                Ok(now_ms)
            })
            .map_err(|error| {
                if volume::AppendedPageBudgetExceeded::from_error(&error).is_some() {
                    Error::InvalidArgument(Self::HISTORY_WRITE_PAGE_LIMIT_ERROR.into())
                } else {
                    error
                }
            })?;

        let commit_gen = self.store.generation()?;
        for action in &req.items {
            let tid = action.table_id();
            self.record_write(tid);
            self.bridge.after_commit(
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::TransactWrite,
                },
                commit_gen,
            )?;
        }
        Ok(TransactWriteResp { committed_at_ms })
    }

    pub(crate) fn prepare_transact_item_impl(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        req.validate()?;
        let table_id = req.action.table_id();
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::PrepareTransact,
        };
        self.bridge.before_write(&ctx)?;

        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let outcome = self.execute_write_tx(table_id, &ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, decided_at_ms)) =
                tx.with_value(&done_key, decode_done_marker)?
            {
                if now_ms < decided_at_ms.saturating_add(TX_DONE_TTL_MS) {
                    return if committed {
                        Ok(PrepareOutcome::Ready(PrepareTransactResp {
                            prepared: true,
                        }))
                    } else {
                        Err(TableConflict::TransactionAborted.into())
                    };
                }
                delete_done_marker_tx(tx, req.tx_id, req.partition_id, decided_at_ms)?;
            }
            if let Some(existing) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                if now_ms >= existing.expires_at_ms {
                    abort_prepared_record_tx(
                        tx,
                        &existing,
                        &rec_key,
                        &expected_lock_holder,
                        now_ms,
                    )?;
                    return Ok(PrepareOutcome::ExpiredAborted);
                }
                if existing.action == req.action {
                    return Ok(PrepareOutcome::Ready(PrepareTransactResp {
                        prepared: true,
                    }));
                }
                return Err(TableConflict::TxIdPreparedWithDifferentAction.into());
            }

            let schema = self.get_table_schema_for_write(tx, table_id)?;
            let key = extract_action_key(&req.action, &schema)?;
            enforce_split_range_tx(tx, table_id, &key.pk)?;
            let r_key = keys::row_key(table_id, &key)?;
            enforce_no_active_2pc_lock(tx, &r_key, Some((req.tx_id, req.partition_id)), now_ms)?;
            let lock_key = PreparedTxRecord::global_lock_key(&r_key)?;

            let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
            let update_image = plan_action(&req.action, &schema, &key, old.logical_item())?;
            let expires_at_ms = now_ms.saturating_add(self.tx_lock_ttl_ms);
            let record = PreparedTxRecord {
                tx_id: req.tx_id,
                partition_id: req.partition_id,
                table_id,
                row_key: r_key,
                lock_key: lock_key.clone(),
                action: req.action.clone(),
                schema_version: schema.schema_version,
                incarnation: schema.incarnation_fingerprint(),
                max_item_bytes: schema.max_item_bytes(),
                update_image,
                expected_old_hash: hash_opt_item(old.item.as_ref(), schema.max_item_bytes())?,
                expires_at_ms,
            };
            // Exercise the full projection path without publishing KV, CDC or Slab effects.
            let plan = PlannedAction {
                action: &record.action,
                update_image: record.update_image.as_ref(),
                key: &key,
                old: &old,
            };
            tx.probe_empty_overlay(|probe| {
                self.limit_table_write_ops(probe)?;
                plan.project(probe, &schema, req.partition_id, now_ms)?;
                stage_commit_decision(probe, &record, &rec_key, now_ms)?;
                self.validate_batch_write_bytes(probe, &mut Default::default(), false)
            })?;

            tx.put(&lock_key, &expected_lock_holder)?;
            record.store_tx(tx, &rec_key)?;
            tx.put(
                &gc_prepare_key(expires_at_ms, req.tx_id, req.partition_id)?,
                &table_id.get().to_be_bytes(),
            )?;
            Ok(PrepareOutcome::Ready(PrepareTransactResp {
                prepared: true,
            }))
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        match outcome {
            PrepareOutcome::Ready(resp) => Ok(resp),
            PrepareOutcome::ExpiredAborted => Err(TableConflict::TransactionAborted.into()),
        }
    }

    pub(crate) fn commit_transact_impl(&self, req: &CommitTransactReq) -> Result<()> {
        req.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let snap = self.store.snapshot()?;
        if let Some((committed, _)) = snap.get_with(&done_key, decode_done_marker)? {
            return if committed {
                Ok(())
            } else {
                Err(TableConflict::TransactionAborted.into())
            };
        }
        // Read the prepared image once under the write transaction. The snapshot
        // fast path only needs the decision marker for idempotent retries.
        drop(snap);

        let write_ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::CommitTransact,
        };
        self.bridge.before_write(&write_ctx)?;

        let outcome = self.execute_write_tx(req.table_id, &write_ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, _)) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Ok(CommitOutcome::AlreadyCommitted)
                } else {
                    Err(TableConflict::TransactionAborted.into())
                };
            }
            let rec = PreparedTxRecord::load_tx(tx, &rec_key)?.ok_or(Error::NotFound)?;
            if rec.table_id != req.table_id {
                return Err(Error::InvalidArgument(
                    "commit_transact table_id mismatches prepared record".into(),
                ));
            }

            if now_ms >= rec.expires_at_ms {
                abort_prepared_record_tx(tx, &rec, &rec_key, &expected_lock_holder, now_ms)?;
                return Ok(CommitOutcome::ExpiredAborted);
            }

            let schema = self.get_table_schema_for_write(tx, rec.table_id)?;
            if schema.schema_version != rec.schema_version
                || schema.max_item_bytes() != rec.max_item_bytes
                || schema.incarnation_fingerprint() != rec.incarnation
                || !tx.value_equals(&rec.lock_key, &expected_lock_holder)?
            {
                return Err(TableConflict::PreparedItemChanged.into());
            }
            let key = extract_action_key(&rec.action, &schema)?;
            enforce_split_range_tx(tx, rec.table_id, &key.pk)?;
            let old = load_row_preimage_tx(tx, &rec.row_key, schema.max_item_bytes())?;
            if hash_opt_item(old.item.as_ref(), schema.max_item_bytes())? != rec.expected_old_hash {
                return Err(TableConflict::PreparedItemChanged.into());
            }
            PlannedAction {
                action: &rec.action,
                update_image: rec.update_image.as_ref(),
                key: &key,
                old: &old,
            }
            .project(tx, &schema, req.partition_id, now_ms)?;
            stage_commit_decision(tx, &rec, &rec_key, now_ms)?;
            Ok(CommitOutcome::Committed(rec.table_id))
        })?;

        match outcome {
            CommitOutcome::AlreadyCommitted => Ok(()),
            CommitOutcome::ExpiredAborted => {
                self.bridge
                    .after_commit(&write_ctx, self.store.generation()?)?;
                Err(TableConflict::TransactionAborted.into())
            }
            CommitOutcome::Committed(tid) => {
                self.record_write(tid);
                self.bridge.after_commit(
                    &WriteContext {
                        table_id: tid,
                        kind: WriteOpKind::CommitTransact,
                    },
                    self.store.generation()?,
                )?;
                Ok(())
            }
        }
    }

    pub(crate) fn abort_transact_impl(&self, req: &AbortTransactReq) -> Result<()> {
        req.validate()?;
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;
        let expected_lock_holder = encode_lock_holder(req.tx_id, req.partition_id);

        let snap = self.store.snapshot()?;
        if let Some((committed, _)) = snap.get_with(&done_key, decode_done_marker)? {
            return if committed {
                Err(TableConflict::TransactionCommitted.into())
            } else {
                Ok(())
            };
        }
        drop(snap);

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::AbortTransact,
        };
        self.bridge.before_write(&ctx)?;

        let aborted = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, _)) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Err(TableConflict::TransactionCommitted.into())
                } else {
                    Ok(false)
                };
            }
            if let Some(rec) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                abort_prepared_record_tx(tx, &rec, &rec_key, &expected_lock_holder, now_ms)?;
            } else {
                write_done_marker_tx(tx, req.tx_id, req.partition_id, req.table_id, false, now_ms)?;
            }
            Ok(true)
        })?;
        if aborted {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }
        Ok(())
    }
}
