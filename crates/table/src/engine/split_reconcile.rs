//! Bounded tombstone-safe reconciliation for imported split snapshot windows (B4).

use crate::{
    engine::{
        TableEngine, WriteContext,
        cdc_gate::CdcEmission,
        codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, SplitFenceState, decode_slab_row_ptrs},
        projection::{ItemTransition, apply_item_transition, load_split_state_tx},
        split_codec::{
            DecodedSplitSnapshot, SplitSnapshotRow, row_pk_bounds, split_purge_ranges,
            validate_split_range,
        },
        store_io::{SnapshotRangeScan, scan_snapshot_range, scan_snapshot_range_limited},
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, ScopedSlabWrite, SlabPort},
    table::{
        SplitPurgeReq, SplitSealReq, SplitSealRole, TableId, TableKey,
        split_fence_token_mismatch_error,
    },
};
use model::{Error, Result};

/// Binds a target partition's `SplitFenceState` to `op_id` before importing snapshot pages,
/// rejecting retired or superseded operations and retiring any older unsealed import owner.
/// Returns `Ok(true)` when `fence` must be persisted.
pub(super) fn bind_split_import_fence(
    fence: &mut SplitFenceState,
    op_id: u64,
    target_epoch: u64,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
    existed: bool,
) -> Result<bool> {
    if op_id == 0 {
        if !existed || (fence.epoch < target_epoch && fence.owner_token == 0) {
            fence.epoch = target_epoch.max(fence.epoch);
            fence.start_pk = start_pk.to_vec();
            fence.end_pk = end_pk.map(<[u8]>::to_vec);
            return Ok(true);
        }
        return Ok(false);
    }
    if op_id <= fence.retired_op_watermark {
        return Err(split_fence_token_mismatch_error(
            op_id,
            fence.retired_op_watermark,
        ));
    }
    if fence.owner_token > op_id {
        return Err(split_fence_token_mismatch_error(op_id, fence.owner_token));
    }
    let next_epoch = target_epoch.max(fence.epoch);
    let next_retired = if fence.owner_token != 0 && fence.owner_token < op_id {
        fence.retired_op_watermark.max(fence.owner_token)
    } else {
        fence.retired_op_watermark
    };
    let range_matches = fence.start_pk.as_slice() == start_pk && fence.end_pk.as_deref() == end_pk;
    if fence.owner_token == op_id && (fence.role != SplitSealRole::TargetComplete || !range_matches)
    {
        return Err(Error::Conflict(
            "split import differs from active target".into(),
        ));
    }
    if existed
        && fence.owner_token == op_id
        && fence.retired_op_watermark == next_retired
        && fence.epoch == next_epoch
        && range_matches
    {
        return Ok(false);
    }
    fence.epoch = next_epoch;
    fence.role = SplitSealRole::TargetComplete;
    fence.source_end_pk = None;
    fence.owner_token = op_id;
    fence.retired_op_watermark = next_retired;
    fence.start_pk = start_pk.to_vec();
    fence.end_pk = end_pk.map(<[u8]>::to_vec);
    Ok(true)
}

/// Verifies that an import transaction (row batch or reconciliation) for `op_id` still owns
/// the target fence and has neither been retired nor superseded.
pub(super) fn check_split_import_fence(fence: &SplitFenceState, op_id: u64) -> Result<()> {
    if op_id == 0 {
        return Ok(());
    }
    if op_id <= fence.retired_op_watermark {
        return Err(split_fence_token_mismatch_error(
            op_id,
            fence.retired_op_watermark,
        ));
    }
    if fence.owner_token != op_id || fence.role != SplitSealRole::TargetComplete {
        return Err(split_fence_token_mismatch_error(op_id, fence.owner_token));
    }
    Ok(())
}

pub(super) struct SplitKeepRange<'a> {
    pub start: &'a [u8],
    pub end: Option<&'a [u8]>,
}

/// Authorize both the snapshot scan and the transaction against the same request.
/// Only an exact retry of a retired operation may skip the purge.
pub(super) fn check_split_purge_fence<'a>(
    fence: &'a SplitFenceState,
    req: &'a SplitPurgeReq,
) -> Result<Option<SplitKeepRange<'a>>> {
    validate_split_range(&req.keep_start_pk, req.keep_end_pk.as_deref())?;
    if req.op_id == 0 {
        return Ok(Some(SplitKeepRange {
            start: &req.keep_start_pk,
            end: req.keep_end_pk.as_deref(),
        }));
    }
    let active = fence.owner_token == req.op_id && req.op_id > fence.retired_op_watermark;
    let retired = fence.owner_token == 0 && fence.retired_op_watermark == req.op_id;
    if active || retired {
        if fence.start_pk != req.keep_start_pk || fence.end_pk != req.keep_end_pk {
            return Err(Error::Conflict(
                "split purge keep range differs from fence".into(),
            ));
        }
        return Ok(active.then_some(SplitKeepRange {
            start: &fence.start_pk,
            end: fence.end_pk.as_deref(),
        }));
    }
    let actual = if fence.owner_token != 0 {
        fence.owner_token
    } else {
        fence.retired_op_watermark
    };
    Err(split_fence_token_mismatch_error(req.op_id, actual))
}

/// Applies `req` to `fence`, returning `Ok(true)` if `fence` was mutated and must be persisted,
/// `Ok(false)` if the request is an idempotent no-op, or `Err` on stale/conflicting ownership.
pub(super) fn apply_split_seal_transition(
    fence: &mut SplitFenceState,
    req: &SplitSealReq,
) -> Result<bool> {
    let same_range = fence.start_pk == req.start_pk && fence.end_pk == req.end_pk;
    let conflict = || Error::Conflict("split seal role, operation or range mismatch".into());
    match req.role {
        SplitSealRole::Local => {
            if req.op_id != 0 {
                return Err(conflict());
            }
            if let Some(expected) = req.expected_owner_token {
                if fence.owner_token == req.owner_token && same_range {
                    return Ok(false);
                }
                if fence.owner_token != expected {
                    return Err(split_fence_token_mismatch_error(
                        expected,
                        fence.owner_token,
                    ));
                }
            }
        }
        SplitSealRole::SourceAcquire => {
            if req.op_id <= fence.retired_op_watermark
                || req.owner_token != req.op_id
                || req.expected_owner_token != Some(0)
            {
                return Err(conflict());
            }
            if fence.owner_token != 0 {
                if fence.role == req.role && fence.owner_token == req.op_id && same_range {
                    return Ok(false);
                }
                return Err(split_fence_token_mismatch_error(0, fence.owner_token));
            }
        }
        role => {
            if req.op_id == 0 || req.owner_token != 0 || req.expected_owner_token != Some(req.op_id)
            {
                return Err(conflict());
            }
            if req.op_id <= fence.retired_op_watermark {
                if fence.owner_token == 0
                    && fence.retired_op_watermark == req.op_id
                    && fence.role == role
                    && same_range
                {
                    return Ok(false);
                }
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    fence.retired_op_watermark,
                ));
            }
            let owns_source =
                fence.role == SplitSealRole::SourceAcquire && fence.owner_token == req.op_id;
            let authorized = match role {
                // The controller commits abort before issuing this request. Only an
                // untouched source may retire without first acquiring the fence.
                SplitSealRole::SourceAbort => {
                    (fence.owner_token == 0 && same_range)
                        || (owns_source
                            && fence.start_pk == req.start_pk
                            && fence.source_end_pk == req.end_pk)
                }
                SplitSealRole::SourceRelease => owns_source && same_range,
                SplitSealRole::TargetComplete => {
                    fence.role == role && fence.owner_token == req.op_id && same_range
                }
                _ => false,
            };
            if !authorized {
                return Err(conflict());
            }
            fence.retired_op_watermark = req.op_id;
        }
    }
    fence.source_end_pk = if req.role == SplitSealRole::SourceAcquire {
        fence.end_pk.take()
    } else {
        None
    };
    fence.role = req.role;
    fence.epoch = fence.epoch.saturating_add(1);
    fence.owner_token = req.owner_token;
    fence.start_pk = req.start_pk.clone();
    fence.end_pk = req.end_pk.clone();
    Ok(true)
}

/// Only a fully checked page can supply the sorted keys and bounds for reconciliation.
pub(super) struct SplitReconcileWindow<'a> {
    table_id: TableId,
    op_id: u64,
    range_start: Vec<u8>,
    range_end: Option<Vec<u8>>,
    after_row_key: Option<&'a [u8]>,
    is_final_page: bool,
    live_row_keys: Vec<Vec<u8>>,
}

impl<'a> SplitReconcileWindow<'a> {
    pub(super) fn validate(page: &'a DecodedSplitSnapshot, op_id: u64) -> Result<Self> {
        let table_id = page.schema.id;
        let schema = &page.schema.key_schema;
        validate_split_range(&page.start_pk, page.end_pk.as_deref())
            .map_err(|_| Error::corruption("invalid split snapshot range"))?;
        if !page.is_final_page && page.rows.is_empty() {
            return Err(Error::corruption(
                "non-final split snapshot page must contain at least one row",
            ));
        }
        let (range_start, range_end) =
            row_pk_bounds(table_id, &page.start_pk, page.end_pk.as_deref())?;
        let in_range = |raw: &[u8]| {
            raw >= range_start.as_slice() && range_end.as_deref().is_none_or(|end| raw < end)
        };
        let after_row_key = page.after_row_key.as_deref();
        if let Some(cursor) = after_row_key {
            let key = keys::decode_row_key(table_id, cursor)?;
            super::projection::validate_key_against_schema(&key, schema)?;
            if !in_range(cursor) || keys::row_key(table_id, &key)? != cursor {
                return Err(Error::corruption("invalid split snapshot cursor"));
            }
        }
        let mut live_row_keys: Vec<Vec<u8>> = Vec::with_capacity(page.rows.len());
        for row in &page.rows {
            let key = match row {
                SplitSnapshotRow::InlineItem { key, .. }
                | SplitSnapshotRow::PinnedSlabRaw { key, .. } => key,
            };
            super::projection::validate_key_against_schema(key, schema)?;
            super::projection::validate_platform_key_not_reserved(&page.schema, key)?;
            let raw_key = keys::row_key(table_id, key)?;
            let previous = live_row_keys.last().map(Vec::as_slice).or(after_row_key);
            if !in_range(&raw_key) || previous.is_some_and(|prev| raw_key.as_slice() <= prev) {
                return Err(Error::corruption(
                    "split snapshot row outside range or out of order",
                ));
            }
            if let SplitSnapshotRow::PinnedSlabRaw { raw, .. } = row
                && (super::codec::row_is_expired(raw) || decode_slab_row_ptrs(raw)?.is_empty())
            {
                return Err(Error::corruption("invalid pinned split row extents"));
            }
            live_row_keys.push(raw_key);
        }
        Ok(Self {
            table_id,
            op_id,
            range_start,
            range_end,
            after_row_key,
            is_final_page: page.is_final_page,
            live_row_keys,
        })
    }
}

#[cfg(test)]
mod delete_tests;

pub(super) struct SplitWriteBudget {
    pub(super) max_rows: usize,
    max_ops: usize,
    max_bytes: usize,
}

impl SplitWriteBudget {
    pub(super) fn reached(&self, tx: &crate::engine::write_tx::TableWriteTx) -> bool {
        tx.staged_len() >= self.max_ops || tx.estimated_tkv1_bytes() >= self.max_bytes
    }

    pub(super) fn new(limits: &volume::Limits) -> Self {
        let ops = limits.write_limit().operations;
        Self {
            max_rows: (ops / 12).clamp(1, 64),
            max_ops: (ops / 2).max(16),
            max_bytes: (limits.max_transfer_bytes / 2).max(64 * 1024),
        }
    }
}

impl TableEngine {
    /// Called after the caller validates its purge or import fence in this transaction.
    pub(super) fn delete_split_rows_tx(
        &self,
        tx: &mut crate::engine::write_tx::TableWriteTx,
        table_id: TableId,
        batch: &SplitDeleteBatch,
        budget: &SplitWriteBudget,
        now_ms: u64,
    ) -> Result<(u64, usize)> {
        let schema = self.get_table_schema_for_write(tx, table_id)?;
        let mut deleted = 0u64;
        let mut processed = 0usize;
        for (row_key, key) in &batch.keys {
            // A vanished preimage still advances the scan, but changes no counters.
            processed += 1;
            let old = crate::engine::projection::load_row_preimage_tx(
                tx,
                row_key,
                schema.max_item_bytes(),
            )?;
            if old.item.is_none() {
                continue;
            };
            apply_item_transition(
                tx,
                ItemTransition {
                    schema: &schema,
                    partition_id: self.default_partition_id,
                    key,
                    old: &old,
                    new_item: None,
                    preencoded_raw: None,
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::Suppress,
                },
            )?;
            deleted += 1;
            if budget.reached(tx) {
                break;
            }
        }
        Ok((deleted, processed))
    }

    /// Deletes any target rows inside the authoritative snapshot page window that are absent from
    /// `window.live_row_keys`, guaranteeing rows deleted on the source between warm copy and final
    /// cutover cannot resurrect. Runs in bounded scan/write batches with exact cursor resumption.
    pub(super) fn reconcile_deleted_rows_in_window(
        &self,
        ctx: &WriteContext,
        window: &SplitReconcileWindow<'_>,
    ) -> Result<()> {
        let table_id = window.table_id;
        let page_end_inclusive = if window.is_final_page {
            None
        } else {
            window.live_row_keys.last().map(Vec::as_slice)
        };
        let budget = SplitWriteBudget::new(self.store.limits());
        let mut cursor: Option<Vec<u8>> = window.after_row_key.map(<[u8]>::to_vec);

        loop {
            let snap = self.store.snapshot()?;
            let mut batch = SplitDeleteBatch {
                keys: Vec::with_capacity(budget.max_rows),
                ..Default::default()
            };
            scan_snapshot_range(
                &snap,
                &window.range_start,
                window.range_end.as_deref(),
                cursor.as_deref(),
                true,
                |k, _v| {
                    if let Some(end_inc) = page_end_inclusive
                        && k > end_inc
                    {
                        return Ok(false);
                    }
                    if window
                        .live_row_keys
                        .binary_search_by(|rk| rk.as_slice().cmp(k))
                        .is_err()
                    {
                        batch
                            .keys
                            .push((k.to_vec(), keys::decode_row_key(table_id, k)?));
                        if batch.keys.len() >= budget.max_rows {
                            batch.hit_batch_cap = true;
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            drop(snap);

            if batch.keys.is_empty() {
                break;
            }
            let now_ms = (self.now_ms)();
            let (deleted, processed) = self.execute_write_tx(table_id, ctx, |tx| {
                check_split_import_fence(&load_split_state_tx(tx, table_id)?, window.op_id)?;
                self.delete_split_rows_tx(tx, table_id, &batch, &budget, now_ms)
            })?;
            if deleted > 0 {
                self.bridge.after_commit(ctx, self.store.generation()?)?;
            }
            cursor = batch.next_cursor(processed);
            if cursor.is_none() {
                break;
            }
        }
        Ok(())
    }
}

/// RAII rollback guard for zero-copy partition-split `SlabPort::pin_batch` acquisitions.
///
/// Wraps [`ScopedSlabWrite`] so any error prior to handing off pinned extents into
/// [`crate::engine::write_tx::TableWriteTx`]'s armed `StagedExtents` automatically releases
/// all acquired CAS refcounts.
pub(super) struct ScopedSlabPin<'a> {
    inner: ScopedSlabWrite<'a>,
}

impl<'a> ScopedSlabPin<'a> {
    pub(super) fn pin_batch(slab: &'a dyn SlabPort, ptrs: &[ExtentPtr]) -> Result<Self> {
        let mut inner = ScopedSlabWrite::with_capacity(slab, ptrs.len());
        if !ptrs.is_empty() {
            inner.pin_batch(ptrs)?;
        }
        Ok(Self { inner })
    }

    pub(super) fn transfer_to_tx(self) -> Vec<ExtentPtr> {
        self.inner.disarm_after_kv_commit()
    }
}

pub(super) fn can_forward_slab_row_zero_copy(slab: &dyn SlabPort, raw: &[u8]) -> Result<bool> {
    if !matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
    ) {
        return Ok(false);
    }
    let ptrs = decode_slab_row_ptrs(raw)?;
    Ok(!ptrs.is_empty()
        && ptrs.iter().all(|p| {
            p.slab_id.0 == 0
                || slab
                    .locate(p.slab_id)
                    .is_some_and(|loc| loc.shards.len() > 1)
        }))
}

#[derive(Default)]
pub(crate) struct SplitDeleteBatch {
    pub(crate) keys: Vec<(Vec<u8>, TableKey)>,
    pub(crate) hit_batch_cap: bool,
    #[cfg(test)]
    pub(crate) visited_rows: usize,
    #[cfg(test)]
    pub(crate) fetched_entries: usize,
}

impl SplitDeleteBatch {
    pub(super) fn next_cursor(mut self, processed: usize) -> Option<Vec<u8>> {
        if processed == self.keys.len() && !self.hit_batch_cap {
            return None;
        }
        // Both scans stop at the candidate that fills the batch.
        self.keys.truncate(processed);
        self.keys.pop().map(|(raw, _)| raw)
    }
}

/// Collects up to `max_batch_rows` out-of-range row keys outside `[keep_start_pk, keep_end_pk)`
/// strictly after `after_row_key` by scanning only the disjoint out-of-range subranges.
pub(crate) fn collect_split_purge_batch(
    snap: &volume::Snapshot,
    table_id: TableId,
    keep_start_pk: &[u8],
    keep_end_pk: Option<&[u8]>,
    after_row_key: Option<&[u8]>,
    max_batch_rows: usize,
) -> Result<SplitDeleteBatch> {
    let row_pfx = keys::row_prefix(table_id)?;
    let mut keys = Vec::with_capacity(max_batch_rows);
    let mut hit_batch_cap = false;
    #[cfg(test)]
    let mut visited_rows = 0usize;
    #[cfg(test)]
    let mut fetched_entries = 0usize;

    for (seg_start, seg_end) in split_purge_ranges(table_id, keep_start_pk, keep_end_pk)? {
        if hit_batch_cap {
            break;
        }
        let remaining = max_batch_rows.saturating_sub(keys.len());
        if remaining == 0 {
            hit_batch_cap = true;
            break;
        }
        let fetched = scan_snapshot_range_limited(
            snap,
            SnapshotRangeScan {
                prefix: Some(&row_pfx),
                start_inclusive: &seg_start,
                end_exclusive: seg_end.as_deref(),
                after_exclusive: after_row_key,
                forward: true,
                page_limit: remaining,
            },
            |k, _v| {
                #[cfg(test)]
                {
                    visited_rows += 1;
                }
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                let in_keep = pk_ord >= keep_start_pk && keep_end_pk.is_none_or(|end| pk_ord < end);
                if !in_keep {
                    keys.push((k.to_vec(), keys::decode_row_key(table_id, k)?));
                    if keys.len() >= max_batch_rows {
                        hit_batch_cap = true;
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        #[cfg(test)]
        {
            fetched_entries += fetched;
        }
        #[cfg(not(test))]
        let _ = fetched;
    }

    Ok(SplitDeleteBatch {
        keys,
        hit_batch_cap,
        #[cfg(test)]
        visited_rows,
        #[cfg(test)]
        fetched_entries,
    })
}

#[cfg(test)]
mod page_tests;
