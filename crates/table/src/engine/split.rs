//! Partition split primitives: streaming median sampling, cursor-paginated zero-copy export/import,
//! epoch fencing, and post-flip fenced-out range purge.

pub use super::split_codec::SplitSnapshotHeader;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        codec::{
            SplitFenceState, decode_row_from_snapshot_with_limit, decode_slab_row_ptrs,
            release_slab_row_tx, row_is_expired, stored_row_logical_bytes,
        },
        projection::{
            ItemTransition, SecondaryProjections, apply_item_transition, load_split_state_tx,
        },
        split_codec::{
            DecodedSplitSnapshot, MAX_SPLIT_SNAPSHOT_BYTES, SplitSnapshotRow,
            append_split_snapshot_raw_row, append_split_snapshot_row, begin_split_snapshot,
            decode_split_snapshot, row_pk_bounds, validate_split_range, verified_split_key,
        },
        split_reconcile::{
            ScopedSlabPin, SplitReconcileWindow, SplitWriteBudget, apply_split_seal_transition,
            bind_split_import_fence, can_forward_slab_row_zero_copy, check_split_import_fence,
            check_split_purge_fence, collect_split_purge_batch,
        },
        store_io::scan_snapshot_range,
    },
    keys,
};
use contracts::table::{
    SplitPurgePage, SplitPurgeReq, SplitSealReq, TableConflict, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
#[cfg(test)]
use std::sync::Arc;

struct VerifiedSlabRow<'a> {
    key: TableKey,
    raw: &'a [u8],
    pin: ScopedSlabPin<'a>,
}

const MAX_MEDIAN_RESERVOIR_KEYS: usize = 1024;
/// Default page ceiling (`4 MiB`) for cursor-paginated partition split export (`SF-76`).
pub const DEFAULT_SPLIT_PAGE_BYTES: usize = 4 * 1024 * 1024;

impl TableEngine {
    /// Samples distinct encoded partition keys across the entire `[start_pk, end_pk)` range via
    /// stride-doubling streaming quantile sampling (`<= 1,024` retained keys) and returns the
    /// approximate `50%` median `pk_ord` boundary (`None` if `< 2` distinct PKs exist).
    pub fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;

        let mut samples: Vec<Vec<u8>> = Vec::new();
        let mut last_pk: Vec<u8> = Vec::new();
        let mut seen_distinct = 0usize;
        let mut stride = 1usize;
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            None,
            true,
            |k, _v| {
                let pk_ord = crate::engine::codec::parse_pk_ord_from_row_key(table_id, k)?;
                if seen_distinct == 0 || pk_ord != last_pk.as_slice() {
                    last_pk.clear();
                    last_pk.extend_from_slice(pk_ord);
                    if seen_distinct.is_multiple_of(stride) {
                        if samples.len() >= MAX_MEDIAN_RESERVOIR_KEYS {
                            let mut keep = 0usize;
                            for idx in 0..samples.len() {
                                if idx % 2 == 0 {
                                    samples.swap(keep, idx);
                                    keep += 1;
                                }
                            }
                            samples.truncate(keep);
                            stride = stride.saturating_mul(2);
                        }
                        if seen_distinct.is_multiple_of(stride) {
                            samples.push(pk_ord.to_vec());
                        }
                    }
                    seen_distinct += 1;
                }
                Ok(true)
            },
        )?;

        if seen_distinct < 2 {
            return Ok(None);
        }
        let mid = samples.len() / 2;
        Ok(Some(samples.swap_remove(mid)))
    }

    /// Exports one cursor-paginated `GJSPL1` snapshot page (`<= max_page_bytes`) starting after
    /// `after_row_key` in `[start_pk, end_pk)`, forwarding cluster-shared `SlabFabric` rows zero-copy
    /// via [`SlabPort::pin_extent`]. Returns `(page_bytes, next_after_row_key)`.
    pub fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_row_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let snap = self.store.snapshot()?;
        let schema = self.get_table_schema_from_snap(&snap, table_id)?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        let fence = snap
            .get_with(&split_key, SplitFenceState::decode)?
            .unwrap_or_default();
        let budget = max_page_bytes.clamp(64 * 1024, MAX_SPLIT_SNAPSHOT_BYTES);
        let (range_start, range_end) = row_pk_bounds(table_id, start_pk, end_pk)?;
        let (mut out, is_final_pos, row_count_pos) =
            begin_split_snapshot(&schema, fence.epoch, start_pk, end_pk, after_row_key)?;
        let mut row_count = 0u32;
        let mut last_key: Option<Vec<u8>> = None;
        let mut next_cursor: Option<Vec<u8>> = None;
        let max_item_bytes = schema.max_item_bytes();
        let slab = self.slab_port().as_ref();
        scan_snapshot_range(
            &snap,
            &range_start,
            range_end.as_deref(),
            after_row_key,
            true,
            |k, v| {
                if row_is_expired(v) {
                    return Ok(true);
                }
                let key = keys::decode_row_key(table_id, k)?;
                let prev_len = out.len();
                if can_forward_slab_row_zero_copy(slab, v)? {
                    append_split_snapshot_raw_row(&mut out, &key, v)?;
                } else {
                    let item = decode_row_from_snapshot_with_limit(&snap, slab, v, max_item_bytes)?;
                    append_split_snapshot_row(&mut out, &key, &item, max_item_bytes)?;
                }
                if out.len() > MAX_SPLIT_SNAPSHOT_BYTES || (row_count > 0 && out.len() > budget) {
                    if row_count == 0 {
                        return Err(Error::ResourceExhausted(
                            "single split row exceeds 8 MiB snapshot bound".into(),
                        ));
                    }
                    out.truncate(prev_len);
                    next_cursor = last_key.clone();
                    return Ok(false);
                }
                row_count = row_count.checked_add(1).ok_or_else(|| {
                    Error::InvalidArgument("split snapshot row count exceeds u32".into())
                })?;
                last_key = Some(k.to_vec());
                Ok(true)
            },
        )?;
        out[is_final_pos] = u8::from(next_cursor.is_none());
        out[row_count_pos..row_count_pos + 4].copy_from_slice(&row_count.to_be_bytes());
        Ok((out, next_cursor))
    }

    /// Exports a self-contained single-page binary snapshot (`GJSPL1`) of `TableSchema` and all
    /// rows in `[start_pk, end_pk)` at an immutable `volume::Snapshot`, bounded to 8 MiB.
    pub fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let (bytes, next_cursor) = self.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            None,
            MAX_SPLIT_SNAPSHOT_BYTES,
        )?;
        if next_cursor.is_some() {
            return Err(Error::ResourceExhausted(
                "split range snapshot exceeds 8 MiB bound; use export_range_snapshot_page".into(),
            ));
        }
        Ok(bytes)
    }

    /// Imports a `GJSPL1` range snapshot page into this `TableEngine` (local/test-only entry point).
    pub fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        self.import_range_snapshot_inner(SplitSnapshotHeader::read(bytes)?, 0)
    }

    /// Imports a `GJSPL1` range snapshot page guarded by nonzero monotonic split `op_id`,
    /// binding target ownership before projecting rows + secondary indexes + reconciliation.
    pub fn import_range_snapshot_for_op(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        self.import_routed_snapshot(SplitSnapshotHeader::read(bytes)?, op_id)
    }

    /// Consume the same validated header that selected this shard.
    pub fn import_routed_snapshot(
        &self,
        header: SplitSnapshotHeader<'_>,
        op_id: u64,
    ) -> Result<usize> {
        if op_id == 0 {
            return Err(Error::InvalidArgument(
                "split import requires a nonzero op_id".into(),
            ));
        }
        self.import_range_snapshot_inner(header, op_id)
    }

    fn import_range_snapshot_inner(
        &self,
        header: SplitSnapshotHeader<'_>,
        op_id: u64,
    ) -> Result<usize> {
        let parsed = decode_split_snapshot(header)?;
        let window = SplitReconcileWindow::validate(&parsed, op_id)?;
        let table_id = parsed.schema.id;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitImport,
        };
        self.bridge.before_write(&ctx)?;

        let mut pinned = self.prepare_pinned_rows(&parsed)?.into_iter();
        match self.get_table_schema(table_id) {
            Ok(existing) if existing.schema_version < parsed.schema.schema_version => {
                self.sync_table_schema_revision(&parsed.schema)?;
            }
            Ok(existing) if *existing == parsed.schema => {}
            Ok(_) => return Err(TableConflict::ImportSchemaMismatch.into()),
            Err(Error::NotFound) => self.create_table(&parsed.schema)?,
            Err(err) => return Err(err),
        }

        let target_epoch = parsed.epoch.max(1);
        let split_key = keys::meta_key(table_id, b"split_state")?;
        self.execute_write_tx(table_id, &ctx, |tx| {
            let existing_raw = tx.get(&split_key)?;
            let mut fence = match existing_raw.as_deref() {
                Some(raw) => SplitFenceState::decode(raw)?,
                None => SplitFenceState::default(),
            };
            if bind_split_import_fence(
                &mut fence,
                op_id,
                target_epoch,
                &parsed.start_pk,
                parsed.end_pk.as_deref(),
                existing_raw.is_some(),
            )? {
                tx.put(&split_key, &fence.encode()?)?;
            }
            Ok(())
        })?;

        let total = parsed.rows.len();
        let budget = SplitWriteBudget::new(self.store.limits());
        let mut idx = 0usize;
        while idx < total {
            let next_idx = self.execute_write_tx(table_id, &ctx, |tx| {
                check_split_import_fence(&load_split_state_tx(tx, table_id)?, op_id)?;
                let schema = self.get_table_schema_for_write(tx, table_id)?;
                let now_ms = (self.now_ms)();
                let mut cur = idx;
                while cur < total {
                    match &parsed.rows[cur] {
                        SplitSnapshotRow::InlineItem { key, item } => {
                            let old = crate::engine::projection::load_row_preimage_tx(
                                tx,
                                &keys::row_key(table_id, key)?,
                                schema.max_item_bytes(),
                            )?;
                            apply_item_transition(
                                tx,
                                ItemTransition {
                                    schema: &schema,
                                    partition_id: self.default_partition_id,
                                    key,
                                    old: &old,
                                    new_item: Some(item),
                                    preencoded_raw: None,
                                    timestamp_ms: now_ms,
                                    cdc: CdcEmission::Suppress,
                                },
                            )?;
                        }
                        SplitSnapshotRow::PinnedSlabRaw { .. } => {
                            let row = pinned
                                .next()
                                .ok_or_else(|| Error::corruption("missing validated split row"))?;
                            self.import_pinned_slab_row(tx, &schema, row, now_ms)?;
                        }
                    }
                    cur += 1;
                    if cur - idx >= budget.max_rows || budget.reached(tx) {
                        break;
                    }
                }
                Ok(cur)
            })?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            idx = next_idx;
        }

        // B4: Reconcile any stale rows in this page's authoritative key window that were deleted
        // on the source between initial warm copy and final cutover, preventing row resurrection.
        self.reconcile_deleted_rows_in_window(&ctx, &window)?;
        Ok(total)
    }

    // Check the entire page before creating a table, binding a fence or committing
    // the first batch. Keep only the pins and exact keys, not expanded slab items.
    fn prepare_pinned_rows<'a>(
        &'a self,
        page: &'a DecodedSplitSnapshot,
    ) -> Result<Vec<VerifiedSlabRow<'a>>> {
        let slab = self.slab_port().as_ref();
        let mut rows = Vec::new();
        for row in &page.rows {
            let SplitSnapshotRow::PinnedSlabRaw { key, raw } = row else {
                continue;
            };
            let ptrs = decode_slab_row_ptrs(raw)?;
            let pin = ScopedSlabPin::pin_batch(slab, &ptrs)?;
            let item =
                crate::engine::codec::decode_row_with(raw, slab, page.schema.max_item_bytes())?;
            let key = verified_split_key(&page.schema, key, &item)?;
            rows.push(VerifiedSlabRow { key, raw, pin });
        }
        Ok(rows)
    }

    fn import_pinned_slab_row(
        &self,
        tx: &mut crate::engine::write_tx::TableWriteTx,
        schema: &TableSchema,
        row: VerifiedSlabRow<'_>,
        now_ms: u64,
    ) -> Result<()> {
        let key = &row.key;
        let raw = row.raw;
        if SecondaryProjections::for_schema(schema).is_empty() {
            let r_key = keys::row_key(schema.id, key)?;
            let old_raw = tx.get(&r_key)?;
            let old_bytes = old_raw
                .as_deref()
                .map(stored_row_logical_bytes)
                .transpose()?
                .unwrap_or(0) as u64;
            release_slab_row_tx(tx, old_raw.as_deref())?;
            let new_bytes = stored_row_logical_bytes(raw)? as u64;
            tx.put_owned(r_key, raw.to_vec())?;
            let mut counters = crate::engine::projection::load_counters_tx(tx, schema.id)?;
            if old_raw.is_none() {
                counters.item_count = counters.item_count.saturating_add(1);
            }
            counters.total_bytes = counters
                .total_bytes
                .saturating_sub(old_bytes)
                .saturating_add(new_bytes);
            crate::engine::projection::save_counters_tx(tx, schema.id, &counters)?;
        } else {
            // Re-read one pinned item at a time for secondary projections.
            let item = crate::engine::codec::decode_row_from_write_tx_with_limit(
                tx,
                raw,
                schema.max_item_bytes(),
            )?;
            let old = crate::engine::projection::load_row_preimage_tx(
                tx,
                &keys::row_key(schema.id, key)?,
                schema.max_item_bytes(),
            )?;
            apply_item_transition(
                tx,
                ItemTransition {
                    schema,
                    partition_id: self.default_partition_id,
                    key,
                    old: &old,
                    new_item: Some(&item),
                    preencoded_raw: Some(raw),
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::Suppress,
                },
            )?;
        }
        let pinned = row.pin.transfer_to_tx();
        tx.track_staged_extents(&pinned);
        Ok(())
    }

    /// Boundedly reclaims one write-budget batch of rows (plus LSI, TTL, `vec_delta`, hybrid
    /// postings, and `SlabPort` `CasIndex` refcounts) outside `[keep_start_pk, keep_end_pk)`
    /// starting strictly after `req.after_row_key`.
    ///
    /// Returns a continuation cursor whenever the scan batch cap or write budget is reached so
    /// callers loop until `complete == true` without ever skipping unprocessed suffix keys.
    pub fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let table_id = req.table_id;
        let _schema = self.get_table_schema(table_id)?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;

        let budget = SplitWriteBudget::new(self.store.limits());
        let snap = self.store.snapshot()?;
        let split_key = keys::meta_key(table_id, b"split_state")?;
        let snap_fence = snap
            .get_with(&split_key, SplitFenceState::decode)?
            .unwrap_or_default();
        let Some(keep) = check_split_purge_fence(&snap_fence, req)? else {
            return Ok(SplitPurgePage {
                purged: 0,
                next_cursor: None,
                complete: true,
            });
        };
        let batch = collect_split_purge_batch(
            &snap,
            table_id,
            keep.start,
            keep.end,
            req.after_row_key.as_deref(),
            budget.max_rows,
        )?;
        drop(snap);

        if batch.keys.is_empty() {
            return Ok(SplitPurgePage {
                purged: 0,
                next_cursor: None,
                complete: true,
            });
        }

        let now_ms = (self.now_ms)();
        let (purged_in_tx, processed) = self.execute_write_tx(table_id, &ctx, |tx| {
            let fence = load_split_state_tx(tx, table_id)?;
            if check_split_purge_fence(&fence, req)?.is_none() {
                return Ok((0u64, batch.keys.len()));
            }
            self.delete_split_rows_tx(tx, table_id, &batch, &budget, now_ms)
        })?;
        if purged_in_tx > 0 {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }

        let next_cursor = batch.next_cursor(processed);
        Ok(SplitPurgePage {
            purged: purged_in_tx,
            complete: next_cursor.is_none(),
            next_cursor,
        })
    }

    /// Drains all out-of-range rows across bounded write-budget continuation pages.
    pub fn purge_fenced_out_split_range_all(
        &self,
        table_id: TableId,
        keep_start_pk: &[u8],
        keep_end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        let mut total = 0u64;
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = self.purge_fenced_out_split_range(&SplitPurgeReq {
                table_id,
                keep_start_pk: keep_start_pk.to_vec(),
                keep_end_pk: keep_end_pk.map(<[u8]>::to_vec),
                after_row_key: cursor,
                op_id: 0,
            })?;
            total = total.saturating_add(page.purged);
            if page.complete {
                return Ok(total);
            }
            cursor = page.next_cursor;
        }
    }

    /// Advances the partition split epoch for `table_id`, optionally verifying the persisted
    /// `owner_token`, and restricts active writes to `[start_pk, end_pk)`.
    pub fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        validate_split_range(&req.start_pk, req.end_pk.as_deref())?;
        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::SplitSeal,
        };
        self.bridge.before_write(&ctx)?;
        let new_epoch = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let _schema = self.get_table_schema_for_write(tx, req.table_id)?;
            let mut fence = load_split_state_tx(tx, req.table_id)?;
            if apply_split_seal_transition(&mut fence, req)? {
                self.ensure_no_prepared_rows(req.table_id)?;
                let key = keys::meta_key(req.table_id, b"split_state")?;
                tx.put(&key, &fence.encode()?)?;
            }
            Ok(fence.epoch)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(new_epoch)
    }

    /// Returns the current persisted `SplitFenceState` for `table_id`.
    pub fn split_state(&self, table_id: TableId) -> Result<SplitFenceState> {
        let _schema = self.get_table_schema(table_id)?;
        let snap = self.store.snapshot()?;
        let key = keys::meta_key(table_id, b"split_state")?;
        Ok(snap
            .get_with(&key, SplitFenceState::decode)?
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod projection_tests;
