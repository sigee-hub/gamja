//! Recoverable, idempotent schema migrations for persisted `PlatformManaged` tables.
//!
//! Migrations execute in-place on the existing `TableId` (preserving shard placement in
//! multi-shard routers) via a 4-phase persisted state machine (`Staging` -> `Switching` ->
//! `Applying` -> `Cleanup`) stored under `\x82tbl/<id>/meta/platform_migration` with
//! staged rows under `\x82tbl/<id>/mig/` and durable slab-reclamation intents under
//! `\x82tbl/<id>/mig_rel/`. All phases stream bounded pages (never materializing the whole
//! table in memory) and persist slab release intents atomically alongside every KV delete or
//! rewrite batch so crashes before reclamation leak zero slab extents.

mod adoption;
mod entry;
mod specs;
mod sqs_arns;
#[cfg(test)]
mod tests;
#[cfg(test)]
use contracts::table::EnsurePlatformTableSpec;
#[cfg(test)]
use specs::{MIGRATION_META_SUFFIX, MIGRATION_REL_SEQ_SUFFIX, MigrationControl};

use self::specs::{
    MigrationPhase, MigrationRun, MigrationState, mig_release_token, transform_item,
};
use crate::{
    engine::{
        TableEngine,
        codec::{self, TableCounters},
        platform::project_gsis_sync,
        projection::project_lsis,
        schema_cache::global_table_id_key,
        store_io, write_tx,
    },
    keys,
};
use contracts::{
    slab::ExtentPtr,
    table::{Item, TableId, TableKey, TableSchema, encode_table_schema},
};
use model::{Error, Result};

/// Maximum decoded rows buffered per streaming migration page.
const DEFAULT_MAX_PAGE_ROWS: usize = 64;
const MAX_MIGRATION_WRITE_OPS: usize = 21;
impl TableEngine {
    fn run_platform_migration_locked(
        &self,
        existing: &TableSchema,
        target: &TableSchema,
        run: &mut MigrationRun,
    ) -> Result<()> {
        self.ensure_no_prepared_rows(run.table_id)?;
        let mut phase = {
            let snap = self.store.snapshot()?;
            match snap.get(&run.meta_key)? {
                Some(raw) => {
                    let state = MigrationState::decode_bytes(&raw)?;
                    if state.kind != run.kind {
                        return Err(Error::Corruption(
                            format!(
                                "platform table '{}' has conflicting in-flight migration {:?}",
                                existing.name, state.kind
                            )
                            .into(),
                        ));
                    }
                    if state.phase == MigrationPhase::Cleanup {
                        return Err(Error::Corruption(
                            "migration cleanup checkpoint without the target schema".into(),
                        ));
                    }
                    state.phase
                }
                None => MigrationPhase::Staging,
            }
        };

        if phase == MigrationPhase::Staging {
            let stopped = self.migration_phase_stage(existing, target, run)?;
            if stopped || run.control.should_stop_after(MigrationPhase::Staging) {
                return Ok(());
            }
            phase = MigrationPhase::Switching;
        }

        if phase == MigrationPhase::Switching {
            let stopped = self.migration_phase_clear_legacy(run)?;
            if stopped || run.control.should_stop_after(MigrationPhase::Switching) {
                return Ok(());
            }
            phase = MigrationPhase::Applying;
        }

        if phase == MigrationPhase::Applying {
            let stopped = self.migration_phase_apply_and_swap(target, run)?;
            if stopped || run.control.should_stop_after(MigrationPhase::Applying) {
                return Ok(());
            }
            phase = MigrationPhase::Cleanup;
        }

        if phase == MigrationPhase::Cleanup {
            self.cleanup_migration_staging(run)?;
        }

        Ok(())
    }

    fn migration_page_budget(&self) -> (usize, usize) {
        let max_ops =
            (self.store.limits().write_limit().operations / 2).clamp(16, MAX_MIGRATION_WRITE_OPS);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        (max_ops, max_bytes)
    }

    fn next_mig_release_seq(&self, table_id: TableId, rel_seq_key: &[u8]) -> Result<u64> {
        let rel_pfx = keys::mig_release_prefix(table_id)?;
        let snap = self.store.snapshot()?;
        let persisted = match snap.get(rel_seq_key)? {
            Some(bytes) if bytes.len() == 8 => model::binary::read_u64_be(&bytes)?,
            Some(_) => {
                return Err(Error::Corruption(
                    "invalid platform_migration_seq length".into(),
                ));
            }
            None => 1,
        };
        let mut last_seq = 0u64;
        store_io::scan_snapshot_prefix(&snap, &rel_pfx, None, false, |k, _| {
            last_seq = keys::decode_mig_release_key(table_id, k)?;
            Ok(false)
        })?;
        Ok(persisted.max(last_seq.saturating_add(1)))
    }

    /// Drains durable `/mig_rel/` intents using replay-safe release-first reclamation:
    /// 1. Calls `SlabPort::release_idempotent_batch` with deterministic per-intent tokens
    ///    BEFORE deleting any KV intent or migration checkpoint (so errors or crashes before
    ///    release leave all intents intact for retry).
    /// 2. Deletes the drained `/mig_rel/` intents (and `meta/platform_migration` on the final
    ///    batch) AFTER the slab release has committed (so a crash between steps replays the
    ///    same tokens as a guaranteed no-op without double-releasing shared extents).
    ///
    /// Returns `Ok(true)` if stopped early by a test fault-injection hook between steps 1 and 2.
    fn drain_migration_slab_releases(
        &self,
        run: &MigrationRun,
        delete_meta_key: bool,
    ) -> Result<bool> {
        let rel_pfx = keys::mig_release_prefix(run.table_id)?;
        let (max_ops, _) = self.migration_page_budget();
        let batch_cap = run.control.apply_row_cap(max_ops.saturating_sub(2).max(1));
        loop {
            let snap = self.store.snapshot()?;
            let mut keys = Vec::new();
            let mut items = Vec::new();
            let mut has_more = false;
            store_io::scan_snapshot_prefix(&snap, &rel_pfx, None, true, |k, v| {
                if keys.len() >= batch_cap {
                    has_more = true;
                    return Ok(false);
                }
                let seq = keys::decode_mig_release_key(run.table_id, k)?;
                // Old checkpoint intents each hold a single ExtentPtr. New
                // writers persist a row pointer list atomically with deletion.
                if v.starts_with(&model::binary::Magic::SlabExtentPtr.as_4()) {
                    items.push((
                        mig_release_token(run.table_id, run.kind, seq, None),
                        ExtentPtr::decode(v)?,
                    ));
                } else {
                    let ptrs = codec::decode_slab_row_ptrs(v)?;
                    if ptrs.is_empty() {
                        return Err(Error::Corruption(
                            "empty migration slab release intent".into(),
                        ));
                    }
                    for (ordinal, ptr) in ptrs.into_iter().enumerate() {
                        items.push((
                            mig_release_token(run.table_id, run.kind, seq, Some(ordinal)),
                            ptr,
                        ));
                    }
                }
                keys.push(k.to_vec());
                Ok(true)
            })?;
            drop(snap);

            let is_final = !has_more;
            if keys.is_empty() && !(is_final && delete_meta_key) {
                break;
            }

            if !items.is_empty() {
                for chunk in items.chunks(batch_cap) {
                    self.cold_runtime
                        .slab_port()
                        .release_idempotent_batch(chunk)?;
                }
                if run.control.should_stop_after_release_before_delete() {
                    return Ok(true);
                }
            }

            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            for k in &keys {
                wtx.delete(k)?;
            }
            if is_final && delete_meta_key {
                wtx.delete(&run.meta_key)?;
                wtx.delete(&run.rel_seq_key)?;
            }
            let pending = self.commit_write_tx_locked_deferred(run.table_id, &run.ctx, wtx)?;
            pending.flush();
            if is_final {
                break;
            }
        }
        Ok(false)
    }

    /// Streams and deletes all keys under `prefixes` in bounded pages, atomically persisting
    /// durable `/mig_rel/` intents for every deleted slab-backed row before draining them.
    /// Returns `Ok(true)` if stopped early by a test fault-injection hook before draining.
    fn delete_prefixes_streamed(
        &self,
        run: &mut MigrationRun,
        phase: MigrationPhase,
        prefixes: &[Vec<u8>],
        final_meta_value: Option<&[u8]>,
    ) -> Result<bool> {
        let (max_ops, max_bytes) = self.migration_page_budget();
        let scan_cap = run.control.apply_row_cap(max_ops.saturating_sub(2).max(1));

        for (idx, prefix) in prefixes.iter().enumerate() {
            let is_last_prefix = idx + 1 == prefixes.len();
            loop {
                let snap = self.store.snapshot()?;
                let mut page_keys: Vec<Vec<u8>> = Vec::new();
                let mut has_more = false;
                store_io::scan_snapshot_prefix(&snap, prefix, None, true, |k, _| {
                    if page_keys.len() >= scan_cap {
                        has_more = true;
                        return Ok(false);
                    }
                    page_keys.push(k.to_vec());
                    Ok(true)
                })?;
                drop(snap);

                if page_keys.is_empty() {
                    if is_last_prefix && let Some(meta_v) = final_meta_value {
                        let snap = self.store.snapshot()?;
                        let mut wtx =
                            write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
                        wtx.put(&run.meta_key, meta_v)?;
                        let pending =
                            self.commit_write_tx_locked_deferred(run.table_id, &run.ctx, wtx)?;
                        pending.flush();
                    }
                    break;
                }

                let snap = self.store.snapshot()?;
                let mut wtx =
                    write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
                let mut consumed = 0usize;
                let mut persisted_intents = false;
                for k in &page_keys {
                    let raw = wtx.get(k)?;
                    let has_release = raw
                        .as_deref()
                        .map(codec::decode_slab_row_ptrs)
                        .transpose()?
                        .is_some_and(|ptrs| !ptrs.is_empty());
                    let needed_ops = 1 + usize::from(has_release);
                    let est_bytes = k.len()
                        + if has_release {
                            raw.as_ref().map_or(0, Vec::len) + 16
                        } else {
                            0
                        };
                    if wtx.staged_len() > 0
                        && (wtx.staged_len() + needed_ops >= max_ops.saturating_sub(1)
                            || wtx.estimated_tkv1_bytes() + est_bytes >= max_bytes)
                    {
                        has_more = true;
                        break;
                    }
                    if has_release {
                        let raw = raw
                            .as_deref()
                            .ok_or_else(|| Error::Corruption("missing migration row".into()))?;
                        run.persist_slab_release(&mut wtx, raw)?;
                        persisted_intents = true;
                    }
                    wtx.delete(k)?;
                    consumed += 1;
                }
                if consumed < page_keys.len() {
                    has_more = true;
                }
                let is_final = is_last_prefix && !has_more;
                if is_final && let Some(meta_v) = final_meta_value {
                    wtx.put(&run.meta_key, meta_v)?;
                }
                let pending = self.commit_write_tx_locked_deferred(run.table_id, &run.ctx, wtx)?;
                pending.flush();

                if persisted_intents
                    && (run.control.should_stop_before_drain(phase)
                        || self.drain_migration_slab_releases(run, false)?)
                {
                    return Ok(true);
                }
                if !has_more {
                    break;
                }
            }
        }
        Ok(false)
    }

    fn migration_phase_stage(
        &self,
        existing: &TableSchema,
        target: &TableSchema,
        run: &mut MigrationRun,
    ) -> Result<bool> {
        let mig_pfx = keys::mig_prefix(run.table_id)?;
        let staging_bytes = MigrationState {
            kind: run.kind,
            phase: MigrationPhase::Staging,
        }
        .encode_bytes()?;
        if self.delete_prefixes_streamed(
            run,
            MigrationPhase::Staging,
            &[mig_pfx],
            Some(&staging_bytes),
        )? {
            return Ok(true);
        }

        let (max_ops, max_bytes) = self.migration_page_budget();
        let row_cap = run.control.apply_row_cap(
            DEFAULT_MAX_PAGE_ROWS
                .min(max_ops.saturating_sub(2) / 2)
                .max(1),
        );
        let page_byte_budget = (max_bytes / 2).max(32 * 1024);
        let old_max = existing.max_item_bytes();
        let new_max = target.max_item_bytes();
        let row_pfx = keys::row_prefix(run.table_id)?;
        let switching_bytes = MigrationState {
            kind: run.kind,
            phase: MigrationPhase::Switching,
        }
        .encode_bytes()?;

        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
            let mut page: Vec<(TableKey, Item)> = Vec::new();
            let mut page_bytes = 0usize;
            let mut has_more = false;
            let mut last_key: Option<Vec<u8>> = None;
            store_io::scan_snapshot_prefix(&snap, &row_pfx, cursor.as_deref(), true, |k, v| {
                if !page.is_empty() && (page.len() >= row_cap || page_bytes >= page_byte_budget) {
                    has_more = true;
                    return Ok(false);
                }
                let logical = codec::stored_row_logical_bytes(v)?;
                let item = codec::decode_row_from_snapshot_with_limit(
                    &snap,
                    self.cold_runtime.slab_port(),
                    v,
                    old_max,
                )?;
                page.push(transform_item(run.kind, item)?);
                page_bytes = page_bytes.saturating_add(logical.max(k.len()));
                last_key = Some(k.to_vec());
                Ok(true)
            })?;
            drop(snap);

            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            for (key, item) in &page {
                let mk = keys::mig_key(run.table_id, key)?;
                if wtx.get(&mk)?.is_some() {
                    return Err(Error::Corruption(
                        "platform migration would merge two distinct rows".into(),
                    ));
                }
                let encoded =
                    codec::encode_row_for_write_tx_with_limit(&mut wtx, item, None, new_max)?;
                wtx.put_owned(mk, encoded)?;
            }
            if !has_more {
                wtx.put(&run.meta_key, &switching_bytes)?;
            }
            let pending = self.commit_write_tx_locked_deferred(run.table_id, &run.ctx, wtx)?;
            pending.flush();

            if !has_more {
                break;
            }
            cursor = last_key;
        }
        Ok(false)
    }

    fn migration_phase_clear_legacy(&self, run: &mut MigrationRun) -> Result<bool> {
        let applying_bytes = MigrationState {
            kind: run.kind,
            phase: MigrationPhase::Applying,
        }
        .encode_bytes()?;
        let prefixes = vec![
            keys::row_prefix(run.table_id)?,
            keys::gsi_table_prefix(run.table_id)?,
            keys::lsi_table_prefix(run.table_id)?,
            keys::ttl_prefix(run.table_id)?,
            keys::cdc_prefix(run.table_id)?,
        ];
        self.delete_prefixes_streamed(
            run,
            MigrationPhase::Switching,
            &prefixes,
            Some(&applying_bytes),
        )
    }

    fn migration_phase_apply_and_swap(
        &self,
        target: &TableSchema,
        run: &mut MigrationRun,
    ) -> Result<bool> {
        let (max_ops, max_bytes) = self.migration_page_budget();
        let ops_per_row = 2 + target.gsis.len() + target.lsis.len();
        let row_cap = run.control.apply_row_cap(
            DEFAULT_MAX_PAGE_ROWS
                .min(max_ops.saturating_sub(6) / ops_per_row)
                .max(1),
        );
        let page_byte_budget = (max_bytes / 2).max(32 * 1024);
        let new_max = target.max_item_bytes();
        let mig_pfx = keys::mig_prefix(run.table_id)?;

        let encoded_schema = encode_table_schema(target)?;
        let local_schema_key = keys::meta_key(run.table_id, b"schema")?;
        let global_id_key = global_table_id_key(run.table_id)?;
        let counters_key = keys::meta_key(run.table_id, b"counters")?;
        let cleanup_bytes = MigrationState {
            kind: run.kind,
            phase: MigrationPhase::Cleanup,
        }
        .encode_bytes()?;

        let mut cursor: Option<Vec<u8>> = None;
        let mut item_count = 0u64;
        let mut total_bytes = 0u64;
        loop {
            let snap = self.store.snapshot()?;
            let mut page: Vec<(TableKey, Item)> = Vec::new();
            let mut page_bytes = 0usize;
            let mut has_more = false;
            let mut last_key: Option<Vec<u8>> = None;
            store_io::scan_snapshot_prefix(&snap, &mig_pfx, cursor.as_deref(), true, |k, v| {
                if !page.is_empty() && (page.len() >= row_cap || page_bytes >= page_byte_budget) {
                    has_more = true;
                    return Ok(false);
                }
                let logical = codec::stored_row_logical_bytes(v)?;
                let key = keys::decode_mig_key(run.table_id, k)?;
                let item = codec::decode_row_from_snapshot_with_limit(
                    &snap,
                    self.cold_runtime.slab_port(),
                    v,
                    new_max,
                )?;
                page.push((key, item));
                page_bytes = page_bytes.saturating_add(logical.max(k.len()));
                last_key = Some(k.to_vec());
                Ok(true)
            })?;
            drop(snap);

            let snap = self.store.snapshot()?;
            let mut wtx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            let mut persisted_intents = false;
            for (key, item) in &page {
                let rk = keys::row_key(run.table_id, key)?;
                if let Some(old_raw) = wtx.get(&rk)?
                    && !codec::decode_slab_row_ptrs(&old_raw)?.is_empty()
                {
                    run.persist_slab_release(&mut wtx, &old_raw)?;
                    persisted_intents = true;
                }
                let encoded =
                    codec::encode_row_for_write_tx_with_limit(&mut wtx, item, None, new_max)?;
                let logical_bytes = codec::stored_row_logical_bytes(&encoded)? as u64;
                wtx.put_owned(rk, encoded)?;
                project_lsis(&mut wtx, target, key, None, Some(item))?;
                project_gsis_sync(&mut wtx, target, key, None, Some(item))?;
                item_count = item_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(logical_bytes);
            }
            if !has_more {
                let counters = TableCounters {
                    item_count,
                    total_bytes,
                    cdc_events_pending: 0,
                }
                .encode();
                wtx.put(&local_schema_key, &encoded_schema)?;
                wtx.put(&global_id_key, &encoded_schema)?;
                wtx.put(&counters_key, &counters)?;
                wtx.put(&run.meta_key, &cleanup_bytes)?;
            }
            let pending = self.commit_write_tx_locked_deferred(run.table_id, &run.ctx, wtx)?;
            pending.flush();
            if !has_more {
                let commit_gen = self.store.generation()?;
                self.schema_catalog.record_upserted(target, commit_gen);
            }

            if persisted_intents
                && (run
                    .control
                    .should_stop_before_drain(MigrationPhase::Applying)
                    || self.drain_migration_slab_releases(run, false)?)
            {
                return Ok(true);
            }
            if !has_more {
                break;
            }
            cursor = last_key;
        }
        Ok(false)
    }

    fn cleanup_migration_staging(&self, run: &mut MigrationRun) -> Result<()> {
        let mig_pfx = keys::mig_prefix(run.table_id)?;
        if self.delete_prefixes_streamed(run, MigrationPhase::Cleanup, &[mig_pfx], None)? {
            return Ok(());
        }
        let _ = self.drain_migration_slab_releases(run, true)?;
        Ok(())
    }
}
