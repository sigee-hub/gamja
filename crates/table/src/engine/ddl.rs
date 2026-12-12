//! Table DDL lifecycle (`create_table`, `delete_table`) and cache invalidation.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
        stream_gen, write_tx,
    },
    keys::{self, ColdManifestKind},
};
use contracts::slab::{
    ExtentPtr,
    release_intent::{build_release_intent_entry, decode_release_intent_items},
};
use contracts::table::{
    LocalTableIds, TableConflict, TableGeneration, TableId, TableIdCatalog, TableSchema,
    TableSchemaUpdate, decode_table_schema, encode_table_schema,
};
use model::{Error, Result};

enum DeleteScope {
    Any,
    HiddenOnly,
}

struct DeleteTablePlan {
    local_schema_key: Vec<u8>,
    global_id_key: Vec<u8>,
    global_name_key: Vec<u8>,
    global_generation_key: Vec<u8>,
}

impl DeleteTablePlan {
    fn stage_catalog_delete(
        &self,
        tx: &mut write_tx::TableWriteTx,
        table_id: TableId,
    ) -> Result<()> {
        tx.delete(&self.local_schema_key)?;
        tx.delete(&self.global_id_key)?;
        if tx.get(&self.global_generation_key)?.is_some() {
            tx.delete(&self.global_generation_key)?;
        }
        if tx.get(&self.global_name_key)?.as_deref() == Some(&table_id.get().to_be_bytes()[..]) {
            tx.delete(&self.global_name_key)?;
        }
        Ok(())
    }
}

/// Global key of the durable `TableId` watermark (#889); never deleted, so it outlives drops.
fn table_id_watermark_key() -> Result<Vec<u8>> {
    keys::global_meta_key(b"id_watermark")
}

fn decode_table_id_watermark(raw: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| Error::corruption("invalid table id watermark"))?;
    Ok(u64::from_be_bytes(bytes))
}

impl LocalTableIds for TableEngine {
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        let max_assigned = self
            .list_all_tables_including_hidden()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0);
        Ok((self.table_id_watermark()?, max_assigned))
    }
}

impl TableEngine {
    /// Durable `TableId` watermark: strictly above every id this engine has ever created.
    pub fn table_id_watermark(&self) -> Result<u64> {
        let snap = self.store.snapshot()?;
        Ok(snap
            .get_with(&table_id_watermark_key()?, decode_table_id_watermark)?
            .unwrap_or(0))
    }

    /// Creates a new logical table and persists its validated `TableSchema`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        self.create_table_inner_validated(schema, None, true, &*self.now_ms)
    }

    /// Creates a new name-bound logical table with optional catalog [`TableGeneration`] metadata.
    pub fn create_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), true, clock)
    }

    /// Creates a hidden generation table with its own [`TableId`] and schema without binding
    /// `table_names/<name>`. Hidden tables are invisible to `list_tables()` until bound via
    /// [`Self::swap_table_name_binding`].
    pub fn create_hidden_generation_table(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), false, &*self.now_ms)
    }

    fn create_table_inner_validated(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        schema.validate()?;
        if let Some(meta) = generation {
            meta.validate()?;
            if meta.activated_at_ms.is_some() {
                return Err(Error::InvalidArgument(
                    "new generation already has an activation timestamp".into(),
                ));
            }
        }
        self.with_table_io_class(schema, || {
            self.create_table_inner(schema, generation, bind_name, clock)
        })
    }

    fn create_table_inner(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        let mut persisted_owned;
        let schema = if schema.incarnation == 0 {
            persisted_owned = schema.clone();
            persisted_owned.incarnation = contracts::table::allocate_table_incarnation();
            &persisted_owned
        } else {
            schema
        };
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::CreateTable,
        };
        self.bridge.before_write(&ctx)?;

        let encoded = encode_table_schema(schema)?;
        let global_id_key = global_table_id_key(schema.id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let global_gen_key = global_table_generation_key(schema.id)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        let counters_key = keys::meta_key(schema.id, b"counters")?;
        let split_key = keys::meta_key(schema.id, b"split_state")?;
        let id_bytes = schema.id.get().to_be_bytes();
        let counters_bytes = TableCounters::default().encode();
        let split_bytes = codec::SplitFenceState::default().encode()?;
        let watermark_key = table_id_watermark_key()?;

        let (commit_gen, pending) = {
            // Serialize global schema directory / name-pointer DDL across all tables while
            // holding the target table's write shard across commit + catalog registration
            // (`ddl_lock` -> shard) so writers never race ahead of `record_upserted`.
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(schema.id);
            let (_, pending) = self.run_write_tx_locked_deferred(schema.id, &ctx, |tx| {
                if tx.get(&global_id_key)?.is_some()
                    || (bind_name && tx.get(&global_name_key)?.is_some())
                {
                    return Err(TableConflict::TableAlreadyExists.into());
                }
                tx.put(&global_id_key, &encoded)?;
                if bind_name {
                    tx.put(&global_name_key, &id_bytes)?;
                }
                if let Some(meta) = generation {
                    let mut meta = meta.clone();
                    if bind_name {
                        meta.activated_at_ms = Some(clock());
                    }
                    tx.put(&global_gen_key, &meta.encode()?)?;
                }
                tx.put(&local_schema_key, &encoded)?;
                tx.put(&counters_key, &counters_bytes)?;
                tx.put(&split_key, &split_bytes)?;
                if schema.stream_enabled() {
                    stream_gen::record_stream_transition_tx(
                        tx,
                        schema.id,
                        None,
                        schema.stream_specification.as_ref(),
                        (self.now_ms)(),
                    )?;
                }
                // #889: the id watermark advances in the same commit that installs the table, so
                // the embedded `TableIdCatalog` never mints this id again, even after a drop.
                let watermark = match tx.get(&watermark_key)? {
                    Some(raw) => decode_table_id_watermark(&raw)?,
                    None => 0,
                };
                let advanced = TableIdCatalog::advance_watermark(watermark, schema.id);
                tx.put(&watermark_key, &advanced.to_be_bytes())?;
                Ok(())
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog.record_upserted(schema, commit_gen);
            (commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        for vidx in &schema.vector_indexes {
            let vidx_id = keys::deterministic_index_id(&vidx.name);
            self.spfresh_gen_state(schema.id, vidx_id).bump();
            self.vec_delta_tracker(schema.id, vidx_id).reset_unknown();
        }
        Ok(())
    }

    /// Apply an embedded catalog schema CAS through the same durable descriptor publication.
    pub fn update_table_schema(
        &self,
        id: TableId,
        expected: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        self.mutate_table_schema(id, |current| {
            current.apply_schema_update(expected, update)?;
            Ok(())
        })
    }

    /// Install an already committed controller descriptor without allowing a stale revision or
    /// unrelated immutable fields to overwrite the existing table.
    pub fn sync_table_schema_revision(&self, schema: &TableSchema) -> Result<TableSchema> {
        schema.validate()?;
        self.mutate_table_schema(schema.id, |current| {
            current.validate_schema_revision(schema)?;
            *current = schema.clone();
            Ok(())
        })
    }

    fn mutate_table_schema(
        &self,
        table_id: TableId,
        mutate: impl FnOnce(&mut TableSchema) -> Result<()>,
    ) -> Result<TableSchema> {
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::UpdateTableSchema,
        };
        self.bridge.before_write(&ctx)?;
        let ddl_guard = self.schema_catalog.lock_ddl();
        let write_guard = self.lock_write_shard(table_id);
        let current = self.get_table_schema(table_id)?;
        let mut next = (*current).clone();
        mutate(&mut next)?;
        if next == *current {
            return Ok(next);
        }
        self.ensure_no_prepared_rows(table_id)?;
        next.validate()?;
        let encoded = encode_table_schema(&next)?;
        let global_key = global_table_id_key(table_id)?;
        let local_key = keys::meta_key(table_id, b"schema")?;
        self.schema_catalog.begin_delete(table_id);
        let (_, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
            tx.put(&global_key, &encoded)?;
            tx.put(&local_key, &encoded)?;
            if current.stream_specification != next.stream_specification {
                stream_gen::record_stream_transition_tx(
                    tx,
                    table_id,
                    current.stream_specification.as_ref(),
                    next.stream_specification.as_ref(),
                    (self.now_ms)(),
                )?;
            }
            Ok(())
        })?;
        let commit_gen = self.store.generation()?;
        self.schema_catalog.record_upserted(&next, commit_gen);
        drop(write_guard);
        drop(ddl_guard);
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(next)
    }

    /// Deletes a logical table, its global directory pointers, and all persisted `\x82tbl/<id>/` keys.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::Any)
    }

    /// Drops a staging or retired generation, rejecting the active name binding.
    pub fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::HiddenOnly)
    }

    fn delete_table_in_scope(&self, table_id: TableId, scope: DeleteScope) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::DeleteTable,
        };
        self.bridge.before_write(&ctx)?;

        let is_platform = self
            .get_table_schema(table_id)
            .is_ok_and(|s| s.is_platform_managed());
        let run = || {
            let result = {
                let _ddl_guard = self.schema_catalog.lock_ddl();
                let _write_guard = self.lock_write_shard(table_id);
                self.ensure_no_prepared_rows(table_id)?;
                let local_schema_key = keys::meta_key(table_id, b"schema")?;
                let snap = self.store.snapshot()?;
                let raw_schema = snap.get(&local_schema_key)?.ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw_schema)?;
                // Serialize eligibility with name swaps through the final delete batch.
                if matches!(scope, DeleteScope::HiddenOnly)
                    && snap.get(&global_table_name_key(&schema.name)?)?.as_deref()
                        == Some(&table_id.get().to_be_bytes()[..])
                {
                    return Err(Error::Conflict(
                        format!(
                            "cannot drop active generation table {} for '{}'",
                            table_id.get(),
                            schema.name
                        )
                        .into(),
                    ));
                }
                drop(snap);
                let migration = WriteContext {
                    table_id,
                    kind: WriteOpKind::VectorDirectoryMigration,
                };
                for spec in &schema.vector_indexes {
                    let index_id = keys::deterministic_index_id(&spec.name);
                    let prefix = keys::spfresh_dir_release_prefix(table_id, index_id)?;
                    self.drain_vector_directory_release_locked(&migration, &prefix)?;
                }
                let plan = DeleteTablePlan {
                    global_name_key: global_table_name_key(&schema.name)?,
                    global_id_key: global_table_id_key(table_id)?,
                    global_generation_key: global_table_generation_key(table_id)?,
                    local_schema_key,
                };
                let pending = self.delete_table_pages(&ctx, &plan)?;
                let generation = self.store.generation()?;
                self.schema_catalog.finish_delete(table_id, generation);
                (pending, generation)
            };
            Ok::<_, Error>(result)
        };
        let (pending, generation) = if is_platform {
            model::io::with_class(model::io::Class::Control, run)?
        } else {
            run()?
        };
        pending.flush();
        self.bridge.after_commit(&ctx, generation)?;
        self.purge_table_caches(table_id);
        Ok(())
    }

    fn delete_table_pages(
        &self,
        ctx: &WriteContext,
        plan: &DeleteTablePlan,
    ) -> Result<write_tx::PendingSlabRelease> {
        let schema_key = plan.local_schema_key.as_slice();
        let id = ctx.table_id;
        let prefix = keys::table_prefix(id)?;
        let releases = drop_release_prefix(id)?;
        let extents = [
            keys::vec_list_extent_table_prefix(id)?,
            keys::vec_raw_extent_table_prefix(id)?,
            keys::sparse_extent_table_prefix(id)?,
            keys::mv_extent_table_prefix(id)?,
        ];
        // Reserve room for the local schema and global id, generation and name keys.
        let limit = ((self.store.limits().write_limit().operations / 2).max(16) - 4)
            .min(volume::tree::MAX_SCAN);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        // A progress record disarms *all* staged intents until the source delete.
        let progress = keys::meta_key(id, b"drop_progress")?;
        let saved = self.store.snapshot()?.get(&progress)?;
        if let Some(saved) = saved {
            let (count, rest) = saved
                .split_first_chunk::<8>()
                .ok_or_else(|| Error::corruption("short drop cursor"))?;
            let (digest, key) = rest
                .split_first_chunk::<32>()
                .ok_or_else(|| Error::corruption("short drop digest"))?;
            let raw = self
                .store
                .snapshot()?
                .get(key)?
                .ok_or_else(|| Error::corruption("missing drop source"))?;
            if !key.starts_with(&prefix) || drop_digest(count, key, &raw).as_bytes() != digest {
                return Err(Error::corruption("drop source changed"));
            }
            self.drop_manifest(
                ctx,
                key,
                &raw,
                &progress,
                &releases,
                u64::from_be_bytes(*count),
            )?;
        }
        self.drain_drop_releases(ctx, &releases)?;
        // A malformed extent must still fail before the first data delete, even
        // when it lies beyond the first page. Do not retain the validation scan.
        {
            let snap = self.store.snapshot()?;
            for extent in &extents {
                super::store_io::scan_snapshot_prefix(&snap, extent, None, true, |_, raw| {
                    codec::stored_raw_or_slab_bytes(raw)?;
                    Ok(true)
                })?;
            }
        }
        let mut cursor = None;
        'pages: loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&prefix, cursor.as_deref(), limit)?;
            let mut tx = write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
            let mut ptrs = Vec::new();
            let mut removed = 0u64;
            let mut more = page.next_cursor.is_some();
            for (key, raw) in &page.entries {
                if key.as_slice() != schema_key {
                    if ColdManifestKind::from_key(key).is_some() {
                        if !tx.is_empty() {
                            more = true;
                            break;
                        }
                        drop(tx);
                        self.drop_manifest(ctx, key, raw, &progress, &releases, 0)?;
                        self.drain_drop_releases(ctx, &releases)?;
                        cursor = Some(key.clone());
                        continue 'pages;
                    }
                    if tx.staged_len() > 0
                        && (tx.estimated_tkv1_bytes() + key.len() + 8 >= max_bytes
                            || ptrs.len() >= volume::tree::MAX_SCAN)
                    {
                        more = true;
                        break;
                    }
                    if extents.iter().any(|p| key.starts_with(p)) {
                        removed =
                            removed.saturating_add(codec::stored_raw_or_slab_bytes(raw)? as u64);
                    }
                    ptrs.extend(codec::decode_slab_row_ptrs(raw)?);
                    tx.delete(key)?;
                }
                cursor.get_or_insert_with(Vec::new).clone_from(key);
            }
            #[cfg(test)]
            tests::record_page(
                &page.entries,
                &tx,
                ptrs.capacity(),
                cursor.as_ref().map_or(0, Vec::capacity),
            );
            drop(page);
            // Commit the last inline page and catalog under one approval. A page with
            // releases must leave the schema discoverable until its intents drain.
            let final_batch = !more && ptrs.is_empty();
            if final_batch {
                plan.stage_catalog_delete(&mut tx, id)?;
                self.schema_catalog.begin_delete(id);
            }
            // Commit the release proof with each delete. A failed drain replays the same
            // tokens before a retry can visit any more data or remove the schema.
            for chunk in ptrs.chunks(volume::tree::MAX_SCAN) {
                stage_release(&mut tx, &releases, schema_key, chunk)?;
            }
            let pending = self.commit_drop(ctx, tx)?;
            self.cold_runtime.perf().adjust_hot_extent_bytes(0, removed);
            if final_batch {
                return Ok(pending);
            }
            pending.flush();
            if !ptrs.is_empty() {
                self.drain_drop_releases(ctx, &releases)?;
            }
        }
    }

    fn commit_drop(
        &self,
        ctx: &WriteContext,
        tx: write_tx::TableWriteTx,
    ) -> Result<write_tx::PendingSlabRelease> {
        let limits = self.store.limits();
        let wire = contracts::storage::Tkv1Limits::default();
        contracts::storage::check_tkv1_transfer(
            tx.estimated_tkv1_bytes(),
            limits
                .max_transfer_bytes
                .min(wire.max_transfer_bytes)
                .min(wire.max_write_bytes),
        )?;
        if tx.staged_tx_ops() > limits.write_limit().operations.min(wire.max_ops) {
            return Err(Error::InvalidArgument(
                "drop exceeds operation budget".into(),
            ));
        }

        self.commit_write_tx_locked_deferred(ctx.table_id, ctx, tx)
    }

    // Persist a pointer ordinal with each intent. On restart replay the parser from
    // the beginning to authenticate the entire frame, skipping durable ordinals.
    // No release may run before checksum verification and atomic cursor/source removal.
    fn drop_manifest(
        &self,
        ctx: &WriteContext,
        key: &[u8],
        raw: &[u8],
        progress: &[u8],
        releases: &[u8],
        resume: u64,
    ) -> Result<()> {
        codec::cold_manifest::visit_release_batches(
            key,
            raw,
            self.cold_runtime.slab_port(),
            resume,
            volume::tree::MAX_SCAN,
            |batch, next| {
                let mut tx = write_tx::TableWriteTx::new(
                    self.store.snapshot()?,
                    self.cold_runtime.slab_port_cloned(),
                );
                stage_release(&mut tx, releases, key, batch)?;
                if let Some(ordinal) = next {
                    let count = ordinal.to_be_bytes();
                    let digest = drop_digest(&count, key, raw);
                    tx.put(progress, &[&count[..], digest.as_bytes(), key].concat())?;
                } else {
                    tx.delete(key)?;
                    tx.delete(progress)?;
                }
                self.commit_drop(ctx, tx)?.flush();
                Ok(())
            },
        )
    }

    fn drain_drop_releases(&self, ctx: &WriteContext, prefix: &[u8]) -> Result<()> {
        loop {
            let page = self.store.snapshot()?.scan_prefix(prefix, None, 1)?;
            let Some((key, value)) = page.entries.first() else {
                return Ok(());
            };
            let items = decode_release_intent_items(&key[prefix.len()..], value)?;
            self.bridge.before_write(ctx)?;
            self.cold_runtime
                .slab_port()
                .release_idempotent_batch(&items)?;
            let (_, pending) =
                self.run_write_tx_locked_deferred(ctx.table_id, ctx, |tx| tx.delete(key))?;
            pending.flush();
        }
    }

    fn purge_table_caches(&self, table_id: TableId) {
        self.ops.remove(&table_id);
        self.clear_cdc_reclaim_cursor(table_id);
        self.vector_registry.purge_table(table_id);
        self.cold_runtime.invalidate_table(table_id);
    }
}

fn drop_release_prefix(id: TableId) -> Result<Vec<u8>> {
    keys::meta_key(id, b"drop_release/")
}

fn drop_digest(count: &[u8; 8], key: &[u8], raw: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(count)
        .update(key)
        .update(raw)
        .finalize()
}

fn stage_release(
    tx: &mut write_tx::TableWriteTx,
    prefix: &[u8],
    source: &[u8],
    ptrs: &[ExtentPtr],
) -> Result<()> {
    if let Some((suffix, value)) = build_release_intent_entry(b"table-drop", source, ptrs)? {
        let mut key = prefix.to_vec();
        key.extend_from_slice(&suffix);
        tx.put_owned(key, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        engine::TableEngine,
        keys,
        test_support::{simple_schema, temp_store},
    };
    use contracts::table::TableId;
    use model::{Error, Result};
    use std::sync::Arc;

    #[test]
    fn delete_table_fails_closed_on_corrupt_extent_ref() -> Result<()> {
        let (_dir, store) = temp_store("ddl.img", 16 << 20)?;
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        let tid = TableId(77);
        let schema = simple_schema(tid, "corrupt_ext_tbl", "id", false);
        engine.create_table(&schema)?;

        seed(&engine, tid, volume::tree::MAX_SCAN + 1, false)?;
        let ext_key = keys::vec_list_extent_key(tid, 1, 1)?;
        let mut corrupt = vec![crate::engine::codec::ROW_TAG_SLAB];
        corrupt.extend_from_slice(b"corrupt-extent-ref");
        store.transaction(|tx| {
            tx.put(&ext_key, &corrupt)?;
            Ok(())
        })?;

        let generation = store.generation()?;
        assert!(matches!(
            engine.delete_table(tid),
            Err(Error::Corruption(_))
        ));
        assert_eq!(store.generation()?, generation);
        Ok(())
    }

    use super::{
        WriteContext, WriteOpKind, codec, global_table_generation_key, global_table_id_key,
        global_table_name_key, write_tx,
    };
    use crate::{
        engine::KvDurabilityPort,
        test_support::{K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage},
    };
    use contracts::{
        slab::ExtentPtr,
        storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops},
        table::TableGeneration,
    };
    use std::cell::Cell;

    thread_local! {
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    // Count live scan buffers, staged key payloads, cursor and pointer capacity,
    // independent of the allocator and of unrelated tests running concurrently.
    pub(super) fn record_page(
        entries: &[(Vec<u8>, Vec<u8>)],
        tx: &write_tx::TableWriteTx,
        ptr_capacity: usize,
        cursor_capacity: usize,
    ) {
        let scan = entries
            .iter()
            .map(|(k, v)| k.capacity() + v.capacity())
            .sum::<usize>();
        let staged = tx.staged_table_ops().map(|(k, _)| k.len()).sum::<usize>();
        let bytes = scan + staged + ptr_capacity * size_of::<ExtentPtr>() + cursor_capacity;
        PEAK.set(PEAK.get().max(bytes));
    }

    fn seed(engine: &TableEngine, tid: TableId, rows: usize, spill: bool) -> Result<()> {
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::BatchWrite,
        };
        let mut key = keys::meta_key(tid, &[b'x'; 1024])?;
        let start = key.len();
        for chunk in (0..rows).step_by(16) {
            engine.execute_write_tx(tid, &ctx, |tx| {
                for i in chunk..rows.min(chunk + 16) {
                    key.truncate(start);
                    key.extend_from_slice(&i.to_be_bytes());
                    let raw = if spill {
                        codec::encode_raw_or_slab_owned_tx(tx, vec![42; 8192], None)?
                    } else {
                        vec![0]
                    };
                    tx.put(&key, &raw)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn drop_planning_peak_is_independent_of_long_key_count() -> Result<()> {
        let cluster = K4TableCluster::new("drop-pages")?;
        let tid = TableId(79);
        let mut peaks = Vec::new();
        for (s, rows) in [128, 1280, 0, 1].into_iter().enumerate() {
            let engine = &cluster.primary_engines[s];
            engine.create_table(&simple_schema(tid, "visible", "id", false))?;
            let hidden = TableId(80);
            engine.create_hidden_generation_table(
                &simple_schema(hidden, "visible", "id", false),
                &TableGeneration {
                    n: 2,
                    provider_fingerprint: "hidden".into(),
                    activated_at_ms: None,
                },
            )?;
            engine.delete_table(hidden)?;
            let snap = cluster.primary_stores[s].snapshot()?;
            assert_eq!(
                snap.get(&global_table_name_key("visible")?)?.as_deref(),
                Some(tid.get().to_be_bytes().as_slice())
            );
            assert!(snap.get(&global_table_generation_key(hidden)?)?.is_none());
            drop(snap);
            seed(engine, tid, rows, false)?;
            PEAK.set(0);
            engine.delete_table(tid)?;
            peaks.push(PEAK.get());
            assert!(matches!(engine.delete_table(tid), Err(Error::NotFound)));
        }
        eprintln!("peak live planner payload bytes for 128, 1280, 0, 1 rows: {peaks:?}");
        assert!(peaks[0] > peaks[3]);
        assert!(peaks[1] <= peaks[0] + 16 * 1024);
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid, TableId(80)], &cluster.slab)?;
        }
        Ok(())
    }

    struct StopBeforeCleanup {
        bridge: Arc<ReplicatedTableKvBridge>,
        prefix: Vec<u8>,
    }
    impl KvDurabilityPort for StopBeforeCleanup {
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            let ops = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
            if ops
                .iter()
                .any(|op| matches!(op,KvBatchOp::Delete(key) if key.starts_with(&self.prefix)))
            {
                return Err(Error::Conflict("stop before intent cleanup".into()));
            }
            self.bridge.commit_kv_ops(scope, encoded)
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            panic!("drop must not be acknowledged before release cleanup")
        }
    }

    #[test]
    fn drop_replays_committed_releases_after_restart_and_promotion() -> Result<()> {
        let mut cluster = K4TableCluster::new("drop-replay")?;
        let tid = TableId(81);
        let prefix = super::drop_release_prefix(tid)?;
        let schema = keys::meta_key(tid, b"schema")?;
        for s in 0..cluster.shard_count() {
            let primary = &cluster.primary_engines[s];
            primary.create_table(&simple_schema(tid, "recover", "id", false))?;
            seed(primary, tid, volume::tree::MAX_SCAN + 1, true)?;
            assert!(matches!(
                cluster.follower_engines[s].delete_table(tid),
                Err(Error::Conflict(_))
            ));
            let p = &cluster.primary_stores[s];
            let f = &cluster.follower_stores[s];
            let interrupted = TableEngine::with_bridge(
                p.clone(),
                Arc::new(StopBeforeCleanup {
                    bridge: ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                    prefix: prefix.clone(),
                }),
                cluster.slab.clone(),
            );
            assert!(matches!(
                interrupted.delete_table(tid),
                Err(Error::Conflict(_))
            ));
            for store in [p, f] {
                let snap = store.snapshot()?;
                assert!(snap.get(&schema)?.is_some());
                assert_eq!(snap.scan_prefix(&prefix, None, 1)?.entries.len(), 1);
            }
        }
        assert!(cluster.slab.cas_index().live_bytes() > 0);
        cluster.restart();
        for s in 0..cluster.shard_count() {
            let f = &cluster.follower_stores[s];
            let p = &cluster.primary_stores[s];
            let promoted = TableEngine::with_bridge(
                f.clone(),
                ReplicatedTableKvBridge::primary(f.clone(), p.clone()),
                cluster.slab.clone(),
            );
            promoted.delete_table(tid)?;
        }
        cluster.restart();
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
            for store in stores {
                let snap = store.snapshot()?;
                assert!(snap.get(&global_table_id_key(tid)?)?.is_none());
                assert!(snap.get(&global_table_name_key("recover")?)?.is_none());
            }
        }
        Ok(())
    }
    // Exercise the full wire-size example without creating 300,000 durable CAS
    // replay tokens in the small test WAL. The K4 test below uses real pins.
    #[test]
    fn manifest_batches_cross_default_transfer_limit_and_require_valid_trailer() -> Result<()> {
        use crate::engine::vector_tiering::{ColdListExtent, ColdVectorManifest};
        use contracts::slab::SlabPort;
        let cluster = K4TableCluster::new("manifest-wire")?;
        let tid = TableId(83);
        let key = ColdVectorManifest::meta_key(tid, 1)?;
        let ptr = cluster.slab.put(&[1; 512])?;
        let mut encoded = ColdVectorManifest {
            manifest_epoch: 1,
            lists: (0..5)
                .map(|id| {
                    (
                        id,
                        ColdListExtent {
                            posting_ptr: ptr,
                            raw_chunk_vecs: 1,
                            raw_ptrs: vec![ptr; 59_999],
                        },
                    )
                })
                .collect(),
        }
        .encode()?;
        let limits = Tkv1Limits::default();
        assert!(encoded.len() > limits.max_transfer_bytes);
        let mut total = 0;
        let mut count = 0;
        let mut finished = false;
        let prefix = super::drop_release_prefix(tid)?;
        codec::cold_manifest::visit_release_batches(
            &key,
            &encoded,
            cluster.slab.as_ref(),
            0,
            volume::tree::MAX_SCAN,
            |batch, next| {
                assert!(batch.len() <= volume::tree::MAX_SCAN);
                let mut tx = write_tx::TableWriteTx::new(
                    cluster.primary_stores[0].snapshot()?,
                    cluster.slab.clone(),
                );
                super::stage_release(&mut tx, &prefix, &key, batch)?;
                assert!(tx.estimated_tkv1_bytes() < limits.max_transfer_bytes);
                total += tx.estimated_tkv1_bytes();
                count += batch.len();
                finished = next.is_none();
                Ok(())
            },
        )?;
        assert!(finished && total > limits.max_transfer_bytes);
        assert_eq!(count, 300_000);
        *encoded.last_mut().unwrap() ^= 1;
        let err = codec::cold_manifest::visit_release_batches(
            &key,
            &encoded,
            cluster.slab.as_ref(),
            299_904,
            volume::tree::MAX_SCAN,
            |_, _| panic!("corrupt trailer must never authorize release"),
        );
        assert!(matches!(err, Err(Error::Corruption(_))));
        cluster.slab.release(&ptr)?;
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        Ok(())
    }

    // Keep each live-token set within the fixture WAL and constrain every replicated batch.
    const DROP_BYTES: usize = 16 * 1024;

    struct InterruptManifest {
        bridge: Arc<ReplicatedTableKvBridge>,
        progress: Vec<u8>,
        stop_at: u64,
    }

    thread_local! {
        static PEAK_TX: Cell<usize> = const { Cell::new(0) };
        static CHECKPOINT: Cell<u64> = const { Cell::new(0) };
    }

    impl KvDurabilityPort for InterruptManifest {
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            let limits = Tkv1Limits {
                max_transfer_bytes: DROP_BYTES,
                max_ops: 4,
                ..Default::default()
            };
            let ops = decode_tkv1_ops(encoded, &limits, |_| true)?;
            PEAK_TX.set(PEAK_TX.get().max(encoded.len()));
            for op in ops {
                if let KvBatchOp::Put(key, bytes) = op
                    && key == self.progress
                {
                    let ordinal = u64::from_be_bytes(bytes[..8].try_into().unwrap());
                    assert_eq!(ordinal, CHECKPOINT.get() + volume::tree::MAX_SCAN as u64);
                    if ordinal == self.stop_at {
                        return Err(Error::Conflict("interrupt manifest checkpoint".into()));
                    }
                    CHECKPOINT.set(ordinal);
                }
            }
            self.bridge.commit_kv_ops(scope, encoded)
        }
        fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
            assert_eq!(self.stop_at, 0);
            self.bridge.after_commit(scope, generation)
        }
    }

    #[test]
    fn oversized_manifest_resumes_with_bounded_release_commits() -> Result<()> {
        use crate::engine::{
            hybrid::codec::ColdSparseManifest,
            vector_tiering::{ColdListExtent, ColdVectorManifest},
        };
        use codec::cold_manifest::PEAK_CHUNK;
        use contracts::slab::SlabPort;
        let tid = TableId(82);
        let progress = keys::meta_key(tid, b"drop_progress")?;
        let releases = super::drop_release_prefix(tid)?;
        let batch = volume::tree::MAX_SCAN as u64;
        for s in 0..4 {
            let mut cluster = K4TableCluster::new("drop-manifests")?;
            let primary = &cluster.primary_engines[s];
            primary.create_table(&simple_schema(tid, "manifest", "id", false))?;
            let ptr = cluster.slab.put(&[42; 512])?;
            let count = if s < 2 { 4352 } else { 5120 };
            let mut pins = vec![ptr];
            while pins.len() < count {
                pins.extend(
                    cluster
                        .slab
                        .pin_batch(&vec![ptr; (count - pins.len()).min(128)])?,
                );
            }
            let (key, encoded) = if s % 2 == 0 {
                let manifest = ColdVectorManifest {
                    manifest_epoch: 1,
                    lists: [(
                        1,
                        ColdListExtent {
                            posting_ptr: pins.pop().unwrap(),
                            raw_chunk_vecs: 1,
                            raw_ptrs: pins,
                        },
                    )]
                    .into(),
                };
                (ColdVectorManifest::meta_key(tid, 1)?, manifest.encode()?)
            } else {
                let manifest = ColdSparseManifest {
                    manifest_epoch: 1,
                    buckets: (0u32..).zip(pins).collect(),
                };
                (ColdSparseManifest::meta_key(tid, 1)?, manifest.encode()?)
            };
            assert!(encoded.len() > DROP_BYTES);
            assert!(count * ptr.encoded_len() > DROP_BYTES);
            let size = encoded.len();
            primary.execute_write_tx(
                tid,
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::BatchWrite,
                },
                |tx| {
                    tx.put_cold_manifest(
                        key.clone(),
                        encoded,
                        count as u64 * u64::from(ptr.raw_len),
                    )
                },
            )?;
            let p = &cluster.primary_stores[s];
            let f = &cluster.follower_stores[s];
            let raw = p.snapshot()?.get(&key)?.unwrap();
            assert!(codec::decode_slab_row_ptrs(&raw)?.len() > 1);
            let interrupted = TableEngine::with_bridge(
                p.clone(),
                Arc::new(InterruptManifest {
                    bridge: ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                    progress: progress.clone(),
                    stop_at: 3 * batch,
                }),
                cluster.slab.clone(),
            );
            CHECKPOINT.set(0);
            PEAK_TX.set(0);
            PEAK_CHUNK.set(0);
            assert!(matches!(
                interrupted.delete_table(tid),
                Err(Error::Conflict(_))
            ));
            for store in [p, f] {
                let snap = store.snapshot()?;
                assert_eq!(snap.get(&key)?.as_deref(), Some(&raw[..]));
                assert!(
                    snap.get(&progress)?
                        .unwrap()
                        .starts_with(&(2 * batch).to_be_bytes())
                );
                assert_eq!(snap.scan_prefix(&releases, None, 3)?.entries.len(), 2);
            }
            drop(interrupted);
            cluster.restart();
            let f = &cluster.follower_stores[s];
            let p = &cluster.primary_stores[s];
            let promoted = TableEngine::with_bridge(
                f.clone(),
                Arc::new(InterruptManifest {
                    bridge: ReplicatedTableKvBridge::primary(f.clone(), p.clone()),
                    progress: progress.clone(),
                    stop_at: 0,
                }),
                cluster.slab.clone(),
            );
            promoted.delete_table(tid)?;
            let peak = PEAK_CHUNK.get()
                + PEAK_TX.get()
                + (volume::tree::MAX_SCAN + codec::decode_slab_row_ptrs(&raw)?.len())
                    * size_of::<ExtentPtr>()
                + raw.len();
            eprintln!(
                "manifest {size} bytes, peak chunk + transaction + pointers + row {peak} bytes"
            );
            assert!(PEAK_CHUNK.get() > 0 && peak < 320 * 1024);
            drop(promoted);
            cluster.restart();
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
            }
        }
        Ok(())
    }
}
