use super::{
    IndexTarget, SpfreshMaintainer,
    persist::{
        PersistPlan, PersistState, measure_retained_logical_inventory, persist_mutation_batches,
        stage_tx_batch,
    },
};
use crate::{
    engine::{
        KvDurabilityPort, TableEngine, WriteContext, WriteOpKind,
        codec::{VecIndexManifest, stored_raw_or_slab_bytes},
        sparse::tiering::load_cold_sparse_manifest_snap,
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::load_cold_manifest_snap,
    },
    keys,
    test_support::{
        del, full_schema, get, hybrid_schema, make_item, open_store, put, tkey, unit_vec,
    },
};
use contracts::{
    slab::SlabPort,
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, QuantizationKind, TableId,
        TablePort,
    },
};
use model::Result;
use replication::slab::SlabFabric;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{CentroidDirectory, DirEntry, LireOutcome, PostingList, SpfreshConfig},
};
use volume::{Limits, Snapshot, Store, device::Group};

#[derive(Default)]
struct CommitCounterBridge {
    commits: AtomicUsize,
}

impl CommitCounterBridge {
    fn count(&self) -> usize {
        self.commits.load(Ordering::Relaxed)
    }
}

impl KvDurabilityPort for CommitCounterBridge {
    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetainedLogicalBytes {
    hot_extent_bytes: u64,
    cold_extent_bytes: u64,
    directory_bytes: u64,
    list_keys: usize,
    raw_keys: usize,
    cold_lists: usize,
}

impl RetainedLogicalBytes {
    fn total_bytes(self) -> u64 {
        self.hot_extent_bytes
            .saturating_add(self.cold_extent_bytes)
            .saturating_add(self.directory_bytes)
    }
}

fn measure_retained_logical_bytes(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<RetainedLogicalBytes> {
    let mut hot_extent_bytes = 0u64;
    let mut list_keys = 0usize;
    let mut raw_keys = 0usize;

    let list_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &list_prefix, None, true, |_, v| {
        list_keys += 1;
        hot_extent_bytes = hot_extent_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let raw_prefix = keys::vec_raw_extent_index_prefix(table_id, vidx_id)?;
    scan_snapshot_prefix(snap, &raw_prefix, None, true, |_, v| {
        raw_keys += 1;
        hot_extent_bytes = hot_extent_bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
        Ok(true)
    })?;

    let cold_manifest = load_cold_manifest_snap(snap, slab, table_id, vidx_id)?;
    let (cold_extent_bytes, cold_lists) = match cold_manifest.as_ref() {
        Some(m) => (m.total_logical_bytes(), m.lists.len()),
        None => (0, 0),
    };

    let dir_key = keys::spfresh_dir_key(table_id, vidx_id)?;
    let directory_bytes = match snap.get(&dir_key)? {
        Some(raw) => stored_raw_or_slab_bytes(&raw)? as u64,
        None => 0,
    };

    let measured = RetainedLogicalBytes {
        hot_extent_bytes,
        cold_extent_bytes,
        directory_bytes,
        list_keys,
        raw_keys,
        cold_lists,
    };
    let prod = measure_retained_logical_inventory(
        snap,
        &IndexTarget {
            table_id,
            vidx_id,
            dim: 0,
        },
        cold_manifest.as_ref(),
    )?;
    assert_eq!(prod.hot_extent_bytes, measured.hot_extent_bytes);
    assert_eq!(prod.cold_extent_bytes, measured.cold_extent_bytes);
    assert_eq!(prod.directory_bytes, measured.directory_bytes);
    assert_eq!(prod.total_bytes(), measured.total_bytes());
    Ok(measured)
}

fn overwrite_manifest_total_bytes(
    engine: &TableEngine,
    table_id: TableId,
    vidx_id: u32,
    total_bytes: u64,
) -> Result<VecIndexManifest> {
    let snap = engine.store.snapshot()?;
    let mut manifest = read_manifest(&snap, table_id, vidx_id)?;
    drop(snap);
    manifest.total_bytes = total_bytes;
    let key = VecIndexManifest::meta_key(table_id, vidx_id)?;
    let ctx = WriteContext {
        table_id,
        kind: WriteOpKind::VectorCompact,
    };
    engine.execute_write_tx(table_id, &ctx, |tx| tx.put(&key, &manifest.encode()))?;
    Ok(manifest)
}

fn read_manifest(snap: &Snapshot, table_id: TableId, vidx_id: u32) -> Result<VecIndexManifest> {
    let key = VecIndexManifest::meta_key(table_id, vidx_id)?;
    let raw = snap
        .get(&key)?
        .expect("VecIndexManifest should be persisted");
    VecIndexManifest::decode(&raw)
}

fn build_posting_list(
    cfg: &SpfreshConfig,
    list_id: u32,
    version: u64,
    record_start: u64,
    count: usize,
) -> Result<PostingList> {
    let centroid = unit_vec(u64::from(list_id) + 100, cfg.dim);
    let mut list = PostingList::new(cfg, list_id, version, centroid);
    for i in 0..count {
        let rec_id = record_start + i as u64;
        list.append_vector(rec_id, version, rec_id, &unit_vec(rec_id + 1_000, cfg.dim))?;
    }
    Ok(list)
}

fn seed_initial_index(
    engine: &TableEngine,
    target: &IndexTarget,
    ctx: &WriteContext,
    cfg: &SpfreshConfig,
    list_specs: &[(u32, usize)],
) -> Result<(VecIndexManifest, u64)> {
    let mut dir = CentroidDirectory::new(cfg.clone())?;
    dir.global_version = 1;
    let mut next_rec = 1u64;
    let mut total_bytes = 0u64;

    for &(list_id, count) in list_specs {
        let list = build_posting_list(cfg, list_id, 1, next_rec, count)?;
        next_rec += count as u64;
        dir.next_list_id = dir.next_list_id.max(list_id + 1);
        dir.entries.push(DirEntry {
            list_id,
            version: 1,
            count: count as u32,
            centroid: list.centroid.clone(),
        });
        let (_, new_b) = engine.execute_write_tx(target.table_id, ctx, |tx| {
            store_io::write_posting_list(tx, target.table_id, target.vidx_id, &list)
        })?;
        total_bytes = total_bytes.saturating_add(new_b);
    }

    let (_, dir_bytes) = engine.execute_write_tx(target.table_id, ctx, |tx| {
        store_io::write_centroid_directory_tx(tx, target.table_id, target.vidx_id, &dir)
    })?;
    total_bytes = total_bytes.saturating_add(dir_bytes);

    let manifest = VecIndexManifest {
        vector_count: next_rec - 1,
        list_count: list_specs.len() as u32,
        total_bytes,
        next_record_id: next_rec,
        next_record_version: 2,
    };
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    engine.execute_write_tx(target.table_id, ctx, |tx| {
        tx.put(&manifest_key, &manifest.encode())
    })?;

    Ok((manifest, dir_bytes))
}

#[test]
fn persist_multi_batch_deleted_lists_updates_manifest_and_survives_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-multi-batch-del.img");
    let store = open_store(&img_path);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(701);
    let dim = 64usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-multi-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    // Seed 10 lists including slab-spilled payloads (> 4 KiB) and inline payloads.
    let list_specs = [
        (0, 4),
        (1, 3),
        (2, 24), // slab-spilled posting + raw extents
        (3, 5),
        (4, 20), // slab-spilled
        (5, 6),
        (6, 7),
        (7, 18), // slab-spilled
        (8, 4),
        (9, 5),
    ];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let snap_before = store.snapshot()?;
    let slab = engine.slab_port();
    let retained_before =
        measure_retained_logical_bytes(&snap_before, slab.as_ref(), tid, vidx_id)?;
    let initial_inventory = measure_retained_logical_inventory(&snap_before, &target, None)?;
    assert_eq!(old_manifest.total_bytes, retained_before.total_bytes());
    assert_eq!(retained_before.list_keys, 10);
    assert_eq!(retained_before.raw_keys, 10);
    drop(snap_before);

    // Keep list 0 (updated) and list 1 (untouched); delete lists 2..=9 across multiple batches.
    let updated_list0 = build_posting_list(&cfg, 0, 2, 1, 6)?;
    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 10;
    new_dir.global_version = 2;
    new_dir.entries = vec![
        DirEntry {
            list_id: 0,
            version: 2,
            count: 6,
            centroid: updated_list0.centroid.clone(),
        },
        DirEntry {
            list_id: 1,
            version: 1,
            count: 3,
            centroid: unit_vec(101, dim),
        },
    ];
    let expected_new_dir_bytes = new_dir.encode()?.len() as u64;

    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: vec![updated_list0],
        deleted_list_ids: vec![2, 3, 4, 5, 6, 7, 8, 9],
        moved_records: Vec::new(),
        splits: 0,
        merges: 8,
        reassigned_vectors: 0,
    };

    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let commits_before = commits.count();
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 9,
        list_count: 2,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 10, // Forces multi-batch deletion across directory tx + follow-up batches.
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), initial_inventory);
    persist_mutation_batches(&engine, &target, &ctx, &plan, &mut state)?;
    let tx_commits = commits.count() - commits_before;

    // Verify multiple transactions were required to drain all deleted lists.
    assert!(
        tx_commits >= 3,
        "expected >= 3 transactions for multi-batch deleted-list cleanup, got {tx_commits}"
    );
    assert_eq!(state.del_list_idx, outcome.deleted_list_ids.len());
    assert_eq!(state.inventory.directory_bytes, expected_new_dir_bytes);
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
            .saturating_add(state.extent_bytes_added)
    );
    assert_eq!(state.inventory.cold_extent_bytes, 0);

    let snap_after = store.snapshot()?;
    let retained_after = measure_retained_logical_bytes(&snap_after, slab.as_ref(), tid, vidx_id)?;
    let manifest_after = read_manifest(&snap_after, tid, vidx_id)?;
    assert_eq!(retained_after.list_keys, 2);
    assert_eq!(retained_after.raw_keys, 2);
    assert_eq!(state.final_total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.total_bytes, retained_after.total_bytes());
    assert_eq!(manifest_after.vector_count, 9);
    assert_eq!(manifest_after.list_count, 2);
    drop(snap_after);

    // Reopen Store from disk and confirm manifest & retained logical extent bytes still match.
    drop(engine);
    drop(store);
    let reopened = open_store(&img_path);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained_after);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn stage_tx_batch_keeps_manifest_exact_at_every_commit_boundary_including_absent_lists()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-step-boundary.img");
    let store = open_store(&img_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(702);
    let dim = 16usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-step",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    let list_specs = [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8), (5, 9), (6, 10)];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 7;
    new_dir.global_version = 2;
    new_dir.entries = vec![DirEntry {
        list_id: 0,
        version: 1,
        count: 4,
        centroid: unit_vec(100, dim),
    }];

    // Interleave already-absent (e.g. cold-only) list IDs 99 and 100 with hot deleted lists.
    // With max_ops = 5, the directory-publication tx writes CentroidDirectory + manifest with
    // zero pre-manifest deletions, and every remaining list deletes in subsequent batches.
    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: Vec::new(),
        deleted_list_ids: vec![1, 99, 2, 3, 100, 4, 5, 6],
        moved_records: Vec::new(),
        splits: 0,
        merges: 6,
        reassigned_vectors: 0,
    };
    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let slab = engine.slab_port();
    let initial_inventory = {
        let snap = store.snapshot()?;
        measure_retained_logical_inventory(&snap, &target, None)?
    };
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 4,
        list_count: 1,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 5,
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(None, Vec::new(), initial_inventory);

    let mut tx_count = 0usize;
    let mut observed_dir_tx_with_pending_deletes = false;
    while !state.is_complete(&plan) {
        let invalidated_now = engine.execute_write_tx(tid, &ctx, |tx| {
            stage_tx_batch(tx, &target, &plan, &mut state)
        })?;
        tx_count += 1;
        if invalidated_now {
            engine.invalidate_spfresh_index(tid, vidx_id);
            if state.del_list_idx < outcome.deleted_list_ids.len() {
                observed_dir_tx_with_pending_deletes = true;
            }
        }
        assert!(state.dir_written);
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let persisted = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(
            persisted.total_bytes,
            retained.total_bytes(),
            "manifest total_bytes must match retained bytes at intermediate tx #{tx_count}"
        );
        assert_eq!(state.final_total_bytes, persisted.total_bytes);
    }

    assert!(
        observed_dir_tx_with_pending_deletes,
        "test must exercise post-directory deleted-list batches"
    );
    assert!(tx_count >= 5, "expected >= 5 txs, got {tx_count}");
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
    );
    assert_eq!(state.inventory.cold_extent_bytes, 0);
    let snap_final = store.snapshot()?;
    let retained_final = measure_retained_logical_bytes(&snap_final, slab.as_ref(), tid, vidx_id)?;
    assert_eq!(retained_final.list_keys, 1);
    assert_eq!(retained_final.raw_keys, 1);
    assert_eq!(state.final_total_bytes, retained_final.total_bytes());
    Ok(())
}

fn seed_vectors(
    engine: &TableEngine,
    store: &Store,
    tid: TableId,
    dim: usize,
    total: i64,
    seed: u64,
) -> Result<()> {
    const BATCH: usize = 8;
    // A background flush can keep chasing individual writes through the delete loop.
    // With no collector, those tiny CoW commits exhaust the 16 MiB tree region.
    // Leave half the soft watermark for the next batch and settle setup before LIRE.
    let watermark = store.overlay_soft_watermark_bytes();
    let mut generation = store.generation()?;
    for start in (0..total).step_by(BATCH) {
        let ops = (start..total)
            .take(BATCH)
            .map(|i| {
                let v = unit_vec(i as u64 + seed, dim);
                BatchWriteOp::Put(make_item("pk-a", i, i, "c", "t", None, Some(v)))
            })
            .collect();
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
        let pending = store.overlay_pending_bytes();
        assert!(
            pending < watermark,
            "seed reached background flush watermark"
        );
        assert_eq!(
            store.generation()?,
            generation,
            "unexpected tree commit during seeding"
        );
        if pending >= watermark / 2 {
            generation = store.flush_delta_overlay()?.generation;
        }
    }
    store.flush_delta_overlay()?;
    Ok(())
}

#[test]
fn ambiguous_vector_write_fences_until_reopen_and_replays_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("quartz.img");
    let tid = TableId(719);
    let item = |i| make_item("quartz", i, i, "c", "t", None, Some(unit_vec(i as u64, 8)));
    {
        let store = open_store(&path);
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        engine.create_table(&full_schema(tid, "quartz", QuantizationKind::Float32, 8, 4))?;
        store.inject_overlay_wal_sync_failure_after_write()?;
        let ambiguous = put(&engine, tid, item(1)).unwrap_err();
        assert_eq!(ambiguous.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());
        let rejected = put(&engine, tid, item(2)).unwrap_err();
        assert_eq!(rejected.kind(), model::ErrorKind::OutcomeUnknown);
    }

    let engine = TableEngine::new_for_test(open_store(&path));
    assert_eq!(
        get(&engine, tid, tkey("quartz", Some(1)), true)?,
        Some(item(1))
    );
    assert!(get(&engine, tid, tkey("quartz", Some(2)), true)?.is_none());
    let report = SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
    assert_eq!(report.compacted_vectors, 1);
    Ok(())
}

#[test]
fn maintain_once_multi_batch_deletions_matches_retained_inventory_and_reopen() -> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-maintain-once.img");
    // max_write_operations = 32 -> tx_batch_limits gives max_ops = 16, forcing multi-batch
    // deletion whenever maintenance merges away more than ~6 posting lists.
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let commits = Arc::new(CommitCounterBridge::default());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), commits.clone());

    let tid = TableId(703);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-e2e-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    // Insert enough vectors to split into > 8 posting lists.
    let total_vecs = 1_100i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 1)?;

    let r1 = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let snap1 = store.snapshot()?;
    let retained1 = measure_retained_logical_bytes(&snap1, slab.as_ref(), tid, vidx_id)?;
    let manifest1 = read_manifest(&snap1, tid, vidx_id)?;
    assert_eq!(r1.compacted_vectors, total_vecs as u64);
    assert!(
        manifest1.list_count >= 9,
        "expected >= 9 posting lists so bulk deletion forces multi-batch cleanup, got {}",
        manifest1.list_count
    );
    assert_eq!(r1.segment_bytes, retained1.total_bytes());
    assert_eq!(manifest1.total_bytes, retained1.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained1.hot_extent_bytes
    );
    drop(snap1);

    // Delete almost all vectors so LIRE merges away >= 8 posting lists in one maintenance pass.
    let keep = 12i64;
    for i in keep..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let commits_before_del = commits.count();
    let r2 = maint.maintain_once(tid, "vec-idx")?;
    let del_tx_commits = commits.count() - commits_before_del;
    assert!(
        del_tx_commits >= 3,
        "expected multi-batch maintenance commits during bulk delete, got {del_tx_commits}"
    );
    let snap2 = store.snapshot()?;
    let retained2 = measure_retained_logical_bytes(&snap2, slab.as_ref(), tid, vidx_id)?;
    let manifest2 = read_manifest(&snap2, tid, vidx_id)?;
    assert_eq!(r2.compacted_vectors, keep as u64);
    assert!(
        manifest1.list_count - manifest2.list_count >= 8,
        "expected >= 8 deleted lists to exercise multi-batch cleanup (before={}, after={})",
        manifest1.list_count,
        manifest2.list_count
    );
    assert_eq!(r2.segment_bytes, retained2.total_bytes());
    assert_eq!(manifest2.total_bytes, retained2.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained2.hot_extent_bytes
    );
    drop(snap2);

    // Delete the remaining vectors too to verify zero drift down to the final empty list.
    for i in 0..keep {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r3 = maint.maintain_once(tid, "vec-idx")?;
    let snap3 = store.snapshot()?;
    let retained3 = measure_retained_logical_bytes(&snap3, slab.as_ref(), tid, vidx_id)?;
    let manifest3 = read_manifest(&snap3, tid, vidx_id)?;
    assert_eq!(r3.compacted_vectors, 0);
    assert_eq!(manifest3.list_count, 1);
    assert_eq!(retained3.list_keys, 1);
    assert_eq!(retained3.raw_keys, 0);
    assert_eq!(r3.segment_bytes, retained3.total_bytes());
    assert_eq!(manifest3.total_bytes, retained3.total_bytes());
    assert_eq!(
        engine.vector_perf_metrics().hot_extent_bytes,
        retained3.hot_extent_bytes
    );
    drop(snap3);

    // Reopen Store from disk and re-verify persisted manifest matches retained bytes.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained3);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn reconciles_already_inflated_manifest_across_quiescent_noop_mutation_and_reopen() -> Result<()> {
    const PRE_UPGRADE_OVERCOUNT_BYTES: u64 = 10 * 1024;

    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-reconcile-inflated.img");
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(704);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-inflated",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    let total_vecs = 600i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 10)?;
    let _ = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let baseline = {
        let snap = store.snapshot()?;
        measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?
    };
    assert!(baseline.list_keys >= 4);

    // 1. Simulate a pre-upgrade #1524 inflated manifest (+10 KiB) with no pending deltas.
    let inflated = overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    assert_eq!(
        inflated.total_bytes,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES
    );

    let r_quiescent = maint.maintain_once(tid, "vec-idx")?;
    assert_eq!(r_quiescent.segment_bytes, baseline.total_bytes());
    {
        let snap = store.snapshot()?;
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            baseline.total_bytes()
        );
    }

    // 2. Re-inflate by +10 KiB and run a no-op tombstone delta pass (delete of non-existent key).
    overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    del(&engine, tid, tkey("pk-a", Some(999_999)))?;
    let r_noop = maint.maintain_once(tid, "vec-idx")?;
    assert_eq!(r_noop.segment_bytes, baseline.total_bytes());
    {
        let snap = store.snapshot()?;
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            baseline.total_bytes()
        );
    }

    // 3. Re-inflate by +10 KiB and run a real mutating maintenance pass with multi-batch deletes.
    overwrite_manifest_total_bytes(
        &engine,
        tid,
        vidx_id,
        baseline.total_bytes() + PRE_UPGRADE_OVERCOUNT_BYTES,
    )?;
    for i in 20..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r_mut = maint.maintain_once(tid, "vec-idx")?;
    let retained_after = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(r_mut.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        retained
    };

    // 4. Reopen Store from disk and confirm the reconciled manifest survives restart.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained_after);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn cold_sealed_lists_removed_and_updated_by_maintenance_deduct_cold_bytes_and_scope_hot_metric()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-cold-del.img");
    let limits = Limits {
        max_write_operations: 32,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&img_path, 32 << 20)?,
        limits.clone(),
    )?);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(705);
    let dim = 8usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-cold-del",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maint = SpfreshMaintainer::new(&engine);

    let total_vecs = 1_100i64;
    seed_vectors(&engine, &store, tid, dim, total_vecs, 100)?;

    let r1 = maint.maintain_once(tid, "vec-idx")?;
    let slab = engine.slab_port();
    let (retained1, all_list_ids) = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let dir = store_io::load_centroid_directory(&snap, slab.as_ref(), tid, vidx_id)?
            .expect("centroid directory should exist");
        let list_ids: Vec<u32> = dir.entries.iter().map(|e| e.list_id).collect();
        assert_eq!(r1.segment_bytes, retained.total_bytes());
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            retained.total_bytes()
        );
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        (retained, list_ids)
    };
    assert!(
        all_list_ids.len() >= 9,
        "expected >= 9 posting lists, got {}",
        all_list_ids.len()
    );

    // Seal half of the real posting lists to Cold Tier 2, leaving the other half hot.
    let seal_count = all_list_ids.len() / 2;
    let sealed_ids = &all_list_ids[..seal_count];
    let seal = engine.seal_cold_vector_lists(tid, "vec-idx", Some(sealed_ids))?;
    assert_eq!(seal.sealed_lists, seal_count);
    assert!(seal.segment_bytes > 0);
    assert_eq!(seal.deleted_hot_bytes, seal.segment_bytes);

    let retained_sealed = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        assert_eq!(retained.cold_lists, seal_count);
        assert_eq!(retained.cold_extent_bytes, seal.segment_bytes);
        assert_eq!(retained.total_bytes(), retained1.total_bytes());
        assert_eq!(
            read_manifest(&snap, tid, vidx_id)?.total_bytes,
            retained.total_bytes()
        );
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
        retained
    };

    // Delete almost all vectors so LIRE merges away the sealed cold lists (plus hot lists).
    let keep = 12i64;
    for i in keep..total_vecs {
        del(&engine, tid, tkey("pk-a", Some(i)))?;
    }
    let r2 = maint.maintain_once(tid, "vec-idx")?;
    let retained2 = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert!(
            retained.cold_lists < retained_sealed.cold_lists,
            "expected maintenance to remove at least one sealed cold list (before={}, after={})",
            retained_sealed.cold_lists,
            retained.cold_lists
        );
        assert_eq!(r2.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes,
            "hot_extent_bytes must remain strictly scoped to hot posting/raw keys"
        );
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
        retained
    };

    // Seal all remaining list(s) to cold, then mutate one vector so LIRE promotes a cold list
    // back to hot — ensuring pruned cold bytes are deducted without double-counting.
    let seal_all = engine.seal_cold_vector_lists(tid, "vec-idx", None)?;
    assert!(seal_all.sealed_lists >= 1);
    assert_eq!(engine.vector_perf_metrics().hot_extent_bytes, 0);
    {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        assert_eq!(retained.total_bytes(), retained2.total_bytes());
        assert_eq!(retained.hot_extent_bytes, 0);
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            retained.cold_extent_bytes
        );
    }

    let extra_op = BatchWriteOp::Put(make_item(
        "pk-a",
        total_vecs + 1,
        total_vecs + 1,
        "c",
        "t",
        None,
        Some(unit_vec(99_999, dim)),
    ));
    engine.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid,
            ops: vec![extra_op],
        }],
    })?;
    let r3 = maint.maintain_once(tid, "vec-idx")?;
    let retained3 = {
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let manifest = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(retained.cold_lists, 0);
        assert_eq!(retained.cold_extent_bytes, 0);
        assert_eq!(r3.segment_bytes, retained.total_bytes());
        assert_eq!(manifest.total_bytes, retained.total_bytes());
        assert_eq!(
            engine.vector_perf_metrics().hot_extent_bytes,
            retained.hot_extent_bytes
        );
        assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        retained
    };

    // Reopen Store from disk and re-verify persisted manifest matches retained bytes.
    drop(engine);
    drop(store);
    let reopened = Arc::new(Store::new(Group::open(&[img_path])?, limits)?);
    let reopened_engine = TableEngine::new_for_test(Arc::clone(&reopened));
    let snap_reopened = reopened.snapshot()?;
    let retained_reopened = measure_retained_logical_bytes(
        &snap_reopened,
        reopened_engine.slab_port().as_ref(),
        tid,
        vidx_id,
    )?;
    let manifest_reopened = read_manifest(&snap_reopened, tid, vidx_id)?;
    assert_eq!(retained_reopened, retained3);
    assert_eq!(
        manifest_reopened.total_bytes,
        retained_reopened.total_bytes()
    );
    Ok(())
}

#[test]
fn stage_tx_batch_atomically_deducts_pruned_cold_extents_and_reconciles_inflated_manifest()
-> Result<()> {
    let dir_tmp = tempfile::tempdir()?;
    let img_path = dir_tmp.path().join("spfresh-cold-step-boundary.img");
    let store = open_store(&img_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));

    let tid = TableId(706);
    let dim = 16usize;
    engine.create_table(&full_schema(
        tid,
        "spfresh-cold-step",
        QuantizationKind::Float32,
        dim as u16,
        4,
    ))?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let target = IndexTarget {
        table_id: tid,
        vidx_id,
        dim,
    };
    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::VectorCompact,
    };
    let cfg = SpfreshConfig::new(dim, DistanceMetric::Cosine, QuantizerKind::Float32);

    let list_specs = [(0, 4), (1, 5), (2, 6), (3, 7), (4, 8), (5, 9)];
    let (old_manifest, _old_dir_bytes) =
        seed_initial_index(&engine, &target, &ctx, &cfg, &list_specs)?;

    // Seal lists 1 and 2 to Cold Tier 2, leaving lists 0, 3, 4, 5 hot.
    let seal = engine.seal_cold_vector_lists(tid, "vec-idx", Some(&[1, 2]))?;
    assert_eq!(seal.sealed_lists, 2);
    assert!(seal.segment_bytes > 0);

    // Inflate the persisted manifest by +10 KiB to confirm stage_tx_batch reconciles against
    // the retained logical inventory rather than carrying forward old_manifest.total_bytes.
    overwrite_manifest_total_bytes(&engine, tid, vidx_id, old_manifest.total_bytes + 10 * 1024)?;

    let slab = engine.slab_port();
    let (initial_inventory, updated_cold_manifest, removed_cold_ptrs, expected_cold_removed) = {
        let snap = store.snapshot()?;
        let mut cold_m = load_cold_manifest_snap(&snap, slab.as_ref(), tid, vidx_id)?
            .expect("sealed lists should create ColdVectorManifest");
        let inv = measure_retained_logical_inventory(&snap, &target, Some(&cold_m))?;
        // Prune sealed list 2 (to be deleted), keeping sealed list 1 retained in ColdVectorManifest.
        let pruned = cold_m
            .lists
            .remove(&2)
            .expect("list 2 should be in ColdVectorManifest");
        let pruned_bytes = pruned.logical_bytes();
        let mut ptrs = vec![pruned.posting_ptr];
        ptrs.extend(pruned.raw_ptrs);
        (inv, Some(cold_m), ptrs, pruned_bytes)
    };
    assert!(expected_cold_removed > 0);

    // Keep hot list 0 and cold list 1; delete cold list 2 and hot lists 3, 4, 5 across batches.
    let mut new_dir = CentroidDirectory::new(cfg.clone())?;
    new_dir.next_list_id = 6;
    new_dir.global_version = 2;
    new_dir.entries = vec![
        DirEntry {
            list_id: 0,
            version: 1,
            count: 4,
            centroid: unit_vec(100, dim),
        },
        DirEntry {
            list_id: 1,
            version: 1,
            count: 5,
            centroid: unit_vec(101, dim),
        },
    ];
    let outcome = LireOutcome {
        directory: new_dir,
        updated_lists: Vec::new(),
        deleted_list_ids: vec![2, 3, 4, 5],
        moved_records: Vec::new(),
        splits: 0,
        merges: 4,
        reassigned_vectors: 0,
    };

    let manifest_key = VecIndexManifest::meta_key(tid, vidx_id)?;
    let plan = PersistPlan {
        manifest_key: &manifest_key,
        outcome: &outcome,
        kv_ops: &[],
        delta_keys_to_clear: &[],
        vector_count: 9,
        list_count: 2,
        next_record_id: old_manifest.next_record_id,
        max_seen_version: 3,
        max_ops: 5, // Forces directory tx + separate follow-up hot-list delete txs.
        max_bytes: 256 * 1024,
    };
    let mut state = PersistState::new(updated_cold_manifest, removed_cold_ptrs, initial_inventory);

    let mut tx_count = 0usize;
    while !state.is_complete(&plan) {
        let invalidated_now = engine.execute_write_tx(tid, &ctx, |tx| {
            stage_tx_batch(tx, &target, &plan, &mut state)
        })?;
        tx_count += 1;
        if invalidated_now {
            engine.invalidate_spfresh_index(tid, vidx_id);
        }
        assert!(state.dir_written);
        let snap = store.snapshot()?;
        let retained = measure_retained_logical_bytes(&snap, slab.as_ref(), tid, vidx_id)?;
        let persisted = read_manifest(&snap, tid, vidx_id)?;
        assert_eq!(
            persisted.total_bytes,
            retained.total_bytes(),
            "manifest total_bytes must match retained hot+cold+dir inventory at tx #{tx_count}"
        );
        assert_eq!(state.final_total_bytes, persisted.total_bytes);
    }

    assert!(tx_count >= 3, "expected >= 3 txs, got {tx_count}");
    assert_eq!(
        state.inventory.cold_extent_bytes,
        initial_inventory
            .cold_extent_bytes
            .saturating_sub(expected_cold_removed)
    );
    assert_eq!(
        state.inventory.hot_extent_bytes,
        initial_inventory
            .hot_extent_bytes
            .saturating_sub(state.extent_bytes_removed)
    );
    let snap_final = store.snapshot()?;
    let retained_final = measure_retained_logical_bytes(&snap_final, slab.as_ref(), tid, vidx_id)?;
    assert_eq!(retained_final.list_keys, 1);
    assert_eq!(retained_final.cold_lists, 1);
    assert_eq!(state.final_total_bytes, retained_final.total_bytes());
    Ok(())
}

#[test]
fn cold_bytes_reopen_and_dense_prune_preserve_other_index() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold-bytes-dense-reopen.img");
    let store = open_store(&path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let table_a = TableId(707);
    let table_b = TableId(708);
    let index_name = "vec-idx";
    let index_id = keys::deterministic_index_id(index_name);
    let dim = 8;
    let large_count = 32;
    for (table, name, count) in [
        (table_a, "cold-bytes-a", large_count),
        (table_b, "cold-bytes-b", 4),
    ] {
        engine.create_table(&full_schema(table, name, QuantizationKind::Float32, dim, 4))?;
        for i in 0..count {
            let vector = unit_vec(table.get() + i as u64, usize::from(dim));
            put(
                &engine,
                table,
                make_item("pk", i, i, "c", "t", None, Some(vector)),
            )?;
        }
        SpfreshMaintainer::new(&engine).maintain_once(table, index_name)?;
    }
    let a = engine.seal_cold_vector_lists(table_a, index_name, None)?;
    assert!(a.segment_bytes > 0);
    drop(engine);
    drop(store);

    let store = open_store(&path);
    let slab = Arc::new(SlabFabric::open_embedded_container(
        store.block_container(),
        None,
    )?);
    let engine = TableEngine::new(Arc::clone(&store), slab.clone());
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        a.segment_bytes
    );
    let a_cold = load_cold_manifest_snap(&store.snapshot()?, slab.as_ref(), table_a, index_id)?
        .expect("reopened index A must still have cold extents");
    let b = engine.seal_cold_vector_lists(table_b, index_name, None)?;
    assert!(b.segment_bytes > 0 && b.segment_bytes < a.segment_bytes);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        a.segment_bytes + b.segment_bytes
    );

    for i in 0..large_count {
        del(&engine, table_a, tkey("pk", Some(i)))?;
    }
    SpfreshMaintainer::new(&engine).maintain_once(table_a, index_name)?;
    let snap = store.snapshot()?;
    assert!(load_cold_manifest_snap(&snap, slab.as_ref(), table_a, index_id)?.is_none());
    let b_cold = load_cold_manifest_snap(&snap, slab.as_ref(), table_b, index_id)?
        .expect("index B must retain its cold extents");
    assert_eq!(b_cold.total_logical_bytes(), b.segment_bytes);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        b.segment_bytes
    );
    for extent in a_cold.lists.into_values() {
        for ptr in std::iter::once(extent.posting_ptr).chain(extent.raw_ptrs) {
            assert!(slab.cas_index().lookup_live_ptr(ptr.content_id).is_none());
        }
    }
    Ok(())
}

#[test]
fn cold_bytes_reopen_and_sparse_prune_and_table_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("cold-bytes-sparse-delete.img");
    let store = open_store(&path);
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    let table = TableId(709);
    let index_name = "splade_idx";
    let index_id = keys::deterministic_index_id(index_name);
    engine.create_table(&hybrid_schema(table, "cold-bytes-sparse"))?;
    for (sk, term) in [(1, 1), (2, 2)] {
        put(
            &engine,
            table,
            [
                ("pk".into(), AttributeValue::S("pk".into())),
                ("sk".into(), AttributeValue::N(sk.to_string())),
                ("sv".into(), AttributeValue::SparseVector(vec![(term, 1.0)])),
            ]
            .into_iter()
            .collect(),
        )?;
    }
    let seal = engine.seal_cold_sparse_lists(table, index_name, None)?;
    assert_eq!(seal.sealed_lists, 2);
    assert!(seal.segment_bytes > 0);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal.segment_bytes
    );
    drop(engine);
    drop(store);

    let store = open_store(&path);
    let slab = Arc::new(SlabFabric::open_embedded_container(
        store.block_container(),
        None,
    )?);
    let engine = TableEngine::new(Arc::clone(&store), slab.clone());
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal.segment_bytes
    );
    let cold = load_cold_sparse_manifest_snap(&store.snapshot()?, slab.as_ref(), table, index_id)?
        .expect("reopened sparse index must have a cold manifest");
    let first = cold.buckets[&keys::sparse_bucket_id(1)];
    let second = cold.buckets[&keys::sparse_bucket_id(2)];

    del(&engine, table, tkey("pk", Some(1)))?;
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        u64::from(second.raw_len)
    );
    assert!(slab.cas_index().lookup_live_ptr(first.content_id).is_none());

    engine.delete_table(table)?;
    assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
    assert!(
        slab.cas_index()
            .lookup_live_ptr(second.content_id)
            .is_none()
    );
    let table_prefix = keys::table_prefix(table)?;
    assert!(
        store
            .snapshot()?
            .scan_prefix(&table_prefix, None, 1)?
            .entries
            .is_empty()
    );
    Ok(())
}
