//! Wave 18C (`K = 4`) multi-shard TableEngine integration tests exercising:
//! - Reusable `K4TableCluster` (`DEFAULT_TEST_SHARD_COUNT = 4`)
//! - Primary -> Follower replication, Follower write-fencing, and restart/failover parity
//! - Delete, TTL expiry (`TtlReaper`), 2PC (`Prepare`/`Abort`/`Commit`), partition split
//!   (`export_range_snapshot_page` / `import_range_snapshot` / `seal_split_range` / `purge_fenced_out_split_range`),
//!   and `delete_table` with `assert_zero_residual_storage` (`0` KV keys + `0` `CasIndex` live bytes/extents).

use crate::{
    test_support::{
        DEFAULT_TEST_SHARD_COUNT, K4TableCluster, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, del, full_schema, get, make_item, put,
        slab_live_extent_count, tkey,
    },
    workers::TtlReaper,
};
use contracts::{
    slab::SlabPort,
    table::{
        AbortTransactReq, AttributeValue, CommitTransactReq, KeyScalar, PartitionId,
        PrepareTransactReq, QuantizationKind, SplitPurgeReq, SplitSealReq, TableId, TableKey,
        TablePort, TransactId, TransactWriteAction,
    },
};
use model::{Error, Result};

#[test]
fn wave18c_k4_table_delete_ttl_2pc_split_drop_zero_residual_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("w18c-tbl-k4")?;
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    assert!(cluster.shard_for_pk("route-probe") < DEFAULT_TEST_SHARD_COUNT);

    let tid = TableId(18_901);
    let schema = full_schema(tid, "wave18c-k4-orders", QuantizationKind::Float32, 4, 4);
    for s in 0..DEFAULT_TEST_SHARD_COUNT {
        cluster.primary_engines[s].create_table(&schema)?;
    }

    // 1. Seed large Slab-backed items across ALL 4 shards (surviving + to-be-deleted + TTL-expiring).
    let mut surviving_keys: Vec<Vec<TableKey>> = vec![Vec::new(); DEFAULT_TEST_SHARD_COUNT];
    for (s, shard_keys) in surviving_keys.iter_mut().enumerate() {
        let eng = &cluster.primary_engines[s];
        // Surviving item with 24 KiB blob so it spills to SlabFabric.
        let pk_keep = format!("s{s}-keep");
        let mut keep_item = make_item(
            &pk_keep,
            1,
            100,
            "live",
            "keep-item",
            Some(9_999_999_999),
            Some(vec![1.0, s as f32 * 0.25, 0.0, 0.0]),
        );
        keep_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xA0 + s as u8; 24 * 1024]),
        );
        put(eng, tid, keep_item)?;
        shard_keys.push(tkey(&pk_keep, Some(1)));

        // Item to be deleted directly.
        let pk_del = format!("s{s}-delete");
        let mut del_item = make_item(&pk_del, 2, 200, "tmp", "delete-me", None, None);
        del_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xB0 + s as u8; 20 * 1024]),
        );
        put(eng, tid, del_item)?;
        del(eng, tid, tkey(&pk_del, Some(2)))?;
        assert!(get(eng, tid, tkey(&pk_del, Some(2)), true)?.is_none());

        // TTL-expiring item.
        let pk_ttl = format!("s{s}-ttl");
        let mut ttl_item = make_item(&pk_ttl, 3, 300, "exp", "expire-me", Some(500), None);
        ttl_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xC0 + s as u8; 20 * 1024]),
        );
        put(eng, tid, ttl_item)?;
        let reaped = TtlReaper::new(eng).reap_expired_once(tid, 1_000, 16)?;
        assert_eq!(reaped, 1, "shard {s} TTL reaper must expire exactly 1 item");
        assert!(get(eng, tid, tkey(&pk_ttl, Some(3)), true)?.is_none());

        // 2PC Prepare + Abort (must leave zero staged row/lock residue).
        let abort_tx = TransactId([0xA0 + s as u8; 16]);
        let pk_abort = format!("s{s}-2pc-abort");
        let mut abort_item = make_item(&pk_abort, 4, 400, "tx", "aborted", None, None);
        abort_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xD0 + s as u8; 20 * 1024]),
        );
        eng.prepare_transact_item(&PrepareTransactReq {
            tx_id: abort_tx,
            partition_id: PartitionId(1),
            action: TransactWriteAction::Put {
                table_id: tid,
                item: abort_item,
                condition: None,
            },
        })?;
        eng.abort_transact(&AbortTransactReq {
            tx_id: abort_tx,
            table_id: tid,
            partition_id: PartitionId(1),
        })?;
        assert!(get(eng, tid, tkey(&pk_abort, Some(4)), true)?.is_none());

        // 2PC Prepare + Commit (must replicate and survive failover).
        let commit_tx = TransactId([0xC0 + s as u8; 16]);
        let pk_commit = format!("s{s}-2pc-commit");
        let mut commit_item = make_item(&pk_commit, 5, 500, "tx", "committed", None, None);
        commit_item.insert(
            "payload".into(),
            AttributeValue::B(vec![0xE0 + s as u8; 20 * 1024]),
        );
        eng.prepare_transact_item(&PrepareTransactReq {
            tx_id: commit_tx,
            partition_id: PartitionId(1),
            action: TransactWriteAction::Put {
                table_id: tid,
                item: commit_item,
                condition: None,
            },
        })?;
        eng.commit_transact(&CommitTransactReq {
            tx_id: commit_tx,
            table_id: tid,
            partition_id: PartitionId(1),
        })?;
        shard_keys.push(tkey(&pk_commit, Some(5)));
    }

    assert!(
        cluster.slab.cas_index().live_bytes() > 0 && slab_live_extent_count(&cluster.slab) > 0,
        "expected live SlabFabric extents before failover and drop"
    );

    // 2. Verify Primary -> Follower failover parity, Follower write-fencing, and restart survival across all 4 shards.
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &surviving_keys)?;

    // 3. Exercise cross-shard partition split (shard 0 -> shard 1) and source purge.
    let split_tid = TableId(18_902);
    let split_schema = full_schema(
        split_tid,
        "wave18c-k4-split",
        QuantizationKind::Float32,
        4,
        4,
    );
    cluster.primary_engines[0].create_table(&split_schema)?;
    cluster.primary_engines[1].create_table(&split_schema)?;
    for i in 0..4i64 {
        let mut item = make_item(
            &format!("sp-{i:02}"),
            i + 1,
            i * 10,
            "sp",
            "split",
            None,
            None,
        );
        item.insert(
            "payload".into(),
            AttributeValue::B(vec![0x55 + i as u8; 20 * 1024]),
        );
        put(&cluster.primary_engines[0], split_tid, item)?;
    }
    let split_med = cluster.primary_engines[0]
        .find_median_split_key(split_tid, &[], None)?
        .expect("split median key");
    let (page, next) = cluster.primary_engines[0].export_range_snapshot_page(
        split_tid,
        &split_med,
        None,
        None,
        4 * 1024 * 1024,
    )?;
    assert!(next.is_none());
    let imported = cluster.primary_engines[1].import_range_snapshot(&page)?;
    assert!(imported > 0);
    cluster.primary_engines[0].seal_split_range(&contracts::table::SplitSealReq::unconditional(
        split_tid,
        vec![],
        Some(split_med.clone()),
    ))?;
    let purged = cluster.primary_engines[0].purge_fenced_out_split_range_all(
        split_tid,
        &[],
        Some(&split_med),
    )?;
    assert_eq!(purged, imported as u64);

    // 4. Drop both tables across all 4 shards, seal & compact SlabFabric, and prove EXACT ZERO RESIDUAL.
    for s in 0..DEFAULT_TEST_SHARD_COUNT {
        cluster.primary_engines[s].delete_table(tid)?;
    }
    cluster.primary_engines[0].delete_table(split_tid)?;
    cluster.primary_engines[1].delete_table(split_tid)?;
    let _ = cluster.slab.seal_active_slab()?;
    let _ = cluster.slab.compact()?;

    assert_zero_residual_storage(&cluster.primary_stores, &[tid, split_tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid, split_tid], &cluster.slab)?;
    Ok(())
}

fn assert_rejected_purges(cluster: &K4TableCluster, req: &SplitPurgeReq) -> Result<()> {
    let tid = req.table_id;
    let mid = KeyScalar::String("b".into()).encode_order_key()?;
    let end = req.keep_end_pk.as_ref().expect("bounded keep range");
    for s in 0..cluster.shard_count() {
        let engine = &cluster.primary_engines[s];
        let before = engine.table_metrics(tid)?;
        let primary = cluster.primary_stores[s].generation()?;
        let follower = cluster.follower_stores[s].generation()?;
        for (start, stop, op_id) in [
            (vec![], Some(vec![]), req.op_id),
            (end.clone(), Some(mid.clone()), req.op_id),
            (vec![], Some(vec![]), 0),
        ] {
            assert!(matches!(
                engine.purge_fenced_out_split_range(&SplitPurgeReq {
                    keep_start_pk: start,
                    keep_end_pk: stop,
                    op_id,
                    ..req.clone()
                }),
                Err(Error::InvalidArgument(_))
            ));
        }
        for (start, stop, op_id) in [
            (mid.clone(), Some(end.clone()), req.op_id),
            (vec![], Some(mid.clone()), req.op_id),
            (vec![], None, req.op_id),
            (vec![], Some(end.clone()), req.op_id - 1),
        ] {
            assert!(matches!(
                engine.purge_fenced_out_split_range(&SplitPurgeReq {
                    keep_start_pk: start,
                    keep_end_pk: stop,
                    op_id,
                    ..req.clone()
                }),
                Err(Error::Conflict(_))
            ));
        }
        let after = engine.table_metrics(tid)?;
        assert_eq!(after.item_count, before.item_count);
        assert_eq!(after.total_bytes, before.total_bytes);
        assert_eq!(cluster.primary_stores[s].generation()?, primary);
        assert_eq!(cluster.follower_stores[s].generation()?, follower);
    }
    Ok(())
}

#[test]
fn guarded_split_purge_requires_persisted_range_after_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("guarded-purge")?;
    let tid = TableId(18_903);
    let schema = full_schema(tid, "guarded-purge", QuantizationKind::Float32, 4, 4);
    let req = SplitPurgeReq {
        table_id: tid,
        keep_start_pk: vec![],
        keep_end_pk: Some(KeyScalar::String("c".into()).encode_order_key()?),
        after_row_key: None,
        op_id: 42,
    };
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        for pk in ["a", "b", "c"] {
            let mut item = make_item(pk, 1, 1, "split", "payload", None, None);
            item.insert(
                "payload".into(),
                AttributeValue::B(vec![pk.as_bytes()[0] + s as u8; 20 * 1024]),
            );
            put(engine, tid, item)?;
        }
        engine.seal_split_range(
            &SplitSealReq::conditional(tid, vec![], req.keep_end_pk.clone(), 0, req.op_id)
                .with_op_id(req.op_id),
        )?;
        assert_eq!(
            cluster.follower_engines[s].split_state(tid)?,
            engine.split_state(tid)?
        );
        assert!(matches!(
            cluster.follower_engines[s].purge_fenced_out_split_range(&req),
            Err(Error::Conflict(_))
        ));
    }
    assert!(slab_live_extent_count(&cluster.slab) > 0);
    assert_rejected_purges(&cluster, &req)?;

    // Promote the persisted follower images and replicate back to the former primaries.
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    assert_rejected_purges(&cluster, &req)?;
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        assert_eq!(engine.table_metrics(tid)?.item_count, 3);
        let page = engine.purge_fenced_out_split_range(&req)?;
        assert_eq!(page.purged, 1);
        assert!(page.complete);
        assert_eq!(
            cluster.follower_engines[s].table_metrics(tid)?.item_count,
            2
        );
        let retry = engine.purge_fenced_out_split_range(&req)?;
        assert!(retry.complete && retry.purged == 0);
        engine.seal_split_range(&SplitSealReq::source_release(
            tid,
            vec![],
            req.keep_end_pk.clone(),
            req.op_id,
            req.op_id,
        ))?;
    }
    let retained = vec![vec![tkey("a", Some(1)), tkey("b", Some(1))]; cluster.shard_count()];
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &retained)?;
    assert_rejected_purges(&cluster, &req)?;
    for engine in &cluster.primary_engines {
        let state = engine.split_state(tid)?;
        let release = SplitSealReq::source_release(
            tid,
            vec![],
            req.keep_end_pk.clone(),
            req.op_id,
            req.op_id,
        );
        assert_eq!(engine.seal_split_range(&release)?, state.epoch);
        assert!(matches!(
            engine.seal_split_range(&SplitSealReq::target_seal(
                tid,
                vec![],
                req.keep_end_pk.clone(),
                req.op_id
            )),
            Err(Error::Conflict(_))
        ));
        assert_eq!(engine.split_state(tid)?, state);
        let replay = engine.purge_fenced_out_split_range(&req)?;
        assert!(replay.complete && replay.purged == 0);
        assert_eq!(engine.table_metrics(tid)?.item_count, 2);
        engine.delete_table(tid)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)
}

fn check_seal_replays(
    cluster: &K4TableCluster,
    exact: &SplitSealReq,
    rejected: &[SplitSealReq],
) -> Result<()> {
    let tid = exact.table_id;
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        let state = engine.split_state(tid)?;
        assert_eq!(state.retired_op_watermark, exact.op_id);
        assert_eq!(state.owner_token, 0);
        assert_eq!(state.role, exact.role);
        assert_eq!(state.start_pk, exact.start_pk);
        assert_eq!(state.end_pk, exact.end_pk);
        let primary = cluster.primary_stores[s].generation()?;
        let follower = cluster.follower_stores[s].generation()?;
        assert_eq!(engine.seal_split_range(exact)?, state.epoch);
        for request in rejected {
            assert!(
                matches!(engine.seal_split_range(request), Err(Error::Conflict(_))),
                "{request:?}"
            );
        }
        assert_eq!(engine.split_state(tid)?, state);
        assert_eq!(cluster.follower_engines[s].split_state(tid)?, state);
        assert_eq!(cluster.primary_stores[s].generation()?, primary);
        assert_eq!(cluster.follower_stores[s].generation()?, follower);
    }
    Ok(())
}

#[test]
fn bounded_source_abort_restores_only_the_acquired_range_after_takeover() -> Result<()> {
    let mut cluster = K4TableCluster::new("bounded-source-abort")?;
    let tid = TableId(18_905);
    let schema = full_schema(tid, "hazel-inventory-812", QuantizationKind::Float32, 4, 4);
    let key = |s: &str| KeyScalar::String(s.into()).encode_order_key();
    let start = key("a")?;
    let end = key("z")?;
    let original = SplitSealReq::unconditional(tid, start.clone(), Some(end.clone()));
    let acquire =
        SplitSealReq::conditional(tid, start.clone(), Some(key("m")?), 0, 12).with_op_id(12);
    let abort = |upper| SplitSealReq::source_abort(tid, start.clone(), upper, 12, 12);
    let exact = abort(Some(end));
    let rejected = [abort(None), abort(Some(key("zz")?)), abort(Some(key("t")?))];
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
        engine.seal_split_range(&original)?;
        engine.seal_split_range(&acquire)?;
    }
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        let active = engine.split_state(tid)?;
        assert_eq!(active.owner_token, 12);
        assert_eq!(active.end_pk, acquire.end_pk);
        let primary = cluster.primary_stores[s].generation()?;
        let follower = cluster.follower_stores[s].generation()?;
        assert_eq!(engine.seal_split_range(&acquire)?, active.epoch);
        for req in &rejected {
            assert!(
                matches!(engine.seal_split_range(req), Err(Error::Conflict(_))),
                "{req:?}"
            );
            assert_eq!(engine.split_state(tid)?, active);
            assert_eq!(cluster.follower_engines[s].split_state(tid)?, active);
            assert_eq!(cluster.primary_stores[s].generation()?, primary);
            assert_eq!(cluster.follower_stores[s].generation()?, follower);
        }
        assert_eq!(engine.seal_split_range(&exact)?, active.epoch + 1);
    }
    cluster.restart();
    check_seal_replays(&cluster, &exact, &rejected)?;
    for engine in &cluster.primary_engines {
        engine.delete_table(tid)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)
}

#[test]
fn split_retirement_requires_role_and_import_ownership_after_takeover() -> Result<()> {
    let mut cluster = K4TableCluster::new("seal-roles")?;
    let tid = TableId(18_904);
    let schema = full_schema(tid, "juniper-ledger-739", QuantizationKind::Float32, 4, 4);
    let abort = |id| SplitSealReq::source_abort(tid, vec![], None, id, id);
    let release = |id| SplitSealReq::source_release(tid, vec![], None, id, id);
    let target = |id| SplitSealReq::target_seal(tid, vec![], None, id);
    let mid = KeyScalar::String("juniper".into()).encode_order_key()?;
    let acquire =
        |id| SplitSealReq::conditional(tid, vec![], Some(mid.clone()), 0, id).with_op_id(id);
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        let initial = engine.split_state(tid)?;
        for req in [
            target(11),
            release(11),
            target(0),
            SplitSealReq::source_abort(tid, vec![], Some(mid.clone()), 11, 11),
        ] {
            assert!(matches!(
                engine.seal_split_range(&req),
                Err(Error::Conflict(_))
            ));
            assert_eq!(engine.split_state(tid)?, initial);
        }
        assert_eq!(engine.seal_split_range(&abort(11))?, initial.epoch + 1);
        assert_eq!(
            cluster.follower_engines[s].split_state(tid)?,
            engine.split_state(tid)?
        );
    }
    let stale = [
        acquire(11),
        target(11),
        release(11),
        target(12),
        release(12),
    ];
    check_seal_replays(&cluster, &abort(11), &stale)?;
    cluster.restart();
    check_seal_replays(&cluster, &abort(11), &stale)?;

    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    check_seal_replays(&cluster, &abort(11), &stale)?;

    let pk = "cypress-902";
    let item = make_item(pk, 7, 29, "ledger", "custom entry", None, None);
    put(&cluster.primary_engines[0], tid, item.clone())?;
    let (page, next) =
        cluster.primary_engines[0].export_range_snapshot_page(tid, &[], None, None, 64 * 1024)?;
    assert!(next.is_none());
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        engine.seal_split_range(&acquire(12))?;
        assert!(matches!(
            engine.seal_split_range(&SplitSealReq::target_seal(
                tid,
                vec![],
                Some(mid.clone()),
                12
            )),
            Err(Error::Conflict(_))
        ));
        engine.seal_split_range(&abort(12))?;
        assert!(matches!(
            engine.seal_split_range(&target(13)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(engine.import_range_snapshot_for_op(&page, 13)?, 1);
        let active = engine.split_state(tid)?;
        assert_eq!(active.owner_token, 13);
        assert_eq!(active.retired_op_watermark, 12);
        assert_eq!(cluster.follower_engines[s].split_state(tid)?, active);
        assert!(matches!(
            cluster.follower_engines[s].seal_split_range(&target(13)),
            Err(Error::Conflict(_))
        ));
    }

    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    let wrong_range = SplitSealReq::target_seal(tid, mid.clone(), None, 13);
    let mut wrong_owner = target(13);
    wrong_owner.expected_owner_token = Some(14);
    let invalid = [
        target(12),
        target(14),
        abort(13),
        release(13),
        wrong_range,
        wrong_owner,
    ];
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        let active = engine.split_state(tid)?;
        assert_eq!(
            get(engine, tid, tkey(pk, Some(7)), true)?,
            Some(item.clone())
        );
        for req in &invalid {
            assert!(matches!(
                engine.seal_split_range(req),
                Err(Error::Conflict(_))
            ));
            assert_eq!(engine.split_state(tid)?, active);
        }
        assert_eq!(engine.seal_split_range(&target(13))?, active.epoch + 1);
        assert_eq!(
            cluster.follower_engines[s].split_state(tid)?,
            engine.split_state(tid)?
        );
    }
    check_seal_replays(&cluster, &target(13), &invalid)?;
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    check_seal_replays(&cluster, &target(13), &invalid)?;
    for engine in &cluster.primary_engines {
        assert!(matches!(
            engine.import_range_snapshot_for_op(&page, 13),
            Err(Error::Conflict(_))
        ));
        engine.delete_table(tid)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)
}
