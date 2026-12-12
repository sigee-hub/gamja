use super::*;
use crate::{
    engine::{KvDurabilityPort, WriteContext, WriteOpKind},
    keys,
    test_support::{get, put, simple_schema, temp_engine, temp_store, tkey, vec_req},
};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, DeleteItemReq, DistanceMetric,
    KeyCondition, KeyScalar, PutItemReq, QuantizationKind, QueryReq, ReturnValues, TablePort,
    UpdateExpr, UpdateItemReq, VectorIndexSpec, VectorSearchPort,
};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    },
};

struct CapturingBridge(Arc<Store>, Mutex<Vec<(TableId, Vec<u8>)>>);
impl KvDurabilityPort for CapturingBridge {
    fn commit_kv_ops(&self, scope_id: u64, buf: &[u8]) -> Result<bool> {
        let table_id = TableId(scope_id);
        assert_eq!(&buf[..4], b"TKV1");
        let u32_at = |p: usize| u32::from_be_bytes(buf[p..p + 4].try_into().unwrap());
        let (count, mut pos, mut ops) = (u32_at(4) as usize, 8usize, Vec::new());
        for _ in 0..count {
            let (tag, klen) = (buf[pos], u32_at(pos + 1) as usize);
            let key = buf[pos + 5..pos + 5 + klen].to_vec();
            pos += 5 + klen;
            match tag {
                1 => {
                    let vl = u32_at(pos) as usize;
                    ops.push((1u8, key, buf[pos + 4..pos + 4 + vl].to_vec()));
                    pos += 4 + vl;
                }
                2 => ops.push((2u8, key, vec![])),
                other => panic!("tag {other}"),
            }
        }
        assert_eq!(pos, buf.len());
        self.0.transaction_wait(Duration::from_secs(5), |tx| {
            for (tag, k, p) in &ops {
                match tag {
                    1 => tx.put(k, p)?,
                    _ => tx.delete(k)?,
                }
            }
            Ok(())
        })?;
        self.1.lock().push((table_id, buf.to_vec()));
        Ok(true)
    }
}

#[test]
fn tkv1_overlay_overflow_delete_and_split_range_read_fencing() -> Result<()> {
    let (_d1, store) = temp_store("tkv-overlay.img", 32 << 20)?;
    let bridge = Arc::new(CapturingBridge(store.clone(), Mutex::default()));
    let engine = TableEngine::with_bridge_for_test(store, bridge.clone());
    let tid = TableId(42);
    engine.create_table(&simple_schema(tid, "overlay-test", "pk", false))?;
    let item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("big".into())),
        ("blob".into(), AttributeValue::B(vec![0xAB; 72 * 1024])),
    ]);
    put(&engine, tid, item.clone())?;
    assert!(
        get(&engine, tid, tkey("big", None), false)? == Some(item) && bridge.1.lock().len() >= 2
    );
    engine.delete_table(tid)?;
    assert!(
        matches!(engine.get_table_schema(tid), Err(Error::NotFound))
            && matches!(engine.delete_table(tid), Err(Error::NotFound))
    );
    let _ = WriteOpKind::DeleteTable;

    let (_d2, _s2, eng2) = temp_engine("split-fence.img")?;
    let tid2 = TableId(43);
    let mut schema = simple_schema(tid2, "split-fence", "pk", false);
    schema.vector_indexes.push(VectorIndexSpec {
        name: "vec_idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 1,
    });
    eng2.create_table(&schema)?;
    for pk in ["a", "z"] {
        put(
            &eng2,
            tid2,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("emb".into(), AttributeValue::V(vec![1.0, 0.0, 0.0, 0.0])),
            ]),
        )?;
    }
    let split = KeyScalar::String("m".into()).encode_order_key()?;
    eng2.seal_split_range(&contracts::table::SplitSealReq::unconditional(
        tid2,
        vec![],
        Some(split),
    ))?;
    let out = tkey("z", None);
    assert!(matches!(
        get(&eng2, tid2, out.clone(), false),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        eng2.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid2,
                keys: vec![out],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new()
            }]
        }),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        eng2.query(&QueryReq {
            table_id: tid2,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("z".into()))])
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None
        }),
        Err(Error::Conflict(_))
    ));
    let mut vq = vec_req(tid2, "vec_idx", vec![1.0, 0.0, 0.0, 0.0], 5);
    vq.partition_key = Some(AttributeValue::S("z".into()));
    assert!(
        matches!(eng2.vector_query(&vq), Err(Error::Conflict(_)))
            && get(&eng2, tid2, tkey("a", None), false)?.is_some()
    );
    Ok(())
}

#[test]
fn write_tx_zero_copy_helpers_preserve_visibility_accounting_and_chunked_rows() -> Result<()> {
    let (_dir, store) = temp_store("wtx-zerocopy.img", 32 << 20)?;
    let tid = TableId(55);
    let k1 = keys::meta_key(tid, b"k1")?;
    let k2 = keys::meta_key(tid, b"k2")?;
    let ext_k = keys::vec_list_extent_key(tid, 1, 7)?;

    store.transaction_wait(Duration::from_secs(5), |tx| tx.put(&k1, b"snap-v1"))?;

    let snap = store.snapshot()?;
    let slab = crate::engine::cold_runtime::test_slab_port_for_store(&store);
    let mut wtx = TableWriteTx::new(snap, Arc::clone(&slab));
    assert!(wtx.contains_key(&k1)?);
    assert!(wtx.value_equals(&k1, b"snap-v1")?);
    assert!(!wtx.contains_key(&k2)?);
    assert_eq!(wtx.with_value(&k1, |v| Ok(v.len()))?, Some(7));

    // Owned put + in-place overwrite preserves exact estimated TKV1 wire bytes and op count.
    wtx.put_owned(k2.clone(), b"first".to_vec())?;
    assert_eq!(wtx.staged_len(), 1);
    assert_eq!(wtx.staged_tx_ops(), 1);
    assert!(wtx.value_equals(&k2, b"first")?);

    wtx.put_value_owned(&k2, b"second-longer".to_vec())?;
    assert_eq!(wtx.staged_len(), 1);
    assert_eq!(wtx.staged_tx_ops(), 1);
    assert!(wtx.value_equals(&k2, b"second-longer")?);

    // Owned put on vector list key + zero-copy borrow via with_value.
    wtx.put_owned(ext_k.clone(), vec![0x5a; 2048])?;
    assert_eq!(wtx.staged_tx_ops(), 2);
    assert_eq!(wtx.with_value(&ext_k, |v| Ok(v.len()))?, Some(2048));

    // Owned delete hides snapshot key.
    wtx.delete_owned(k1.clone())?;
    assert!(!wtx.contains_key(&k1)?);
    assert!(!wtx.value_equals(&k1, b"snap-v1")?);

    // Verify estimated_tkv1_bytes matches actual encoded TKV1 frame size.
    let encoded = wtx.encode_tkv1()?;
    assert_eq!(wtx.estimated_tkv1_bytes(), encoded.len());

    // Slab-spilled payload round-trip via zero-copy `decode_row_from_write_tx` and `decode_row_from_snapshot`.
    let big_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("chunked".into())),
        ("data".into(), AttributeValue::B(vec![0x7f; 110 * 1024])),
    ]);
    let row_k = keys::row_key(tid, &tkey("chunked", None))?;
    let row_val = crate::engine::codec::encode_row_for_write_tx(&mut wtx, &big_item, None)?;
    assert_eq!(row_val[0], crate::engine::codec::ROW_TAG_SLAB);
    wtx.put_owned(row_k.clone(), row_val)?;
    let decoded_in_tx = wtx
        .with_value(&row_k, |raw| {
            crate::engine::codec::decode_row_from_write_tx(&wtx, raw)
        })?
        .expect("slab row in tx");
    assert_eq!(decoded_in_tx, big_item);

    wtx.drop_snapshot();
    wtx.apply_to_store(&store, Duration::from_secs(5))?;

    let post_snap = store.snapshot()?;
    let raw_post = post_snap.get(&row_k)?.expect("persisted slab row");
    assert_eq!(
        crate::engine::codec::decode_row_from_snapshot(&post_snap, slab.as_ref(), &raw_post)?,
        big_item
    );

    // SF-32: >256 KiB (350 KiB) item spills via ROW_TAG_SLAB_MULTI and round-trips/deletes cleanly.
    let multi_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("multi-350k".into())),
        ("data".into(), AttributeValue::B(vec![0x5c; 350 * 1024])),
    ]);
    let multi_k = keys::row_key(tid, &tkey("multi-350k", None))?;
    let mut multi_wtx = TableWriteTx::new(store.snapshot()?, Arc::clone(&slab));
    let multi_val =
        crate::engine::codec::encode_row_for_write_tx(&mut multi_wtx, &multi_item, None)?;
    assert_eq!(multi_val[0], crate::engine::codec::ROW_TAG_SLAB_MULTI);
    assert!(crate::engine::codec::stored_row_logical_bytes(&multi_val)? > 350 * 1024);
    let ptrs = crate::engine::codec::decode_slab_row_ptrs(&multi_val)?;
    assert_eq!(ptrs.len(), 2);
    multi_wtx.put_owned(multi_k.clone(), multi_val)?;
    multi_wtx.drop_snapshot();
    multi_wtx.apply_to_store(&store, Duration::from_secs(5))?;
    let multi_snap = store.snapshot()?;
    let raw_multi = multi_snap.get(&multi_k)?.expect("persisted multi-slab row");
    assert_eq!(
        crate::engine::codec::decode_row_from_snapshot(&multi_snap, slab.as_ref(), &raw_multi)?,
        multi_item
    );
    let mut del_wtx = TableWriteTx::new(multi_snap, Arc::clone(&slab));
    crate::engine::codec::release_slab_blob_tx(&mut del_wtx, Some(&raw_multi))?;
    del_wtx.delete_owned(multi_k.clone())?;
    del_wtx.drop_snapshot();
    del_wtx.apply_to_store(&store, Duration::from_secs(5))?;
    let releases = del_wtx.commit_slab_actions();
    slab.release_batch(&releases)?;
    assert!(store.snapshot()?.get(&multi_k)?.is_none());
    for ptr in &ptrs {
        assert!(matches!(slab.pin(ptr), Err(Error::NotFound)));
    }
    Ok(())
}

#[test]
fn write_tx_savepoint_commits_and_rolls_back_all_accumulators() -> Result<()> {
    let (_dir, store) = temp_store("wtx-savepoint.img", 32 << 20)?;
    let tid = TableId(601);
    let k1 = keys::meta_key(tid, b"k1")?;
    let k2 = keys::meta_key(tid, b"k2")?;
    let k3 = keys::meta_key(tid, b"k3")?;
    let ext_k = keys::vec_list_extent_key(tid, 2, 9)?;

    let snap = store.snapshot()?;
    let mut wtx = TableWriteTx::new(
        snap,
        crate::engine::cold_runtime::test_slab_port_for_store(&store),
    );
    wtx.put(&k1, b"base-v1")?;
    wtx.put(&k2, b"base-v2")?;
    wtx.record_hybrid_extent_delta(10, 2);
    wtx.record_vec_delta_touch(tid, 1);

    let baseline_bytes = wtx.estimated_tkv1_bytes();
    let baseline_ops = wtx.staged_tx_ops();
    let baseline_len = wtx.staged_len();
    let baseline_tkv1 = wtx.encode_tkv1()?;

    // Failed savepoint mutates existing keys, inserts new keys, stages vector list key, and bumps deltas.
    let err = wtx
        .with_savepoint(|tx| {
            tx.put(&k1, b"mutated-v1-a")?;
            tx.put_owned(k1.clone(), b"mutated-v1-b-much-longer".to_vec())?;
            tx.delete(&k2)?;
            tx.put(&k3, b"ephemeral-k3")?;
            tx.put_owned(ext_k.clone(), vec![0x3c; 512])?;
            tx.record_hybrid_extent_delta(999, 444);
            tx.record_vec_delta_touch(tid, 99);
            assert!(tx.contains_key(&k3)?);
            assert!(!tx.contains_key(&k2)?);
            Err::<(), _>(Error::Conflict("simulated failure".into()))
        })
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)));

    assert_eq!(wtx.staged_len(), baseline_len);
    assert_eq!(wtx.staged_tx_ops(), baseline_ops);
    assert_eq!(wtx.estimated_tkv1_bytes(), baseline_bytes);
    assert_eq!(wtx.encode_tkv1()?, baseline_tkv1);
    assert!(wtx.value_equals(&k1, b"base-v1")?);
    assert!(wtx.value_equals(&k2, b"base-v2")?);
    assert!(!wtx.contains_key(&k3)?);
    assert!(!wtx.contains_key(&ext_k)?);

    // Nested savepoint: inner Ok folds into outer, then outer Err rolls back both.
    let nested_err = wtx
        .with_savepoint(|outer| {
            outer.put(&k3, b"outer-v3")?;
            outer.with_savepoint(|inner| {
                inner.put(&k1, b"inner-v1")?;
                inner.record_hybrid_extent_delta(50, 10);
                inner.record_vec_delta_touch(tid, 77);
                Ok(())
            })?;
            assert!(outer.value_equals(&k1, b"inner-v1")?);
            Err::<(), _>(Error::InvalidArgument("outer abort".into()))
        })
        .unwrap_err();
    assert!(matches!(nested_err, Error::InvalidArgument(_)));
    assert_eq!(wtx.encode_tkv1()?, baseline_tkv1);
    assert_eq!(wtx.take_hybrid_extent_delta(), (10, 2));
    assert_eq!(wtx.take_touched_vec_deltas(), vec![(tid, 1)]);

    // Committed savepoint retains mutations cleanly.
    wtx.with_savepoint(|tx| {
        tx.put(&k3, b"committed-v3")?;
        tx.record_hybrid_extent_delta(7, 3);
        tx.record_vec_delta_touch(tid, 5);
        Ok(())
    })?;
    assert!(wtx.value_equals(&k3, b"committed-v3")?);
    assert_eq!(wtx.take_hybrid_extent_delta(), (7, 3));
    assert_eq!(wtx.take_touched_vec_deltas(), vec![(tid, 5)]);
    Ok(())
}

struct CommitCountingBridge {
    commits: AtomicUsize,
}

impl CommitCountingBridge {
    fn new() -> Self {
        Self {
            commits: AtomicUsize::new(0),
        }
    }
}

impl KvDurabilityPort for CommitCountingBridge {
    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(false)
    }
}

#[test]
fn combiner_32_threads_hot_table_exact_counters_and_gapless_cdc() -> Result<()> {
    let (_dir, store) = temp_store("combiner-32t.img", 64 << 20)?;
    let bridge = Arc::new(CommitCountingBridge::new());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
    let tid = TableId(701);
    let mut schema = simple_schema(tid, "hot-table", "pk", false);
    schema.stream_specification = Some(contracts::table::StreamSpecification {
        enabled: true,
        view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    engine.create_table(&schema)?;

    const THREADS: usize = 32;
    const OPS_PER_THREAD: usize = 8;
    const TOTAL_OPS: usize = THREADS * OPS_PER_THREAD;

    let barrier = Barrier::new(THREADS);
    std::thread::scope(|s| -> Result<()> {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let eng = engine.clone();
                let bar = &barrier;
                s.spawn(move || -> Result<()> {
                    bar.wait();
                    for i in 0..OPS_PER_THREAD {
                        let pk = format!("t{t:02}-i{i:02}");
                        put(
                            &eng,
                            tid,
                            BTreeMap::from([
                                ("pk".into(), AttributeValue::S(pk)),
                                (
                                    "payload".into(),
                                    AttributeValue::S(format!("val-{t:02}-{i:02}")),
                                ),
                            ]),
                        )?;
                    }
                    Ok(())
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap()?;
        }
        Ok(())
    })?;

    let metrics = engine.table_metrics(tid)?;
    assert_eq!(metrics.item_count, TOTAL_OPS as u64);
    assert_eq!(metrics.cdc_events_pending, TOTAL_OPS as u64);
    assert_eq!(metrics.write_ops_total, TOTAL_OPS as u64);

    let snap = store.snapshot()?;
    let seq_raw = snap
        .get(&keys::meta_key(tid, b"cdc_seq")?)?
        .expect("cdc_seq");
    assert_eq!(model::binary::read_u64_be(&seq_raw)?, TOTAL_OPS as u64);

    let mut seen_seqs = Vec::with_capacity(TOTAL_OPS);
    for seq in 1..=(TOTAL_OPS as u64) {
        let c_key = keys::cdc_key(tid, seq)?;
        let raw_cdc = snap.get(&c_key)?.expect("gapless cdc record");
        let rec = crate::engine::codec::decode_cdc_from_snapshot(
            &snap,
            engine.slab_port().as_ref(),
            &raw_cdc,
        )?;
        seen_seqs.push(rec.sequence);
    }
    let expected_seqs: Vec<u64> = (1..=(TOTAL_OPS as u64)).collect();
    assert_eq!(seen_seqs, expected_seqs);

    let mut expected_bytes = 0u64;
    for t in 0..THREADS {
        for i in 0..OPS_PER_THREAD {
            let pk = format!("t{t:02}-i{i:02}");
            let row = get(&engine, tid, tkey(&pk, None), true)?.expect("row readable");
            assert_eq!(
                row.get("payload"),
                Some(&AttributeValue::S(format!("val-{t:02}-{i:02}")))
            );
            let r_key = keys::row_key(tid, &tkey(&pk, None))?;
            let raw = snap.get(&r_key)?.expect("raw row");
            expected_bytes += crate::engine::codec::stored_row_logical_bytes(&raw)? as u64;
        }
    }
    assert_eq!(metrics.total_bytes, expected_bytes);
    assert!(bridge.commits.load(Ordering::Relaxed) <= TOTAL_OPS);
    Ok(())
}

struct GateBridge {
    commits: AtomicUsize,
    gate_armed: Mutex<bool>,
    gate_cv: Condvar,
    entered_commit: Mutex<bool>,
    entered_cv: Condvar,
    fail_commit_after: Mutex<Option<usize>>,
}

impl GateBridge {
    fn new() -> Self {
        Self {
            commits: AtomicUsize::new(0),
            gate_armed: Mutex::new(false),
            gate_cv: Condvar::new(),
            entered_commit: Mutex::new(false),
            entered_cv: Condvar::new(),
            fail_commit_after: Mutex::new(None),
        }
    }

    fn arm_gate(&self) {
        *self.entered_commit.lock() = false;
        *self.gate_armed.lock() = true;
    }

    fn wait_until_leader_in_commit(&self) {
        let mut entered = self.entered_commit.lock();
        while !*entered {
            self.entered_cv.wait(&mut entered);
        }
    }

    fn release_gate(&self) {
        *self.gate_armed.lock() = false;
        self.gate_cv.notify_all();
    }
}

impl KvDurabilityPort for GateBridge {
    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> Result<bool> {
        {
            let mut armed = self.gate_armed.lock();
            if *armed {
                {
                    let mut entered = self.entered_commit.lock();
                    *entered = true;
                    self.entered_cv.notify_all();
                }
                while *armed {
                    self.gate_cv.wait(&mut armed);
                }
            }
        }
        let seq = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(target) = *self.fail_commit_after.lock()
            && seq >= target
        {
            return Err(Error::Io(std::io::Error::other("injected commit failure")));
        }
        Ok(false)
    }
}

#[test]
fn combiner_mixed_batch_condition_failures_and_commit_failure_isolation() -> Result<()> {
    let (_dir, store) = temp_store("combiner-mixed.img", 32 << 20)?;
    let bridge = Arc::new(GateBridge::new());
    let engine = TableEngine::with_bridge_for_test(Arc::clone(&store), bridge.clone());
    let tid = TableId(702);
    let mut mixed_schema = simple_schema(tid, "mixed-batch", "pk", false);
    mixed_schema
        .gsis
        .push(contracts::table::GlobalSecondaryIndex {
            name: "by_v".into(),
            key_schema: contracts::table::KeySchema {
                partition_key: contracts::table::KeyAttribute {
                    name: "v".into(),
                    kind: contracts::table::AttributeType::String,
                },
                sort_key: None,
            },
            projection: contracts::table::Projection::KeysOnly,
        });
    engine.create_table(&mixed_schema)?;

    // Part A: 1 leader + 16 queued contenders (8 valid PutItem + 8 failing ConditionCheck).
    bridge.arm_gate();
    std::thread::scope(|s| -> Result<()> {
        let eng0 = engine.clone();
        let leader = s.spawn(move || {
            put(
                &eng0,
                tid,
                BTreeMap::from([("pk".into(), AttributeValue::S("leader-0".into()))]),
            )
        });
        bridge.wait_until_leader_in_commit();

        let mut workers = Vec::with_capacity(16);
        for i in 0..16usize {
            let eng = engine.clone();
            workers.push(s.spawn(move || -> (usize, Result<()>) {
                let is_valid = i.is_multiple_of(2);
                let pk = format!("item-{i:02}");
                let cond_expr = if is_valid {
                    "attribute_not_exists(pk)"
                } else {
                    "attribute_exists(pk)"
                };
                let res = eng
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item: BTreeMap::from([("pk".into(), AttributeValue::S(pk))]),
                        condition: Some(ConditionExpr {
                            expression: cond_expr.into(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::new(),
                        }),
                        return_values: ReturnValues::None,
                    })
                    .map(|_| ());
                (i, res)
            }));
        }

        while engine.write_coordinator.shard_queued_len(tid) < 16 {
            std::thread::yield_now();
        }
        bridge.release_gate();

        leader.join().unwrap()?;
        for w in workers {
            let (idx, res) = w.join().unwrap();
            if idx.is_multiple_of(2) {
                res?;
            } else {
                assert!(matches!(res, Err(Error::Conflict(_))));
            }
        }
        Ok(())
    })?;

    // Leader commit (1) + combined 16-op batch commit (1) + create_table (1) = 3 commits total.
    assert_eq!(bridge.commits.load(Ordering::SeqCst), 3);
    let metrics = engine.table_metrics(tid)?;
    assert_eq!(metrics.item_count, 9);
    assert_eq!(metrics.cdc_events_pending, 9);
    let snap = store.snapshot()?;
    let seq_raw = snap
        .get(&keys::meta_key(tid, b"cdc_seq")?)?
        .expect("cdc_seq");
    assert_eq!(model::binary::read_u64_be(&seq_raw)?, 9);
    for seq in 1..=9u64 {
        assert!(snap.get(&keys::cdc_key(tid, seq)?)?.is_some());
    }
    assert!(snap.get(&keys::cdc_key(tid, 10)?)?.is_none());
    for i in 0..16usize {
        let got = get(&engine, tid, tkey(&format!("item-{i:02}"), None), true)?;
        assert_eq!(got.is_some(), i.is_multiple_of(2));
    }

    // Part B: Drained batch where ALL queued ops fail ConditionCheck -> commit_kv_ops skipped.
    let commits_before = bridge.commits.load(Ordering::SeqCst);
    bridge.arm_gate();
    std::thread::scope(|s| -> Result<()> {
        let eng0 = engine.clone();
        let leader = s.spawn(move || {
            eng0.update_item(&UpdateItemReq {
                table_id: tid,
                key: tkey("leader-0", None),
                update: UpdateExpr {
                    expression: "SET #v = :v".into(),
                    expr_attr_names: BTreeMap::from([("#v".into(), "tag".into())]),
                    expr_attr_values: BTreeMap::from([(
                        ":v".into(),
                        AttributeValue::S("u".into()),
                    )]),
                },
                condition: None,
                return_values: ReturnValues::None,
            })
        });
        bridge.wait_until_leader_in_commit();

        let mut failers = Vec::with_capacity(4);
        for i in 0..4usize {
            let eng = engine.clone();
            failers.push(s.spawn(move || {
                eng.delete_item(&DeleteItemReq {
                    table_id: tid,
                    key: tkey(&format!("missing-{i}"), None),
                    condition: Some(ConditionExpr {
                        expression: "attribute_exists(pk)".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::new(),
                    }),
                    return_values: ReturnValues::None,
                })
            }));
        }
        while engine.write_coordinator.shard_queued_len(tid) < 4 {
            std::thread::yield_now();
        }
        bridge.release_gate();

        leader.join().unwrap()?;
        for f in failers {
            assert!(matches!(f.join().unwrap(), Err(Error::Conflict(_))));
        }
        Ok(())
    })?;
    assert_eq!(bridge.commits.load(Ordering::SeqCst), commits_before + 1);

    // Part C: Fail-closed commit error propagates to every succeeded-in-memory waiter.
    let next_commit = bridge.commits.load(Ordering::SeqCst) + 2;
    *bridge.fail_commit_after.lock() = Some(next_commit);
    bridge.arm_gate();
    std::thread::scope(|s| -> Result<()> {
        let eng0 = engine.clone();
        let leader = s.spawn(move || {
            put(
                &eng0,
                tid,
                BTreeMap::from([("pk".into(), AttributeValue::S("leader-ok".into()))]),
            )
        });
        bridge.wait_until_leader_in_commit();

        let eng1 = engine.clone();
        let ok_waiter = s.spawn(move || {
            put(
                &eng1,
                tid,
                BTreeMap::from([("pk".into(), AttributeValue::S("should-fail-commit".into()))]),
            )
        });
        let eng2 = engine.clone();
        let cond_waiter = s.spawn(move || {
            eng2.put_item(&PutItemReq {
                table_id: tid,
                item: BTreeMap::from([("pk".into(), AttributeValue::S("cond-fail".into()))]),
                condition: Some(ConditionExpr {
                    expression: "attribute_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
                return_values: ReturnValues::None,
            })
        });
        while engine.write_coordinator.shard_queued_len(tid) < 2 {
            std::thread::yield_now();
        }
        bridge.release_gate();

        leader.join().unwrap()?;
        assert!(matches!(ok_waiter.join().unwrap(), Err(Error::Io(_))));
        assert!(matches!(
            cond_waiter.join().unwrap(),
            Err(Error::Conflict(_))
        ));
        Ok(())
    })?;
    assert!(get(&engine, tid, tkey("should-fail-commit", None), true)?.is_none());
    Ok(())
}

#[test]
fn combiner_concurrent_ddl_delete_table_and_put_item_race() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("combiner-ddl-race.img")?;
    for round in 0..4u64 {
        let tid = TableId(800 + round);
        engine.create_table(&simple_schema(tid, &format!("race-{round}"), "pk", false))?;

        let barrier = Barrier::new(9);
        std::thread::scope(|s| {
            let mut writers = Vec::with_capacity(8);
            for t in 0..8usize {
                let eng = engine.clone();
                let bar = &barrier;
                writers.push(s.spawn(move || {
                    bar.wait();
                    for i in 0..10usize {
                        let res = put(
                            &eng,
                            tid,
                            BTreeMap::from([(
                                "pk".into(),
                                AttributeValue::S(format!("r{round}-t{t}-i{i}")),
                            )]),
                        );
                        match res {
                            Ok(()) => {}
                            Err(Error::NotFound) | Err(Error::Conflict(_)) => break,
                            Err(other) => panic!("unexpected writer error: {other:?}"),
                        }
                    }
                }));
            }

            let eng_ddl = engine.clone();
            let bar = &barrier;
            let ddl = s.spawn(move || {
                bar.wait();
                eng_ddl.delete_table(tid)
            });

            ddl.join().unwrap().unwrap();
            for w in writers {
                w.join().unwrap();
            }
        });

        assert!(matches!(engine.get_table_schema(tid), Err(Error::NotFound)));
    }
    Ok(())
}

#[test]
fn combiner_multi_table_lock_write_shards_deadlock_freedom() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("combiner-multishard.img")?;
    let t_a = TableId(1);
    let t_b = TableId(65); // Same shard as TableId(1)
    let t_c = TableId(2);
    let t_d = TableId(10);
    for (tid, name) in [
        (t_a, "tbl-a"),
        (t_b, "tbl-b"),
        (t_c, "tbl-c"),
        (t_d, "tbl-d"),
    ] {
        engine.create_table(&simple_schema(tid, name, "pk", false))?;
    }

    let barrier = Barrier::new(6);
    std::thread::scope(|s| -> Result<()> {
        let mut handles = Vec::new();
        for idx in 0..4usize {
            let eng = engine.clone();
            let bar = &barrier;
            handles.push(s.spawn(move || -> Result<()> {
                bar.wait();
                let order = if idx.is_multiple_of(2) {
                    [t_a, t_b, t_c, t_d]
                } else {
                    [t_d, t_c, t_b, t_a]
                };
                for _ in 0..25 {
                    let guards = eng.lock_write_shards(&order);
                    assert_eq!(guards.len(), 3);
                }
                Ok(())
            }));
        }
        for (idx, tid) in [(0usize, t_a), (1usize, t_b)] {
            let eng = engine.clone();
            let bar = &barrier;
            handles.push(s.spawn(move || -> Result<()> {
                bar.wait();
                for i in 0..15 {
                    put(
                        &eng,
                        tid,
                        BTreeMap::from([("pk".into(), AttributeValue::S(format!("k-{idx}-{i}")))]),
                    )?;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().unwrap()?;
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn combiner_leader_panic_does_not_wedge_shard_or_waiters() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("combiner-panic.img")?;
    let tid = TableId(810);
    engine.create_table(&simple_schema(tid, "panic-test", "pk", false))?;

    let ctx = WriteContext {
        table_id: tid,
        kind: WriteOpKind::PutItem,
    };

    // Fast-path leader panic must release `leader_active` cleanly via `LeaderGuard`.
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = engine.execute_write_tx_combinable(
            tid,
            &ctx,
            |_tx| -> Result<Option<contracts::table::Item>> {
                panic!("simulated fast-path leader panic");
            },
            || unreachable!(),
            crate::engine::write_tx::combiner::CombinableOpResult::into_attributes,
        );
    }));
    assert!(panic_res.is_err());

    // Subsequent PutItem on the same shard must proceed cleanly without wedging.
    put(
        &engine,
        tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("after-panic".into()))]),
    )?;
    assert!(get(&engine, tid, tkey("after-panic", None), true)?.is_some());
    Ok(())
}

#[test]
fn table_engine_rpo0_overlay_wal_crash_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("rpo0-table.img");
    let tid = TableId(901);

    let item1_v1 = BTreeMap::from([
        ("pk".into(), AttributeValue::S("k1".into())),
        ("v".into(), AttributeValue::S("alpha".into())),
    ]);
    let item2 = BTreeMap::from([
        ("pk".into(), AttributeValue::S("k2".into())),
        ("v".into(), AttributeValue::S("beta".into())),
    ]);
    let item3 = BTreeMap::from([
        ("pk".into(), AttributeValue::S("k3".into())),
        ("v".into(), AttributeValue::S("gamma".into())),
    ]);

    let (expected_total_bytes, expected_item1_v2);
    {
        let store = crate::test_support::open_store(&img);
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        let mut schema = simple_schema(tid, "rpo0-tbl", "pk", false);
        schema.stream_specification = Some(contracts::table::StreamSpecification {
            enabled: true,
            view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
            label_ms: 1,
        });
        engine.create_table(&schema)?;

        put(&engine, tid, item1_v1)?;
        put(&engine, tid, item2)?;
        put(&engine, tid, item3.clone())?;

        let updated = engine.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("k1", None),
            update: UpdateExpr {
                expression: "SET #v = :val".into(),
                expr_attr_names: BTreeMap::from([("#v".into(), "v".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":val".into(),
                    AttributeValue::S("alpha-updated".into()),
                )]),
            },
            condition: None,
            return_values: ReturnValues::AllNew,
        })?;
        expected_item1_v2 = updated.attributes.expect("updated attributes");

        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("k2", None),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        // Prove pure-KV OLTP mutations landed in the RPO=0 delta overlay WAL without CoW flush.
        assert!(store.overlay_pending_ops() > 0);
        let pre_metrics = engine.table_metrics(tid)?;
        assert_eq!(pre_metrics.item_count, 2);
        assert_eq!(pre_metrics.cdc_events_pending, 5);
        expected_total_bytes = pre_metrics.total_bytes;
        // Drop engine and store without explicit flush.
    }

    let reopened_store = crate::test_support::open_store(&img);
    let reopened = TableEngine::new_for_test(Arc::clone(&reopened_store));

    assert_eq!(
        get(&reopened, tid, tkey("k1", None), true)?,
        Some(expected_item1_v2)
    );
    assert_eq!(get(&reopened, tid, tkey("k2", None), true)?, None);
    assert_eq!(get(&reopened, tid, tkey("k3", None), true)?, Some(item3));

    let post_metrics = reopened.table_metrics(tid)?;
    assert_eq!(post_metrics.item_count, 2);
    assert_eq!(post_metrics.total_bytes, expected_total_bytes);
    assert_eq!(post_metrics.cdc_events_pending, 5);

    let snap = reopened_store.snapshot()?;
    let seq_raw = snap
        .get_with(&keys::meta_key(tid, b"cdc_seq")?, |b| Ok(b.to_vec()))?
        .expect("cdc_seq survives WAL replay");
    assert_eq!(model::binary::read_u64_be(&seq_raw)?, 5);

    let mut kinds = Vec::with_capacity(5);
    for seq in 1..=5u64 {
        let c_key = keys::cdc_key(tid, seq)?;
        let rec = snap
            .get_with(&c_key, |raw| {
                crate::engine::codec::decode_cdc_from_snapshot(
                    &snap,
                    reopened.slab_port().as_ref(),
                    raw,
                )
            })?
            .expect("cdc record survives WAL replay");
        assert_eq!(rec.sequence, seq);
        kinds.push(rec.kind);
    }
    assert_eq!(
        kinds,
        vec![
            contracts::table::CdcEventKind::Insert,
            contracts::table::CdcEventKind::Insert,
            contracts::table::CdcEventKind::Insert,
            contracts::table::CdcEventKind::Modify,
            contracts::table::CdcEventKind::Remove,
        ]
    );
    Ok(())
}

#[test]
fn table_engine_mixed_commit_kv_ops_extent_put_large_item_and_ddl_linearizability() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("mixed-lin.img");
    let tid_pure = TableId(902);
    let tid_hybrid = TableId(903);
    let tid_ddl = TableId(904);

    let small_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("small".into())),
        ("tag".into(), AttributeValue::S("v1".into())),
    ]);
    let big_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("big-96k".into())),
        ("blob".into(), AttributeValue::B(vec![0xCD; 96 * 1024])),
    ]);
    let hyb_item = crate::test_support::make_hybrid_item(
        "doc-1",
        1,
        [1.0, 0.0, 0.0, 0.0],
        "sparse extent item",
        vec![(1, 2.5), (7, 1.25)],
        "cat-a",
        100,
        true,
        &["t1"],
    );
    let post_extent_item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("post-extent".into())),
        ("tag".into(), AttributeValue::S("v2".into())),
    ]);

    {
        let store = crate::test_support::open_store(&img);
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        engine.create_table(&simple_schema(tid_pure, "pure-tbl", "pk", false))?;
        engine.create_table(&crate::test_support::hybrid_schema(tid_hybrid, "hyb-tbl"))?;
        engine.create_table(&simple_schema(tid_ddl, "ddl-ephemeral", "pk", false))?;

        // 1. Pure KV inline + >64 KiB chunked item via commit_kv_ops (delta overlay WAL).
        put(&engine, tid_pure, small_item.clone())?;
        put(&engine, tid_pure, big_item.clone())?;
        assert!(store.overlay_pending_ops() > 0);
        let gen_before_hybrid = store.generation()?;

        // 2. Hybrid sparse index item also commits pure KV via commit_kv_ops (no 3-copy extents).
        put(&engine, tid_hybrid, hyb_item.clone())?;
        assert!(store.overlay_pending_ops() > 0);
        assert_eq!(store.generation()?, gen_before_hybrid);

        // 3. Subsequent pure KV write lands back in overlay WAL cleanly.
        put(&engine, tid_pure, post_extent_item.clone())?;
        assert!(store.overlay_pending_ops() > 0);

        // 4. DDL transaction_wait (delete_table) linearizes cleanly over pending WAL writes.
        let gen_before_ddl = store.generation()?;
        engine.delete_table(tid_ddl)?;
        assert_eq!(store.overlay_pending_ops(), 0);
        assert!(store.generation()? > gen_before_ddl);
        assert!(matches!(
            engine.get_table_schema(tid_ddl),
            Err(Error::NotFound)
        ));

        // 5. Final pure KV write left un-flushed in overlay.wal before simulated crash/reopen.
        engine.update_item(&UpdateItemReq {
            table_id: tid_pure,
            key: tkey("small", None),
            update: UpdateExpr {
                expression: "SET #t = :t".into(),
                expr_attr_names: BTreeMap::from([("#t".into(), "tag".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":t".into(),
                    AttributeValue::S("v1-final".into()),
                )]),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(store.overlay_pending_ops() > 0);
    }

    let reopened = TableEngine::new_for_test(crate::test_support::open_store(&img));
    assert!(matches!(
        reopened.get_table_schema(tid_ddl),
        Err(Error::NotFound)
    ));
    let got_small = get(&reopened, tid_pure, tkey("small", None), true)?.expect("small item");
    assert_eq!(
        got_small.get("tag"),
        Some(&AttributeValue::S("v1-final".into()))
    );
    assert_eq!(
        get(&reopened, tid_pure, tkey("big-96k", None), true)?,
        Some(big_item)
    );
    assert_eq!(
        get(&reopened, tid_pure, tkey("post-extent", None), true)?,
        Some(post_extent_item)
    );
    assert_eq!(
        get(&reopened, tid_hybrid, tkey("doc-1", Some(1)), true)?,
        Some(hyb_item)
    );
    assert_eq!(reopened.table_metrics(tid_pure)?.item_count, 3);
    assert_eq!(reopened.table_metrics(tid_hybrid)?.item_count, 1);
    Ok(())
}
