mod auto_rag;
mod batch_get;
mod branch;
mod generation_binding;
mod gsi_batch;
mod hybrid;
mod lsi_projection;
mod split_durability;
mod stream_generations;
mod vector_migration;
mod wave16b_cdc_and_split;
mod wave18b_sentinel_rejector;
mod wave18c_k4_harness;

use crate::{
    engine::{KvDurabilityPort, TableEngine, WriteContext},
    keys,
    test_support::{
        del, full_schema, get, hybrid_schema, make_hybrid_item, make_item, mixed_unit_vec,
        open_store, put, scan_req, simple_schema, temp_engine, tkey, unit_vec, vec_req,
    },
    workers::{GsiApplier, SpfreshMaintainer, TtlReaper},
};
use contracts::table::{
    AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp,
    BatchWriteReq, BatchWriteTableOps, CdcEventKind, CommitTransactReq, ConditionExpr,
    DeleteItemReq, DistanceMetric, FilterExpr, FusionStrategy, HybridQueryReq, KeyAttribute,
    KeyCondition, KeyScalar, KeySchema, PartitionId, PollCdcReq, PrepareTransactReq, Projection,
    PutItemReq, QuantizationKind, QueryReq, ReturnValues, ScanReq, StreamConsumerPort, TableId,
    TableKey, TablePort, TableScanPort, TransactId, TransactWriteAction, TransactWriteReq,
    UpdateExpr, UpdateItemReq, VectorSearchPort,
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn lsi_q(tid: TableId, idx: Option<&str>, pk: &str, lim: usize) -> QueryReq {
    QueryReq {
        table_id: tid,
        index_name: idx.map(str::to_owned),
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk.into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: lim,
        exclusive_start_key: None,
    }
}
fn put_v(e: &TableEngine, tid: TableId, pk: &str, sk: i64, v: Vec<f32>) -> Result<()> {
    put(e, tid, make_item(pk, sk, sk, "t", "v", None, Some(v)))
}
fn put_tag(
    e: &TableEngine,
    tid: TableId,
    pk: &str,
    sk: i64,
    tag: &str,
    ttl: Option<u64>,
    v: Option<Vec<f32>>,
) -> Result<()> {
    put(e, tid, make_item(pk, sk, sk * 10, tag, tag, ttl, v))
}
fn exact_top_k(
    ds: &[Vec<f32>],
    q: &[f32],
    m: vector::DistanceMetric,
    k: usize,
) -> BTreeSet<String> {
    use vector::DistanceMetricExt;
    let mut d: Vec<_> = ds
        .iter()
        .enumerate()
        .map(|(i, v)| (m.distance(q, v), i.to_string()))
        .collect();
    d.sort_by(|a, b| a.0.total_cmp(&b.0));
    d.into_iter().take(k).map(|(_, id)| id).collect()
}
fn hit_cnt(hits: &[contracts::table::VectorSearchHit], truth: &BTreeSet<String>) -> usize {
    hits.iter()
        .filter(|h| matches!(&h.key.sk, Some(KeyScalar::Number(s)) if truth.contains(s)))
        .count()
}
fn sk_num(h: &contracts::table::VectorSearchHit) -> i64 {
    match &h.key.sk {
        Some(KeyScalar::Number(s)) => s.parse::<f64>().unwrap().round() as i64,
        _ => panic!(),
    }
}
fn count_pfx(snap: &volume::Snapshot, pfx: &[u8]) -> Result<usize> {
    let mut n = 0;
    crate::engine::store_io::scan_snapshot_prefix(snap, pfx, None, true, |_, _| {
        n += 1;
        Ok(true)
    })?;
    Ok(n)
}
fn collect_list_ids(
    snap: &volume::Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    tid: TableId,
    vid: u32,
    dir: &vector::spfresh::CentroidDirectory,
) -> Result<BTreeSet<u64>> {
    let mut live = BTreeSet::new();
    for e in &dir.entries {
        for &id in
            &crate::engine::store_io::load_posting_list(snap, slab, tid, vid, e.list_id)?.record_ids
        {
            assert!(live.insert(id));
        }
    }
    Ok(live)
}

#[test]
fn vector_nlist_drives_initial_maintenance_across_shards() -> Result<()> {
    use crate::test_support::{DEFAULT_TEST_SHARD_COUNT, K4TableCluster};

    let mut cluster = K4TableCluster::new("vector-nlist")?;
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    let vid = keys::deterministic_index_id("vec-idx");
    let cases = [(TableId(301), "seed-one", 1), (TableId(302), "seed-two", 2)];

    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        let pk = (0..)
            .map(|i| format!("seed-{i}"))
            .find(|pk| cluster.shard_for_pk(pk) == shard)
            .unwrap();
        for (tid, name, nlist) in cases {
            let mut schema = full_schema(tid, name, QuantizationKind::Float32, 2, nlist);
            schema.vector_indexes[0].metric = DistanceMetric::L2;
            engine.create_table(&schema)?;
            for (group, vector) in [(0, vec![1.0, 0.0]), (1, vec![0.0, 1.0])] {
                engine.batch_write(&BatchWriteReq {
                    tables: vec![BatchWriteTableOps {
                        table_id: tid,
                        ops: (0..16)
                            .map(|i| {
                                let sk = group * 16 + i;
                                BatchWriteOp::Put(make_item(
                                    &pk,
                                    sk,
                                    sk,
                                    "tag",
                                    "seed",
                                    None,
                                    Some(vector.clone()),
                                ))
                            })
                            .collect(),
                    }],
                })?;
            }
            let maintained = SpfreshMaintainer::new(engine).maintain_once(tid, "vec-idx")?;
            assert_eq!(maintained.compacted_vectors, 32);
        }
    }

    cluster.restart();
    for store in &cluster.follower_stores {
        let snap = store.snapshot()?;
        for (tid, _, nlist) in cases {
            let dir = crate::engine::store_io::load_centroid_directory(
                &snap,
                cluster.slab.as_ref(),
                tid,
                vid,
            )?
            .expect("replicated centroid directory after restart");
            assert_eq!(
                dir.config.nlist_target,
                vector::spfresh::NlistTarget::Configured(nlist)
            );
            assert_eq!(dir.next_list_id, u32::from(nlist));
            assert_eq!(dir.entries.len(), usize::from(nlist));
            assert_eq!(dir.entries.iter().map(|entry| entry.count).sum::<u32>(), 32);
        }
    }
    Ok(())
}

#[test]
fn vector_nlist_schema_codecs_preserve_valid_counts() -> Result<()> {
    use contracts::table::{
        MAX_VECTOR_NLIST,
        codec::{decode_table_schema, encode_table_schema},
        json_codec::{decode_create_table, encode_table_description},
    };

    let mut create = serde_json::json!({
        "TableName": "seed-count",
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
        "VectorIndexes": [{"IndexName": "vec-idx", "VectorAttribute": "emb", "Dimension": 2}],
    });

    for nlist in [1, 2, MAX_VECTOR_NLIST] {
        create["VectorIndexes"][0]["Nlist"] = nlist.into();
        let (spec, _) = decode_create_table(&create, 0)?;
        let schema = spec.into_schema(TableId(303));
        let decoded = decode_table_schema(&encode_table_schema(&schema)?)?;
        assert_eq!(decoded.vector_indexes[0].nlist, nlist);
        let description = encode_table_description(&decoded, 1, "ACTIVE", "us-east-1");
        assert_eq!(
            description["VectorIndexes"][0]["Nlist"].as_u64(),
            Some(u64::from(nlist))
        );
    }

    for nlist in [0, MAX_VECTOR_NLIST + 1] {
        create["VectorIndexes"][0]["Nlist"] = nlist.into();
        assert!(matches!(
            decode_create_table(&create, 0),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

#[test]
fn vector_nlist_directory_codec_and_lire_small_batch() -> Result<()> {
    use contracts::table::MAX_VECTOR_NLIST;
    use model::binary::{
        contract::{assert_codec_contract, assert_rejects_legacy_json},
        seal_blake3_frame, verify_blake3_frame,
    };
    use vector::spfresh::{
        CentroidDirectory, DIRECTORY_MAGIC, InMemoryPostingStorage, SpfreshConfig, VectorUpsert,
        apply_mutations,
    };

    let mut config = SpfreshConfig::new(2, DistanceMetric::L2, QuantizationKind::Float32);
    config.nlist_target = vector::spfresh::NlistTarget::Configured(MAX_VECTOR_NLIST);
    config.min_list_size = 1;
    let dir = CentroidDirectory::new(config)?;
    let mut storage = InMemoryPostingStorage::new();
    assert_eq!(
        apply_mutations(&dir, &mut storage, &[], &[])?.directory,
        dir
    );

    let upserts = [
        VectorUpsert {
            id: 1,
            version: 1,
            pk_hash: 0,
            old_list_id: None,
            vector: &[1.0, 0.0],
        },
        VectorUpsert {
            id: 2,
            version: 1,
            pk_hash: 0,
            old_list_id: None,
            vector: &[0.0, 1.0],
        },
    ];
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[])?;
    assert_eq!(outcome.directory.entries.len(), upserts.len());
    assert_codec_contract(
        &outcome.directory,
        CentroidDirectory::encode,
        CentroidDirectory::decode,
    );
    assert_rejects_legacy_json(CentroidDirectory::decode);

    let encoded = outcome.directory.encode()?;
    let body = verify_blake3_frame(&encoded, &DIRECTORY_MAGIC, 0)?;
    // The count follows five u32 fields and four single-byte fields in the directory body.
    const NLIST_OFFSET: usize = 5 * size_of::<u32>() + 4;
    for invalid in [0, MAX_VECTOR_NLIST + 1] {
        let mut invalid_body = body.to_vec();
        invalid_body[NLIST_OFFSET..NLIST_OFFSET + 2].copy_from_slice(&invalid.to_le_bytes());
        let encoded = seal_blake3_frame(&DIRECTORY_MAGIC, &invalid_body);
        assert!(matches!(
            CentroidDirectory::decode(&encoded),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

#[test]
fn atomic_primary_lsi_ttl_vector_crash_reopen_and_ttl_reaper() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("durable.img");
    let tid = TableId(101);
    {
        let e = TableEngine::new_for_test(open_store(&img));
        let mut schema = full_schema(tid, "durable", QuantizationKind::Int8Scalar, 4, 4);
        schema.stream_specification = Some(contracts::table::StreamSpecification {
            enabled: true,
            view_type: Some(contracts::table::StreamViewType::NewAndOldImages),
            label_ms: 1,
        });
        e.create_table(&schema)?;
        let mut i1 = make_item(
            "t1",
            1,
            50,
            "a",
            "d1",
            Some(9999),
            Some(vec![1.0, 0.0, 0.0, 0.0]),
        );
        i1.insert("blob".into(), AttributeValue::B(vec![0x5Au8; 72 * 1024]));
        put(&e, tid, i1)?;
        put_tag(
            &e,
            tid,
            "t1",
            2,
            "b",
            Some(8888),
            Some(vec![0.0, 1.0, 0.0, 0.0]),
        )?;
        let uvals = BTreeMap::from([
            (":ts".into(), AttributeValue::N("10".into())),
            (":v".into(), AttributeValue::V(vec![0.9, 0.1, 0.0, 0.0])),
        ]);
        e.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("t1", Some(2)),
            update: UpdateExpr {
                expression: "SET ts = :ts, emb = :v".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: uvals,
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    let e = TableEngine::new_for_test(open_store(&img));
    assert_eq!(
        get(&e, tid, tkey("t1", Some(1)), true)?
            .unwrap()
            .get("blob"),
        Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
    );
    let lsi = e.query(&lsi_q(tid, Some("by-ts"), "t1", 10))?;
    assert_eq!(
        lsi.items.iter().map(|i| &i["sk"]).collect::<Vec<_>>(),
        vec![
            &AttributeValue::N("2".into()),
            &AttributeValue::N("1".into())
        ]
    );
    let vr = e.vector_query(&vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 2))?;
    assert_eq!(
        (
            vr.hits.len(),
            sk_num(&vr.hits[0]),
            vr.hits[0].item.as_ref().unwrap().contains_key("emb")
        ),
        (2, 1, false)
    );
    let cdc = e.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 10,
    })?;
    assert_eq!(
        (cdc.records.len(), cdc.records[2].kind),
        (3, CdcEventKind::Modify)
    );

    // TTL micro-batch reaper deletes primary, LSI, and vector projections.
    let tid2 = TableId(401);
    e.create_table(&full_schema(tid2, "ttl", QuantizationKind::Float32, 4, 2))?;
    for sk in 1..=8 {
        let (tag, ttl, v) = if sk <= 5 {
            ("exp", 100 + sk as u64, vec![1.0, 0.0, 0.0, 0.0])
        } else {
            ("live", 5000 + sk as u64, vec![0.0, 1.0, 0.0, 0.0])
        };
        put_tag(&e, tid2, "u1", sk, tag, Some(ttl), Some(v))?;
    }
    let reaper = TtlReaper::new(&e);
    for exp in [2, 2, 1, 0] {
        assert_eq!(reaper.reap_expired_once(tid2, 1000, 2)?, exp);
    }
    assert_eq!(e.scan(&scan_req(tid2, 20))?.items.len(), 3);
    assert_eq!(
        e.query(&lsi_q(tid2, Some("by-ts"), "u1", 20))?.items.len(),
        3
    );
    assert_eq!(
        e.vector_query(&vec_req(tid2, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 10))?
            .hits
            .len(),
        3
    );
    Ok(())
}

#[test]
fn recall_at_10_across_quantizers_and_pk_pruned_rabitq4() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (dim, n_vecs, n_q) = (64usize, 240usize, 10usize);
    let ds: Vec<_> = (0..n_vecs)
        .map(|i| {
            mixed_unit_vec(
                &unit_vec((i % 8) as u64 + 100, dim),
                &unit_vec(i as u64 + 10_000, dim),
                0.8,
                0.2,
            )
        })
        .collect();
    let qs: Vec<_> = (0..n_q)
        .map(|q| mixed_unit_vec(&ds[q * 17], &unit_vec(q as u64 + 50_000, dim), 1.0, 0.08))
        .collect();
    let truth: Vec<_> = qs
        .iter()
        .map(|q| exact_top_k(&ds, q, vector::DistanceMetric::Cosine, 10))
        .collect();

    for (idx, quant) in [
        QuantizationKind::Float32,
        QuantizationKind::Int8Scalar,
        QuantizationKind::RaBitQ4,
    ]
    .into_iter()
    .enumerate()
    {
        let e = TableEngine::new_for_test(open_store(&dir.path().join(format!("r-{idx}.img"))));
        let tid = TableId(200 + idx as u64);
        e.create_table(&full_schema(tid, &format!("r-{idx}"), quant, dim as u16, 8))?;
        for (i, v) in ds.iter().enumerate() {
            put_v(&e, tid, "p0", i as i64, v.clone())?;
        }
        let c = SpfreshMaintainer::new(&e).maintain_once(tid, "vec-idx")?;
        assert!(c.compacted_vectors == n_vecs as u64 && c.segment_bytes >= 4096);
        let mut hits = 0;
        for (qi, q) in qs.iter().enumerate() {
            let mut req = vec_req(tid, "vec-idx", q.clone(), 10);
            (req.nprobe, req.oversample) = (Some(4), Some(8));
            let res = e.vector_query(&req)?;
            assert_eq!(res.hits.len(), 10);
            hits += hit_cnt(&res.hits, &truth[qi]);
        }
        assert!(
            hits as f64 / (n_q * 10) as f64 >= 0.90,
            "Recall@10 failed for {quant:?}"
        );
    }

    // PK-pruned RaBitQ4 across Cosine + L2 & SPFresh cache invalidation on compaction.
    let e = TableEngine::new_for_test(open_store(&dir.path().join("pk-rq4.img")));
    let vid = keys::deterministic_index_id("vec-idx");
    for (ti, metric) in [DistanceMetric::Cosine, DistanceMetric::L2]
        .into_iter()
        .enumerate()
    {
        let tid = TableId(800 + ti as u64);
        let mut s = full_schema(
            tid,
            &format!("pk-{ti}"),
            QuantizationKind::RaBitQ4,
            dim as u16,
            8,
        );
        s.vector_indexes[0].metric = metric;
        e.create_table(&s)?;
        for (i, v) in ds.iter().take(160).enumerate() {
            put_v(&e, tid, "pk-target", i as i64, v.clone())?;
            let other = mixed_unit_vec(
                &unit_vec((i % 8) as u64 + 100, dim),
                &unit_vec(i as u64 + 90_000, dim),
                0.8,
                0.2,
            );
            put_v(&e, tid, "pk-other", i as i64, other)?;
        }
        SpfreshMaintainer::new(&e).maintain_once(tid, "vec-idx")?;
        let vm = metric;
        let mut hits = 0;
        for q in 0..n_q {
            let qv = mixed_unit_vec(&ds[q * 13], &unit_vec(q as u64 + 70_000, dim), 1.0, 0.08);
            let tr = exact_top_k(&ds[..160], &qv, vm, 10);
            let mut req = vec_req(tid, "vec-idx", qv, 10);
            req.partition_key = Some(AttributeValue::S("pk-target".into()));
            (req.nprobe, req.oversample) = (Some(4), Some(8));
            let res = e.vector_query(&req)?;
            assert!(
                res.hits.len() == 10
                    && res
                        .hits
                        .iter()
                        .all(|h| h.key.pk == KeyScalar::String("pk-target".into()))
            );
            hits += hit_cnt(&res.hits, &tr);
        }
        assert!(hits as f64 / (n_q * 10) as f64 >= 0.90);
        assert!(e.spfresh_indexes.load().contains_key(&(tid, vid)));
        put_v(&e, tid, "pk-target", 9999, ds[0].clone())?;
        SpfreshMaintainer::new(&e).maintain_once(tid, "vec-idx")?;
        assert!(!e.spfresh_indexes.load().contains_key(&(tid, vid)));
    }
    Ok(())
}

#[test]
fn filtered_vector_delta_sealed_include_item_false_and_2pc_codec() -> Result<()> {
    let (_d, store, e) = temp_engine("hybrid.img")?;
    let tid = TableId(301);
    e.create_table(&full_schema(
        tid,
        "hybrid",
        QuantizationKind::Int8Scalar,
        4,
        4,
    ))?;
    for (pk, sk, tag, v) in [
        ("ta", 1, "keep", vec![1.0, 0.0, 0.0, 0.0]),
        ("ta", 2, "drop", vec![0.99, 0.05, 0.0, 0.0]),
        ("ta", 3, "keep", vec![0.7, 0.7, 0.0, 0.0]),
        ("tb", 1, "keep", vec![1.0, 0.0, 0.0, 0.0]),
    ] {
        put_tag(&e, tid, pk, sk, tag, None, Some(v))?;
    }
    SpfreshMaintainer::new(&e).maintain_once(tid, "vec-idx")?;
    del(&e, tid, tkey("ta", Some(1)))?;
    for (sk, v) in [
        (3, vec![0.98, 0.02, 0.0, 0.0]),
        (4, vec![0.85, 0.5, 0.0, 0.0]),
        (5, vec![0.2, 0.9, 0.0, 0.0]),
    ] {
        put_tag(&e, tid, "ta", sk, "keep", None, Some(v))?;
    }
    let filt = Some(FilterExpr {
        expression: "tag = :t".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S("keep".into()))]),
    });
    let mut req = vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 3);
    req.partition_key = Some(AttributeValue::S("ta".into()));
    (req.nprobe, req.oversample, req.include_vector, req.filter) = (Some(4), Some(4), true, filt);
    let res = e.vector_query(&req)?;
    assert_eq!(
        res.hits.iter().map(sk_num).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    assert!(res.hits[0].item.as_ref().unwrap().contains_key("emb"));

    req.include_item = false;
    let no_it = e.vector_query(&req)?;
    assert!(no_it.hits.len() == 3 && no_it.hits.iter().all(|h| h.item.is_none()));

    assert_eq!(
        SpfreshMaintainer::new(&e)
            .maintain_once(tid, "vec-idx")?
            .compacted_vectors,
        5
    );
    let pfx = keys::vec_delta_index_prefix(tid, keys::deterministic_index_id("vec-idx"))?;
    assert!(
        store
            .snapshot()?
            .scan(Some(&pfx), 10)?
            .entries
            .iter()
            .all(|(k, _)| !k.starts_with(&pfx))
    );

    let rec = crate::engine::codec::PreparedTxRecord {
        tx_id: TransactId([7; 16]),
        partition_id: PartitionId(3),
        table_id: tid,
        row_key: b"\x82tbl/row".into(),
        lock_key: b"\x82tbl/lock".into(),
        action: TransactWriteAction::Delete {
            table_id: tid,
            key: tkey("ta", Some(3)),
            condition: None,
        },
        schema_version: 1,
        incarnation: 42,
        max_item_bytes: contracts::table::MAX_ITEM_BYTES,
        update_image: None,
        expected_old_hash: Some([0xAB; 32]),
        expires_at_ms: 1_700_000_030_000,
    };
    model::binary::assert_sealed_codec_contract(
        &rec,
        model::binary::Magic::TableLockRecord,
        crate::engine::codec::PreparedTxRecord::encode,
        crate::engine::codec::PreparedTxRecord::decode,
    );
    Ok(())
}

#[derive(Default)]
struct CountingBridge(AtomicU64, AtomicU64, AtomicU64);
impl KvDurabilityPort for CountingBridge {
    fn read_fence(&self, _: u64, _: Option<&[u8]>) -> Result<()> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn before_write(&self, _: u64) -> Result<()> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn after_commit(&self, _: u64, _: u64) -> Result<()> {
        self.2.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn split_fencing_2pc_atomicity_parallel_scan_cdc_and_bridge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let bridge = Arc::new(CountingBridge::default());
    let src =
        TableEngine::with_bridge_for_test(open_store(&dir.path().join("src.img")), bridge.clone());
    let tid = TableId(501);
    src.create_table(&full_schema(tid, "ops", QuantizationKind::Float32, 4, 2))?;

    // Partition split + seal epoch fencing.
    for i in 1..=6 {
        put_v(
            &src,
            tid,
            &format!("pk-{i:02}"),
            1,
            vec![i as f32, 0.0, 0.0, 0.0],
        )?;
    }
    let med = src.find_median_split_key(tid, &[], None)?.unwrap();
    let dst = TableEngine::new_for_test(open_store(&dir.path().join("dst.img")));
    assert_eq!(
        dst.import_range_snapshot(&src.export_range_snapshot(tid, &med, None)?)?,
        3
    );
    assert_eq!(
        src.seal_split_range(&contracts::table::SplitSealReq::unconditional(
            tid,
            vec![],
            Some(med)
        ))?,
        2
    );
    put_tag(&src, tid, "pk-01", 2, "ok", None, None)?;
    assert!(matches!(
        put_tag(&src, tid, "pk-06", 2, "moved", None, None),
        Err(Error::Conflict(_))
    ));
    assert_eq!(dst.scan(&scan_req(tid, 10))?.items.len(), 3);

    // 2PC & TransactWrite atomicity + idempotency.
    let tid2 = TableId(601);
    src.create_table(&full_schema(
        tid2,
        "tx-tbl",
        QuantizationKind::Float32,
        4,
        2,
    ))?;
    put_tag(
        &src,
        tid2,
        "acc",
        1,
        "acct",
        Some(9999),
        Some(vec![1.0, 0.0, 0.0, 0.0]),
    )?;
    let cond = |expr: &str, vals| ConditionExpr {
        expression: expr.into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: vals,
    };
    assert!(matches!(
        src.put_item(&PutItemReq {
            table_id: tid2,
            item: make_item("acc", 1, 20, "b", "o", None, None),
            condition: Some(cond("attribute_not_exists(pk)", BTreeMap::new())),
            return_values: ReturnValues::None
        }),
        Err(Error::Conflict(_))
    ));
    let k1 = tkey("acc", Some(1));
    assert!(matches!(
        src.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid2,
                    item: make_item("acc", 2, 20, "n", "rb", None, None),
                    condition: None
                },
                TransactWriteAction::ConditionCheck {
                    table_id: tid2,
                    key: k1.clone(),
                    condition: cond(
                        "title = :w",
                        BTreeMap::from([(":w".into(), AttributeValue::S("nope".into()))])
                    )
                },
            ],
        }),
        Err(Error::Conflict(_))
    ));
    assert!(get(&src, tid2, tkey("acc", Some(2)), false)?.is_none());

    let tx_req = TransactWriteReq {
        client_request_token: Some("tok-1".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid2,
                item: make_item("acc", 2, 20, "n", "ok", None, None),
                condition: None,
            },
            TransactWriteAction::Update {
                table_id: tid2,
                key: k1.clone(),
                update: UpdateExpr {
                    expression: "SET title = :ok".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":ok".into(),
                        AttributeValue::S("upd".into()),
                    )]),
                },
                condition: None,
            },
        ],
    };
    assert_eq!(
        src.transact_write(&tx_req)?.committed_at_ms,
        src.transact_write(&tx_req)?.committed_at_ms
    );

    let (tx1, tx2, pid) = (TransactId([1; 16]), TransactId([2; 16]), PartitionId(1));
    let del_act = TransactWriteAction::Delete {
        table_id: tid2,
        key: k1.clone(),
        condition: None,
    };
    assert!(
        src.prepare_transact_item(&PrepareTransactReq {
            tx_id: tx1,
            partition_id: pid,
            action: del_act.clone()
        })?
        .prepared
    );
    assert!(matches!(
        src.prepare_transact_item(&PrepareTransactReq {
            tx_id: tx2,
            partition_id: pid,
            action: del_act.clone()
        }),
        Err(Error::Conflict(_))
    ));
    src.abort_transact(&AbortTransactReq {
        table_id: tid2,
        tx_id: tx1,
        partition_id: pid,
    })?;
    src.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx2,
        partition_id: pid,
        action: del_act,
    })?;
    src.commit_transact(&CommitTransactReq {
        table_id: tid2,
        tx_id: tx2,
        partition_id: pid,
    })?;
    src.commit_transact(&CommitTransactReq {
        table_id: tid2,
        tx_id: tx2,
        partition_id: pid,
    })?;
    assert!(get(&src, tid2, k1, false)?.is_none());

    // BatchWrite/BatchGet, parallel scan, BETWEEN query, CDC applier, bridge metrics.
    let tid3 = TableId(701);
    let mut s3 = full_schema(tid3, "batch", QuantizationKind::Float32, 4, 2);
    s3.gsis.push(contracts::table::GlobalSecondaryIndex {
        name: "gsi_tag".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    src.create_table(&s3)?;
    let ops = (0..12i64)
        .map(|i| {
            BatchWriteOp::Put(make_item(
                &format!("t-{}", i % 4),
                i,
                100 - i,
                "g",
                &format!("n-{i}"),
                None,
                None,
            ))
        })
        .collect();
    src.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid3,
            ops,
        }],
    })?;
    let bg = src.batch_get(&BatchGetReq {
        tables: vec![BatchGetTableKeys {
            table_id: tid3,
            keys: vec![tkey("t-0", Some(0)), tkey("t-1", Some(1))],
            consistent_read: true,
            projection_expr: Some("title".into()),
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(
        (bg.tables[0].items.len(), bg.tables[0].items[0].len()),
        (2, 1)
    );
    let mut sks = BTreeSet::new();
    for seg in 0..4 {
        let mut cur = None;
        loop {
            let mut r = scan_req(tid3, 2);
            (r.segment, r.total_segments, r.exclusive_start_key) = (seg, 4, cur);
            let p = src.scan(&r)?;
            for it in p.items {
                if let Some(AttributeValue::N(s)) = it.get("sk") {
                    assert!(sks.insert(s.clone()));
                }
            }
            if p.last_evaluated_key.is_none() {
                break;
            }
            cur = p.last_evaluated_key;
        }
    }
    assert_eq!(sks.len(), 12);
    let qvals = BTreeMap::from([
        (":pk".into(), AttributeValue::S("t-0".into())),
        (":lo".into(), AttributeValue::N("0".into())),
        (":hi".into(), AttributeValue::N("100".into())),
    ]);
    let q1 = src.query(&QueryReq {
        table_id: tid3,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk AND sk BETWEEN :lo AND :hi".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: qvals,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: false,
        limit: 2,
        exclusive_start_key: None,
    })?;
    assert_eq!(
        (
            q1.items.len(),
            q1.items[0].get("sk"),
            q1.last_evaluated_key.is_some()
        ),
        (2, Some(&AttributeValue::N("8".into())), true)
    );
    let applier = GsiApplier::new(&src);
    let mut seqs = Vec::new();
    let cnts = [5, 10, 10].map(|n| {
        applier
            .apply_cdc_batch(tid3, n, |recs| {
                seqs.extend(recs.iter().map(|r| r.sequence));
                Ok(())
            })
            .map(|step| (step.applied, step.has_more))
            .unwrap()
    });
    assert_eq!(
        (cnts, seqs),
        ([(5, true), (7, false), (0, false)], (1..=12).collect())
    );
    assert_eq!(
        (
            src.table_metrics(tid3)?.item_count,
            src.table_metrics(tid3)?.cdc_events_pending
        ),
        (12, 12)
    );
    assert!(
        bridge.0.load(Ordering::Relaxed) >= 2
            && bridge.1.load(Ordering::Relaxed) >= 3
            && bridge.2.load(Ordering::Relaxed) >= 3
    );
    Ok(())
}

#[test]
fn spfresh_lire_split_merge_spill_and_cold_lrc_range_tiering() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_store(&dir.path().join("spfresh.img"));
    let e = TableEngine::new_for_test(store.clone()).with_cold_cache_bytes(20 * 1024);
    let slab = e.slab_port();

    // 1. LIRE split, incremental update, lazy load, TTL delete + merge, and >64 KiB spill.
    let (tid, dim) = (TableId(811), 16usize);
    e.create_table(&full_schema(
        tid,
        "lire",
        QuantizationKind::RaBitQ4,
        dim as u16,
        4,
    ))?;
    let (vid, maint) = (
        keys::deterministic_index_id("vec-idx"),
        SpfreshMaintainer::new(&e),
    );
    let ops: Vec<_> = (0..180i64)
        .map(|i| {
            let mut v = unit_vec(i as u64 + 1, dim);
            v[0] = if i < 165 {
                v[0].abs() + 4.0
            } else {
                -(v[0].abs() + 4.0)
            };
            let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt();
            v.iter_mut().for_each(|x| *x *= inv);
            let (pk, ttl) = if i < 165 {
                ("pk-a", if i >= 140 { 100 } else { 999_999 })
            } else {
                ("pk-b", 999_999)
            };
            BatchWriteOp::Put(make_item(pk, i, i, "c", "t", Some(ttl), Some(v)))
        })
        .collect();
    for ch in ops.chunks(25) {
        e.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: ch.to_vec(),
            }],
        })?;
    }
    assert_eq!(maint.maintain_once(tid, "vec-idx")?.compacted_vectors, 180);
    let mkey = crate::engine::codec::VecIndexManifest::meta_key(tid, vid)?;
    let d0 = crate::engine::store_io::load_centroid_directory(
        &store.snapshot()?,
        slab.as_ref(),
        tid,
        vid,
    )?
    .unwrap();

    for sk in 1000..1002i64 {
        let mut v = vec![0.0; dim];
        v[0] = 1.0;
        put_tag(&e, tid, "pk-a", sk, "c", Some(999_999), Some(v))?;
    }
    assert_eq!(maint.maintain_once(tid, "vec-idx")?.compacted_vectors, 182);
    let (m1_lists, d1_ver) = {
        let snap = store.snapshot()?;
        let m1 = crate::engine::codec::VecIndexManifest::decode(&snap.get(&mkey)?.unwrap())?;
        let d1 = crate::engine::store_io::load_centroid_directory(&snap, slab.as_ref(), tid, vid)?
            .unwrap();
        assert!(d0.entries.iter().any(|o| {
            d1.entries
                .iter()
                .any(|n| n.list_id == o.list_id && n.version == o.version)
        }));
        assert_eq!(
            (
                m1.vector_count,
                collect_list_ids(&snap, slab.as_ref(), tid, vid, &d1)?.len()
            ),
            (182, 182)
        );
        (m1.list_count, d1.global_version)
    };
    let mut qv = vec![0.0; dim];
    qv[0] = 1.0;
    let mut q = vec_req(tid, "vec-idx", qv.clone(), 5);
    (q.nprobe, q.oversample) = (Some(1), Some(2));
    assert_eq!(e.vector_query(&q)?.probed_lists, 1);
    assert_eq!(e.spfresh_indexes.load()[&(tid, vid)].cached_list_count(), 1);

    assert_eq!(TtlReaper::new(&e).reap_expired_once(tid, 500, 64)?, 25);
    for i in 0..135i64 {
        del(&e, tid, tkey("pk-a", Some(i)))?;
    }
    assert_eq!(maint.maintain_once(tid, "vec-idx")?.compacted_vectors, 22);
    {
        let snap2 = store.snapshot()?;
        let m2 = crate::engine::codec::VecIndexManifest::decode(&snap2.get(&mkey)?.unwrap())?;
        let d2 = crate::engine::store_io::load_centroid_directory(&snap2, slab.as_ref(), tid, vid)?
            .unwrap();
        assert!(
            m2.vector_count == 22
                && (m2.list_count < m1_lists || m2.list_count == 1)
                && d2.global_version > d1_ver
        );
        assert_eq!(
            collect_list_ids(&snap2, slab.as_ref(), tid, vid, &d2)?.len(),
            22
        );
    }

    let bcfg = vector::spfresh::SpfreshConfig::new(
        1024,
        vector::DistanceMetric::Cosine,
        vector::QuantizerKind::Float32,
    );
    let mut bl = vector::spfresh::PostingList::new(&bcfg, 77, 1, vec![0.0; 1024]);
    for r in 0..24u64 {
        bl.append_vector(r + 1, 1, r, &unit_vec(r + 500, 1024))?;
    }
    assert!(bl.encode()?.len() > volume::tree::MAX_VALUE_BYTES);
    let ctx = WriteContext {
        table_id: tid,
        kind: crate::engine::WriteOpKind::VectorCompact,
    };
    e.execute_write_tx(tid, &ctx, |tx| {
        crate::engine::store_io::write_posting_list(tx, tid, 99, &bl)
    })?;
    assert_eq!(
        crate::engine::store_io::load_posting_list(&store.snapshot()?, slab.as_ref(), tid, 99, 77)?
            .len(),
        24
    );
    e.execute_write_tx(tid, &ctx, |tx| {
        assert!(
            crate::engine::store_io::delete_posting_list(tx, tid, 99, 77)?
                > volume::tree::MAX_VALUE_BYTES as u64
        );
        Ok(())
    })?;
    assert!(matches!(
        crate::engine::store_io::load_posting_list(&store.snapshot()?, slab.as_ref(), tid, 99, 77),
        Err(Error::NotFound)
    ));

    // 2. Cold LRC range tiering + zero raw vec RAM cache + Recall@10 parity.
    let (tid2, dim2, tot) = (TableId(901), 64usize, 260usize);
    e.create_table(&full_schema(
        tid2,
        "cold-lrc",
        QuantizationKind::RaBitQ4,
        dim2 as u16,
        4,
    ))?;
    let ds: Vec<_> = (0..tot)
        .map(|i| {
            mixed_unit_vec(
                &unit_vec((i % 6) as u64 + 10, dim2),
                &unit_vec(i as u64 + 20_000, dim2),
                0.82,
                0.18,
            )
        })
        .collect();
    for (i, v) in ds.iter().enumerate() {
        put_v(&e, tid2, "pk-0", i as i64, v.clone())?;
    }
    maint.maintain_once(tid2, "vec-idx")?;
    let n_lists = {
        let snap = store.snapshot()?;
        let n = crate::engine::store_io::load_centroid_directory(&snap, slab.as_ref(), tid2, vid)?
            .unwrap()
            .entries
            .len();
        assert_eq!(
            count_pfx(&snap, &keys::vec_list_extent_index_prefix(tid2, vid)?)?,
            n
        );
        assert_eq!(
            count_pfx(&snap, &keys::vec_raw_extent_index_prefix(tid2, vid)?)?,
            n
        );
        n
    };
    let mut qh = vec_req(tid2, "vec-idx", ds[0].clone(), 10);
    (qh.nprobe, qh.oversample, qh.include_item) = (Some(2), Some(4), false);
    assert_eq!(e.vector_query(&qh)?.hits.len(), 10);
    assert_eq!(
        e.spfresh_indexes.load()[&(tid2, vid)].cached_raw_vecs_bytes(),
        0
    );

    let seal = e.seal_cold_vector_lists(tid2, "vec-idx", None)?;
    assert!(seal.sealed_lists == n_lists && seal.segment_bytes > 0 && seal.deleted_hot_bytes > 0);
    assert_eq!(
        e.vector_perf_metrics().cold_lrc_segment_bytes,
        seal.segment_bytes
    );
    {
        let snap = store.snapshot()?;
        assert_eq!(
            count_pfx(&snap, &keys::vec_list_extent_index_prefix(tid2, vid)?)?,
            0
        );
        assert!(
            crate::engine::vector_tiering::load_cold_manifest_snap(
                &snap,
                slab.as_ref(),
                tid2,
                vid
            )?
            .is_some()
        );
    }
    let mut hits = 0;
    for qi in 0..6usize {
        let q = mixed_unit_vec(&ds[qi * 19], &unit_vec(qi as u64 + 77_000, dim2), 1.0, 0.05);
        let tr = exact_top_k(&ds, &q, vector::DistanceMetric::Cosine, 10);
        let mut r = vec_req(tid2, "vec-idx", q, 10);
        (r.nprobe, r.oversample, r.include_item) = (Some(2), Some(6), false);
        hits += hit_cnt(&e.vector_query(&r)?.hits, &tr);
    }
    assert!(hits as f64 / 60.0 >= 0.90);
    let m0 = e.vector_perf_metrics();
    assert!(
        m0.cold_cache_misses_total >= 1
            && m0.cold_lrc_range_bytes_total > 0
            && m0.cold_lrc_range_bytes_total <= m0.cold_lrc_segment_bytes * 2,
        "n_lists={n_lists} misses={} range_bytes={} seg_bytes={} hits={}",
        m0.cold_cache_misses_total,
        m0.cold_lrc_range_bytes_total,
        m0.cold_lrc_segment_bytes,
        m0.cold_cache_hits_total,
    );
    qh.nprobe = Some(1);
    let _ = e.vector_query(&qh)?;
    assert!(e.vector_perf_metrics().cold_cache_hits_total > m0.cold_cache_hits_total);

    put_v(&e, tid2, "pk-0", 9999, ds[0].clone())?;
    assert_eq!(
        maint.maintain_once(tid2, "vec-idx")?.compacted_vectors,
        (tot + 1) as u64
    );
    e.delete_table(tid2)?;
    Ok(())
}

#[test]
fn gsi_key_codec_materialization_projections_stale_cleanup_and_consistent_read_guard() -> Result<()>
{
    let (_dir, store, engine) = temp_engine("gsi-mat.img")?;
    let tid = TableId(801);

    // Verify canonical gsi_key / decode_gsi_key roundtrip across all 4 SK presence combinations.
    let gsi_id = keys::deterministic_index_id("gsi_test");
    for (gsk, bsk) in [
        (
            Some(KeyScalar::Number("42".into())),
            Some(KeyScalar::String("b1".into())),
        ),
        (Some(KeyScalar::Number("42".into())), None),
        (None, Some(KeyScalar::String("b1".into()))),
        (None, None),
    ] {
        let bk = TableKey {
            pk: KeyScalar::String("p1".into()),
            sk: bsk,
        };
        let gpk = KeyScalar::String("cat-a".into());
        let raw = keys::gsi_key(tid, gsi_id, &gpk, gsk.as_ref(), &bk)?;
        assert_eq!(keys::decode_gsi_key(tid, gsi_id, &raw)?, (gpk, gsk, bk));
    }

    let mut schema = simple_schema(tid, "gsi-orders", "pk", true);
    schema.gsis = vec![
        contracts::table::GlobalSecondaryIndex {
            name: "gsi_all".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "tag".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "score".into(),
                    kind: AttributeType::Number,
                }),
            },
            projection: Projection::All,
        },
        contracts::table::GlobalSecondaryIndex {
            name: "gsi_keys".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "tag".into(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "score".into(),
                    kind: AttributeType::Number,
                }),
            },
            projection: Projection::KeysOnly,
        },
        contracts::table::GlobalSecondaryIndex {
            name: "gsi_inc".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "cat".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::Include(vec!["title".into()]),
        },
    ];
    engine.create_table(&schema)?;

    // Reject wrong GSI key attribute type on PutItem.
    assert!(matches!(
        put(
            &engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S("bad".into())),
                ("sk".into(), AttributeValue::N("1".into())),
                ("tag".into(), AttributeValue::N("999".into())),
            ]),
        ),
        Err(Error::InvalidArgument(_))
    ));

    for (pk, sk, tag, score, cat, title, secret) in [
        (
            "u1",
            "1",
            Some("hot"),
            Some("10"),
            Some("books"),
            "Rust",
            "s1",
        ),
        (
            "u2",
            "2",
            Some("hot"),
            Some("30"),
            Some("books"),
            "Storage",
            "s2",
        ),
        (
            "u3",
            "3",
            Some("hot"),
            Some("20"),
            Some("music"),
            "Jazz",
            "s3",
        ),
        ("u4", "4", None, None, None, "Sparse", "s4"),
    ] {
        let mut item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N(sk.into())),
            ("title".into(), AttributeValue::S(title.into())),
            ("secret".into(), AttributeValue::S(secret.into())),
        ]);
        if let Some(t) = tag {
            item.insert("tag".into(), AttributeValue::S(t.into()));
        }
        if let Some(sc) = score {
            item.insert("score".into(), AttributeValue::N(sc.into()));
        }
        if let Some(c) = cat {
            item.insert("cat".into(), AttributeValue::S(c.into()));
        }
        put(&engine, tid, item)?;
    }

    let applier = GsiApplier::new(&engine);
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 4);

    let gsi_query =
        |idx: &str, expr: &str, vals: BTreeMap<String, AttributeValue>, cr: bool| QueryReq {
            table_id: tid,
            index_name: Some(idx.into()),
            key_condition: KeyCondition {
                expression: expr.into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: cr,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        };

    // GSI rejects consistent_read: true with InvalidArgument.
    assert!(matches!(
        engine.query(&gsi_query(
            "gsi_all",
            "tag = :t",
            BTreeMap::from([(":t".into(), AttributeValue::S("hot".into()))]),
            true,
        )),
        Err(Error::InvalidArgument(_))
    ));

    // Projection::All sorted ascending by GSI sort key (10, 20, 30), sparse item excluded.
    let all_resp = engine.query(&gsi_query(
        "gsi_all",
        "tag = :t AND score BETWEEN :lo AND :hi",
        BTreeMap::from([
            (":t".into(), AttributeValue::S("hot".into())),
            (":lo".into(), AttributeValue::N("5".into())),
            (":hi".into(), AttributeValue::N("35".into())),
        ]),
        false,
    ))?;
    assert_eq!(all_resp.items.len(), 3);
    assert_eq!(
        all_resp
            .items
            .iter()
            .map(|it| it.get("pk"))
            .collect::<Vec<_>>(),
        vec![
            Some(&AttributeValue::S("u1".into())),
            Some(&AttributeValue::S("u3".into())),
            Some(&AttributeValue::S("u2".into())),
        ]
    );
    assert_eq!(
        all_resp.items[0].get("secret"),
        Some(&AttributeValue::S("s1".into()))
    );

    // Pagination on GSI with sort key.
    let mut page_req = gsi_query(
        "gsi_all",
        "tag = :t",
        BTreeMap::from([(":t".into(), AttributeValue::S("hot".into()))]),
        false,
    );
    page_req.limit = 2;
    let p1 = engine.query(&page_req)?;
    assert_eq!(p1.items.len(), 2);
    assert!(p1.last_evaluated_key.is_some());
    page_req.exclusive_start_key = p1.last_evaluated_key;
    let p2 = engine.query(&page_req)?;
    assert_eq!(p2.items.len(), 1);
    assert_eq!(p2.items[0].get("pk"), Some(&AttributeValue::S("u2".into())));

    // Projection::KeysOnly contains only base + GSI key attributes.
    let keys_resp = engine.query(&gsi_query(
        "gsi_keys",
        "tag = :t",
        BTreeMap::from([(":t".into(), AttributeValue::S("hot".into()))]),
        false,
    ))?;
    assert_eq!(keys_resp.items.len(), 3);
    let keys_only_attrs: BTreeSet<&str> = keys_resp.items[0].keys().map(String::as_str).collect();
    assert_eq!(
        keys_only_attrs,
        BTreeSet::from(["pk", "sk", "tag", "score"])
    );

    // Projection::Include contains base + GSI key attributes + included attributes only.
    let inc_resp = engine.query(&gsi_query(
        "gsi_inc",
        "cat = :c",
        BTreeMap::from([(":c".into(), AttributeValue::S("books".into()))]),
        false,
    ))?;
    assert_eq!(inc_resp.items.len(), 2);
    let inc_attrs: BTreeSet<&str> = inc_resp.items[0].keys().map(String::as_str).collect();
    assert_eq!(inc_attrs, BTreeSet::from(["pk", "sk", "cat", "title"]));

    // Update u1 (move tag "hot" -> "cold", score 10 -> 50, remove cat) and Delete u2.
    engine.update_item(&UpdateItemReq {
        table_id: tid,
        key: tkey("u1", Some(1)),
        update: UpdateExpr {
            expression: "SET tag = :nt, score = :ns REMOVE cat".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":nt".into(), AttributeValue::S("cold".into())),
                (":ns".into(), AttributeValue::N("50".into())),
            ]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.delete_item(&DeleteItemReq {
        table_id: tid,
        key: tkey("u2", Some(2)),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(applier.apply_local_gsi_batch(tid, 32)?.applied, 2);

    // Verify stale GSI keys are deleted and new GSI keys are queryable.
    let hot_after = engine.query(&gsi_query(
        "gsi_all",
        "tag = :t",
        BTreeMap::from([(":t".into(), AttributeValue::S("hot".into()))]),
        false,
    ))?;
    assert_eq!(hot_after.items.len(), 1);
    assert_eq!(
        hot_after.items[0].get("pk"),
        Some(&AttributeValue::S("u3".into()))
    );

    let cold_after = engine.query(&gsi_query(
        "gsi_all",
        "tag = :t AND score = :s",
        BTreeMap::from([
            (":t".into(), AttributeValue::S("cold".into())),
            (":s".into(), AttributeValue::N("50".into())),
        ]),
        false,
    ))?;
    assert_eq!(cold_after.items.len(), 1);
    assert_eq!(
        cold_after.items[0].get("pk"),
        Some(&AttributeValue::S("u1".into()))
    );

    let books_after = engine.query(&gsi_query(
        "gsi_inc",
        "cat = :c",
        BTreeMap::from([(":c".into(), AttributeValue::S("books".into()))]),
        false,
    ))?;
    assert!(books_after.items.is_empty());

    // Confirm raw /gsi/ key count in volume::Store matches live entries (no stale leftovers).
    let snap = store.snapshot()?;
    let gsi_all_id = keys::deterministic_index_id("gsi_all");
    let mut raw_gsi_count = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::gsi_index_prefix(tid, gsi_all_id)?,
        None,
        true,
        |_k, _v| {
            raw_gsi_count += 1;
            Ok(true)
        },
    )?;
    assert_eq!(raw_gsi_count, 2);
    Ok(())
}

#[test]
fn query_and_scan_standalone_projection_expr_attr_names_without_filter() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("proj-names.img")?;
    let tid = TableId(802);
    engine.create_table(&simple_schema(tid, "proj-tbl", "pk", true))?;
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("acct-1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("status".into(), AttributeValue::S("active".into())),
            ("name".into(), AttributeValue::S("alpha".into())),
            ("secret".into(), AttributeValue::S("do-not-return".into())),
        ]),
    )?;

    let proj_names = BTreeMap::from([
        ("#st".into(), "status".into()),
        ("#n".into(), "name".into()),
    ]);
    let q_resp = engine.query(&QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("acct-1".into()))]),
        },
        filter: None,
        projection_expr: Some("#st, #n".into()),
        expr_attr_names: proj_names.clone(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    let expected = BTreeMap::from([
        ("status".into(), AttributeValue::S("active".into())),
        ("name".into(), AttributeValue::S("alpha".into())),
    ]);
    assert_eq!(q_resp.items, vec![expected.clone()]);

    // Also works when placeholders are placed only in key_condition.expr_attr_names.
    let q_kc_resp = engine.query(&QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: proj_names.clone(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("acct-1".into()))]),
        },
        filter: None,
        projection_expr: Some("#st, #n".into()),
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(q_kc_resp.items, vec![expected.clone()]);

    let s_resp = engine.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: Some("#st, #n".into()),
        expr_attr_names: proj_names,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(s_resp.items, vec![expected]);
    Ok(())
}

#[test]
fn cold_vector_dense_sparse_slab_port_and_4k_row_spill_roundtrip() -> Result<()> {
    let (_dir, store, engine) = temp_engine("cold-slab-dense-sparse.img")?;
    let slab = engine.slab_port();
    let tid = TableId(991);
    engine.create_table(&hybrid_schema(tid, "slab-hybrid"))?;

    for i in 0..48usize {
        let angle = (i as f32) * 0.13;
        let mut item = make_hybrid_item(
            &format!("p-{}", i % 3),
            i as i64,
            [angle.cos(), angle.sin(), 0.1, 0.0],
            &format!("slab hybrid term_{} bucket_{}", i % 5, i % 4),
            vec![(1, 1.0), (2, (i % 5 + 1) as f32)],
            "cat",
            i as i64,
            true,
            &["slab"],
        );
        if i == 0 {
            item.insert("big".into(), AttributeValue::B(vec![0xab; 5 * 1024]));
        }
        put(&engine, tid, item)?;
    }

    // Verify >= 4 KiB item spilled to SlabPort via ROW_TAG_SLAB and round-trips cleanly.
    let big_key = keys::row_key(tid, &tkey("p-0", Some(0)))?;
    let big_raw = store.snapshot()?.get(&big_key)?.expect("big row");
    assert_eq!(big_raw[0], crate::engine::codec::ROW_TAG_SLAB);
    assert_eq!(
        get(&engine, tid, tkey("p-0", Some(0)), true)?
            .unwrap()
            .get("big"),
        Some(&AttributeValue::B(vec![0xab; 5 * 1024]))
    );

    // Compact & seal both dense and sparse indexes onto SlabPort, then query and assert recall parity.
    let maint = SpfreshMaintainer::new(&engine);
    maint.maintain_once(tid, "dense_idx")?;
    let dense_vid = keys::deterministic_index_id("dense_idx");
    let dense_seal = engine.seal_cold_vector_lists(tid, "dense_idx", None)?;
    assert!(dense_seal.sealed_lists > 0 && dense_seal.segment_bytes > 0);
    let dense_manifest = crate::engine::vector_tiering::load_cold_manifest_snap(
        &store.snapshot()?,
        slab.as_ref(),
        tid,
        dense_vid,
    )?
    .expect("dense cold manifest");
    assert!(!dense_manifest.lists.is_empty());

    let sparse_seal = engine.seal_cold_sparse_lists(tid, "bm25_idx", None)?;
    assert!(sparse_seal.sealed_lists > 0 && sparse_seal.segment_bytes > 0);
    let sparse_vid = keys::deterministic_index_id("bm25_idx");
    let sparse_manifest = crate::engine::sparse::tiering::load_cold_sparse_manifest_snap(
        &store.snapshot()?,
        slab.as_ref(),
        tid,
        sparse_vid,
    )?
    .expect("sparse cold manifest");
    assert!(!sparse_manifest.buckets.is_empty());

    let top = engine.vector_query(&vec_req(tid, "dense_idx", vec![1.0, 0.0, 0.1, 0.0], 5))?;
    assert!(!top.hits.is_empty());
    let hyb = engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("term_0".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    })?;
    assert!(!hyb.items.is_empty());

    // Delete table releases extents cleanly and cleans up.
    engine.delete_table(tid)?;
    Ok(())
}

#[test]
fn sf75_sf76_sf88_streaming_median_paginated_export_zero_copy_pin_and_post_flip_purge() -> Result<()>
{
    let dir = tempfile::tempdir()?;

    // 1. SF-88: Stride-doubling streaming quantile median across 2,400 PKs (> 1,024 reservoir).
    let tid_med = TableId(981);
    let eng_med = TableEngine::new_for_test(open_store(&dir.path().join("med.img")));
    eng_med.create_table(&simple_schema(tid_med, "med-tbl", "pk", false))?;
    let mut batch = Vec::with_capacity(2400);
    for i in 0..2400usize {
        batch.push(BatchWriteOp::Put(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(format!("k-{i:04}")),
        )])));
    }
    for ch in batch.chunks(25) {
        eng_med.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid_med,
                ops: ch.to_vec(),
            }],
        })?;
    }
    let med = eng_med
        .find_median_split_key(tid_med, &[], None)?
        .expect("median key");
    let (decoded_pk, rem) = keys::decode_order_key(&med)?;
    assert!(rem.is_empty());
    let KeyScalar::String(pk_str) = decoded_pk else {
        panic!("expected string pk");
    };
    let idx: usize = pk_str.strip_prefix("k-").unwrap().parse().unwrap();
    assert!(
        (1150..=1250).contains(&idx),
        "expected ~50% median around 1200, got k-{idx:04}"
    );

    // 2. SF-76 + SF-75: Cluster-shared 3-target RS(2,1) SlabFabric paginated export, zero-copy pin,
    //    and post-flip fenced-out purge releasing SlabFabric CAS refcounts on source.
    let make_target = |id: u8| placement::replication::ReplicaTarget {
        replica: contracts::replication::ReplicaId([id; 16]),
        pool: format!("{id:032x}"),
        node: format!("node-{id}"),
        zone: Some(format!("z-{id}")),
        rack: Some(format!("r-{id}")),
        backing_devices: vec![format!("nvme-{id}")],
        capacity_bytes: 10 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 1,
        draining: false,
        unhealthy: false,
    };
    let targets = vec![make_target(1), make_target(2), make_target(3)];
    let shard_tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        shard_tx.open_or_format_disk(
            contracts::replication::ReplicaId([i; 16]),
            dir.path().join(format!("cluster-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("disk-{i}"),
        )?;
    }
    let make_fabric = |sub: &str| -> Result<Arc<replication::slab::SlabFabric>> {
        let meta_container = volume::block_container::BlockContainer::format_file(
            dir.path().join(format!("{sub}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            volume::block_container::BlockContainerFormat {
                pool_id: [1; 16],
                replica_id: [1; 16],
                disk_id: sub.to_owned(),
                slab_slot_bytes: None,
            },
        )?;
        let mut cfg = replication::slab::SlabConfig::new(targets.clone());
        cfg.meta_ring = Some(Arc::clone(
            meta_container.ring_wal(volume::block_container::RingLane::MetaWal),
        ));
        cfg.cache_budget_bytes = 0;
        Ok(Arc::new(replication::slab::SlabFabric::new(
            cfg,
            Arc::clone(&shard_tx) as Arc<dyn replication::slab::ShardTransport>,
        )?))
    };
    let src_slab = make_fabric("src-meta")?;
    let dst_slab = make_fabric("dst-meta")?;
    let src = TableEngine::new_for_test(open_store(&dir.path().join("split-src.img")))
        .with_clock(Arc::new(|| 1_700_000_000_000))
        .with_slab_port(Arc::clone(&src_slab) as Arc<dyn contracts::slab::SlabPort>);
    let dst = TableEngine::new_for_test(open_store(&dir.path().join("split-dst.img")))
        .with_slab_port(Arc::clone(&dst_slab) as Arc<dyn contracts::slab::SlabPort>);

    let tid = TableId(982);
    let schema = simple_schema(tid, "split-slab", "pk", false);
    src.create_table(&schema)?;
    let mut upper_ptrs = Vec::new();
    for i in 0..6usize {
        let blob = vec![0x30 + i as u8; 48 * 1024];
        let pk_s = format!("p-{i:02}");
        put(
            &src,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk_s.clone())),
                ("payload".into(), AttributeValue::B(blob)),
            ]),
        )?;
        if i >= 3 {
            let rk = keys::row_key(tid, &tkey(&pk_s, None))?;
            let raw = src.store().snapshot()?.get(&rk)?.unwrap();
            upper_ptrs.extend(crate::engine::codec::decode_slab_row_ptrs(&raw)?);
        }
    }
    assert_eq!(upper_ptrs.len(), 3);

    let split_med = src.find_median_split_key(tid, &[], None)?.unwrap();
    let mut pages = 0usize;
    let mut imported = 0usize;
    let mut after_key = None;
    loop {
        let (page, next) =
            src.export_range_snapshot_page(tid, &split_med, None, after_key.as_deref(), 64 * 1024)?;
        assert!(page.len() <= 8 * 1024 * 1024);
        pages += 1;
        imported += dst.import_range_snapshot(&page)?;
        match next {
            Some(c) => after_key = Some(c),
            None => break,
        }
    }
    assert!(pages >= 1 && imported == 3);
    assert_eq!(dst.scan(&scan_req(tid, 16))?.items.len(), 3);

    src.seal_split_range(&contracts::table::SplitSealReq::unconditional(
        tid,
        vec![],
        Some(split_med.clone()),
    ))?;
    let purged = src.purge_fenced_out_split_range_all(tid, &[], Some(&split_med))?;
    assert_eq!(purged, 3);
    assert_eq!(src.scan(&scan_req(tid, 16))?.items.len(), 3);
    assert_eq!(src.table_metrics(tid)?.item_count, 3);
    assert_eq!(src.table_metrics(tid)?.cdc_events_pending, 0);
    // Source SlabFabric released CAS refcounts for all 3 purged upper-half rows immediately
    // (zero /cdc/ records emitted on non-GSI, non-stream tables), while dst kept them pinned.
    use contracts::slab::SlabPort as _;
    for ptr in &upper_ptrs {
        assert!(
            src_slab
                .cas_index()
                .lookup_live_ptr(ptr.content_id)
                .is_none()
        );
        assert!(dst_slab.get(ptr).is_ok());
    }
    Ok(())
}
