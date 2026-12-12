use super::{
    VectorBenchReport,
    data::{
        DIM_DENSE, DenseCorpus, LatencySummary, NPROBE, NUM_DENSE_DOCS, OVERSAMPLE, TOP_K,
        build_hybrid_schema, doc_id_from_key, nanos, recall_overlap, summarize_series,
    },
};
use crate::{Result, metrics::Series, settings::Args};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteTableOps, Item, TableId, TableKey, TablePort, TableRpcResponse, VectorQueryReq,
    VectorQueryResp, VectorSearchHit, VectorSearchPort, encode_rpc_response,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Barrier},
    time::Instant,
};
use table::{engine::TableEngine, workers::SpfreshMaintainer};
use vector::simd;
use volume::{Store, device::Group};

#[derive(Serialize)]
pub struct CascadeEarlyStopReport {
    pub corpus_docs: usize,
    pub queries: usize,
    pub stage1_screened: u64,
    pub stage1_kept: u64,
    pub stage1_pruned_ratio: f64,
    pub stage2_scored: u64,
    pub rerank_evaluated: u64,
    pub rerank_early_stopped: u64,
    pub rerank_early_stop_ratio: f64,
    pub recall_at_10: f64,
    pub latency: LatencySummary,
}

#[derive(Serialize)]
pub struct MicroBatchGemmReport {
    pub threads: usize,
    pub queries_per_thread: usize,
    pub total_queries: usize,
    pub serial_qps: f64,
    pub concurrent_qps: f64,
    pub speedup_qps_ratio: f64,
    pub serial_bypassed_count: u64,
    pub fused_batches: u64,
    pub fused_queries: u64,
    pub avg_batch_size: f64,
    pub recall_at_10: f64,
    pub serial_latency: LatencySummary,
    pub concurrent_latency: LatencySummary,
}

#[derive(Serialize)]
pub struct MultiPartitionPushdownReport {
    pub partitions: usize,
    pub corpus_docs: usize,
    pub top_k: usize,
    pub queries: usize,
    pub unpushed_wire_bytes: u64,
    pub pushdown_wire_bytes: u64,
    pub payload_byte_savings_pct: f64,
    pub recall_at_10: f64,
    pub unpushed_latency: LatencySummary,
    pub pushdown_latency: LatencySummary,
    pub speedup_p99_ratio: f64,
}

pub fn compute_dense_truth(corpus: &DenseCorpus) -> Vec<HashSet<usize>> {
    corpus
        .queries
        .iter()
        .map(|q| {
            let mut dists: Vec<(f32, usize)> = (0..NUM_DENSE_DOCS)
                .map(|i| {
                    let v = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
                    (simd::l2_squared_f32(q, v), i)
                })
                .collect();
            dists.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            dists
                .into_iter()
                .take(TOP_K)
                .map(|(_, id)| id)
                .collect::<HashSet<_>>()
        })
        .collect()
}

pub fn bench_cascade_early_stopping(
    engine: &TableEngine,
    tid: TableId,
    corpus: &DenseCorpus,
    truth: &[HashSet<usize>],
) -> Result<CascadeEarlyStopReport> {
    let nq = corpus.queries.len();
    let warm = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    };
    let _ = engine.vector_query(&warm)?;

    let before = engine.vector_perf_metrics();
    let mut series = Series::new(nq);
    let mut hits_matched = 0usize;
    let wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.vector_query(&req);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                series.push(dt, 0, true);
                let pred: Vec<usize> = resp
                    .hits
                    .iter()
                    .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                    .collect();
                hits_matched += recall_overlap(&pred, &truth[q_idx]);
            }
            Err(_) => series.push(dt, 0, false),
        }
    }
    let elapsed_ns = nanos(wall);
    let after = engine.vector_perf_metrics();

    let s1_screened = after
        .cascade_stage1_screened_total
        .saturating_sub(before.cascade_stage1_screened_total);
    let s1_kept = after
        .cascade_stage1_kept_total
        .saturating_sub(before.cascade_stage1_kept_total);
    let s2_scored = after
        .cascade_stage2_scored_total
        .saturating_sub(before.cascade_stage2_scored_total);
    let rerank_eval = after
        .cascade_rerank_evaluated_total
        .saturating_sub(before.cascade_rerank_evaluated_total);
    let rerank_stopped = after
        .cascade_rerank_early_stopped_total
        .saturating_sub(before.cascade_rerank_early_stopped_total);

    let stage1_pruned_ratio = if s1_screened > 0 {
        1.0 - (s1_kept as f64) / (s1_screened as f64)
    } else {
        0.0
    };
    let rerank_total = rerank_eval.saturating_add(rerank_stopped);
    let rerank_early_stop_ratio = if rerank_total > 0 {
        (rerank_stopped as f64) / (rerank_total as f64)
    } else {
        0.0
    };

    Ok(CascadeEarlyStopReport {
        corpus_docs: NUM_DENSE_DOCS,
        queries: nq,
        stage1_screened: s1_screened,
        stage1_kept: s1_kept,
        stage1_pruned_ratio,
        stage2_scored: s2_scored,
        rerank_evaluated: rerank_eval,
        rerank_early_stopped: rerank_stopped,
        rerank_early_stop_ratio,
        recall_at_10: (hits_matched as f64) / ((nq * TOP_K) as f64),
        latency: summarize_series(series, elapsed_ns),
    })
}

pub fn bench_concurrent_microbatch_gemm(
    engine: &Arc<TableEngine>,
    tid: TableId,
    corpus: &DenseCorpus,
    truth: &[HashSet<usize>],
) -> Result<MicroBatchGemmReport> {
    let threads = 32usize;
    let nq = corpus.queries.len();
    let warm = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    };
    let _ = engine.vector_query(&warm)?;

    // 1. Serial baseline (0-wait bypass).
    let before_serial = engine.microbatch_stats();
    let mut serial_series = Series::new(nq);
    let mut serial_matched = 0usize;
    let serial_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.vector_query(&req);
        let dt = nanos(t0);
        match res {
            Ok(resp) => {
                serial_series.push(dt, 0, true);
                let pred: Vec<usize> = resp
                    .hits
                    .iter()
                    .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                    .collect();
                serial_matched += recall_overlap(&pred, &truth[q_idx]);
            }
            Err(_) => serial_series.push(dt, 0, false),
        }
    }
    let serial_elapsed = nanos(serial_wall);
    let after_serial = engine.microbatch_stats();
    let serial_bypassed_count = after_serial
        .bypassed_count
        .saturating_sub(before_serial.bypassed_count);
    let serial_latency = summarize_series(serial_series, serial_elapsed);

    // 2. Concurrent multi-thread GEMM fusion across shared L2-resident posting lists.
    let barrier = Arc::new(Barrier::new(threads));
    let before_conc = engine.microbatch_stats();
    let conc_wall = Instant::now();
    let mut handles = Vec::with_capacity(threads);
    for t_id in 0..threads {
        let eng = Arc::clone(engine);
        let bar = Arc::clone(&barrier);
        let queries = corpus.queries.clone();
        let truth_c = truth.to_vec();
        let warm_c = warm.clone();
        handles.push(std::thread::spawn(move || {
            let mut samples = Vec::with_capacity(nq);
            let mut matched = 0usize;
            bar.wait();
            for step in 0..nq {
                let q_idx = (step + t_id * 7) % nq;
                let req = VectorQueryReq {
                    vector: queries[q_idx].clone(),
                    ..warm_c.clone()
                };
                let t0 = Instant::now();
                let res = eng.vector_query(&req);
                let dt = nanos(t0);
                match res {
                    Ok(resp) => {
                        samples.push((dt, true));
                        let pred: Vec<usize> = resp
                            .hits
                            .iter()
                            .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
                            .collect();
                        matched += recall_overlap(&pred, &truth_c[q_idx]);
                    }
                    Err(_) => samples.push((dt, false)),
                }
            }
            (samples, matched)
        }));
    }
    let mut conc_series = Series::new(threads * nq);
    let mut conc_matched = 0usize;
    for h in handles {
        let (samples, m) = h.join().map_err(|_| "microbatch worker panicked")?;
        conc_matched += m;
        for (dt, ok) in samples {
            conc_series.push(dt, 0, ok);
        }
    }
    let conc_elapsed = nanos(conc_wall);
    let after_conc = engine.microbatch_stats();
    let fused_batches = after_conc
        .fused_batches
        .saturating_sub(before_conc.fused_batches);
    let fused_queries = after_conc
        .fused_queries
        .saturating_sub(before_conc.fused_queries);
    let conc_latency = summarize_series(conc_series, conc_elapsed);
    let serial_qps = serial_latency.qps;
    let concurrent_qps = conc_latency.qps;
    let total_queries = threads * nq;
    let recall_at_10 =
        ((serial_matched + conc_matched) as f64) / (((nq + total_queries) * TOP_K) as f64);

    Ok(MicroBatchGemmReport {
        threads,
        queries_per_thread: nq,
        total_queries,
        serial_qps,
        concurrent_qps,
        speedup_qps_ratio: concurrent_qps / serial_qps.max(1e-9),
        serial_bypassed_count,
        fused_batches,
        fused_queries,
        avg_batch_size: if fused_batches > 0 {
            (fused_queries as f64) / (fused_batches as f64)
        } else {
            1.0
        },
        recall_at_10,
        serial_latency,
        concurrent_latency: conc_latency,
    })
}

pub fn bench_multi_partition_pushdown(
    args: &Args,
    corpus: &DenseCorpus,
    truth: &[HashSet<usize>],
) -> Result<MultiPartitionPushdownReport> {
    let partitions = 4usize;
    let shard_dir = args.directory.join("pushdown_shards");
    std::fs::create_dir(&shard_dir)?;

    let mut shards: Vec<Arc<TableEngine>> = Vec::with_capacity(partitions);
    let tid = TableId(301);
    let schema = build_hybrid_schema(tid);
    let payload_blob = "x".repeat(1024);

    for p in 0..partitions {
        let group = Group::create_image(shard_dir.join(format!("shard_{p}.img")), 32 << 20)?;
        let store = Arc::new(Store::new(group, args.settings.native_limits()?)?);
        let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
            store.block_container(),
            Some(Arc::clone(&store)),
        )?);
        let eng = Arc::new(TableEngine::new(store, slab));
        eng.create_table(&schema)?;
        shards.push(eng);
    }

    let mut per_shard_ops: Vec<Vec<BatchWriteOp>> = vec![Vec::new(); partitions];
    for i in 0..NUM_DENSE_DOCS {
        let p = i % partitions;
        let vec_slice = &corpus.vectors[i * DIM_DENSE..(i + 1) * DIM_DENSE];
        let mut item: Item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S(format!("shard_{p}")));
        item.insert("sk".into(), AttributeValue::N(i.to_string()));
        item.insert("emb".into(), AttributeValue::V(vec_slice.to_vec()));
        item.insert("body".into(), AttributeValue::S(corpus.bodies[i].clone()));
        item.insert("payload".into(), AttributeValue::S(payload_blob.clone()));
        per_shard_ops[p].push(BatchWriteOp::Put(item));
    }
    for (p, ops) in per_shard_ops.into_iter().enumerate() {
        for chunk in ops.chunks(25) {
            shards[p].batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: tid,
                    ops: chunk.to_vec(),
                }],
            })?;
        }
        SpfreshMaintainer::new(&shards[p]).maintain_once(tid, "dense_idx")?;
    }

    let nq = corpus.queries.len();
    let warm_req = VectorQueryReq {
        table_id: tid,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(super::data::NUM_CLUSTERS),
        oversample: Some(8),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    };
    for s in &shards {
        let _ = s.vector_query(&warm_req)?;
    }

    // 1. Un-pushed sequential scatter-gather transferring K * partitions hydrated items.
    let mut unpushed_series = Series::new(nq);
    let mut unpushed_wire_bytes = 0u64;
    let unpushed_wall = Instant::now();
    for q in &corpus.queries {
        let req = VectorQueryReq {
            vector: q.clone(),
            include_item: true,
            ..warm_req.clone()
        };
        let t0 = Instant::now();
        let mut all_hits: Vec<VectorSearchHit> = Vec::with_capacity(partitions * TOP_K);
        let mut ok = true;
        for shard in &shards {
            match shard.vector_query(&req) {
                Ok(resp) => {
                    if let Ok(encoded) =
                        encode_rpc_response(&TableRpcResponse::VectorQuery(resp.clone()))
                    {
                        unpushed_wire_bytes =
                            unpushed_wire_bytes.saturating_add(encoded.len() as u64);
                    }
                    all_hits.extend(resp.hits);
                }
                Err(_) => ok = false,
            }
        }
        all_hits.sort_by(|a, b| a.score.total_cmp(&b.score));
        all_hits.truncate(TOP_K);
        unpushed_series.push(nanos(t0), 0, ok);
    }
    let unpushed_elapsed = nanos(unpushed_wall);
    let unpushed_latency = summarize_series(unpushed_series, unpushed_elapsed);

    // 2. Pushdown parallel scatter-gather (include_item=false) + selective BatchGet on <= TOP_K winners.
    let mut pushdown_series = Series::new(nq);
    let mut pushdown_wire_bytes = 0u64;
    let mut pushdown_matched = 0usize;
    let pushdown_wall = Instant::now();
    for (q_idx, q) in corpus.queries.iter().enumerate() {
        let req = VectorQueryReq {
            vector: q.clone(),
            include_item: false,
            ..warm_req.clone()
        };
        let t0 = Instant::now();
        let resps: Vec<Result<VectorQueryResp>> = std::thread::scope(|scope| {
            let handles: Vec<_> = shards
                .iter()
                .map(|shard| {
                    scope.spawn(|| {
                        shard.vector_query(&req).map_err(
                            |e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) },
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|_| Err("shard panic".into())))
                .collect()
        });
        let mut all_hits: Vec<VectorSearchHit> = Vec::with_capacity(partitions * TOP_K);
        let mut ok = true;
        for res in resps {
            match res {
                Ok(resp) => {
                    if let Ok(encoded) =
                        encode_rpc_response(&TableRpcResponse::VectorQuery(resp.clone()))
                    {
                        pushdown_wire_bytes =
                            pushdown_wire_bytes.saturating_add(encoded.len() as u64);
                    }
                    all_hits.extend(resp.hits);
                }
                Err(_) => ok = false,
            }
        }
        all_hits.sort_by(|a, b| a.score.total_cmp(&b.score));
        all_hits.truncate(TOP_K);

        // Hydrate ONLY global <= TOP_K winners via BatchGet grouped by shard.
        let mut by_shard: BTreeMap<usize, Vec<TableKey>> = BTreeMap::new();
        for hit in &all_hits {
            if let Some(id) = doc_id_from_key(hit.key.sk.as_ref()) {
                by_shard
                    .entry(id % partitions)
                    .or_default()
                    .push(hit.key.clone());
            }
        }
        let hydrated_resps = std::thread::scope(|scope| {
            let handles: Vec<_> = by_shard
                .iter()
                .map(|(&p, keys)| {
                    let shard = &shards[p];
                    scope.spawn(move || {
                        shard.batch_get(&BatchGetReq {
                            page_bytes: None,
                            tables: vec![BatchGetTableKeys {
                                table_id: tid,
                                keys: keys.clone(),
                                consistent_read: false,
                                projection_expr: None,
                                expr_attr_names: BTreeMap::new(),
                            }],
                        })
                    })
                })
                .collect();
            let mut map: HashMap<usize, Item> = HashMap::with_capacity(TOP_K);
            for h in handles {
                if let Ok(Ok(bg)) = h.join() {
                    if let Ok(encoded) =
                        encode_rpc_response(&TableRpcResponse::BatchGet(bg.clone()))
                    {
                        pushdown_wire_bytes =
                            pushdown_wire_bytes.saturating_add(encoded.len() as u64);
                    }
                    for tbl in bg.tables {
                        for item in tbl.items {
                            if let Some(AttributeValue::N(n)) = item.get("sk")
                                && let Ok(id) = n.parse::<usize>()
                            {
                                map.insert(id, item);
                            }
                        }
                    }
                }
            }
            map
        });
        for hit in &mut all_hits {
            if let Some(id) = doc_id_from_key(hit.key.sk.as_ref()) {
                hit.item = hydrated_resps.get(&id).cloned();
            }
        }
        pushdown_series.push(
            nanos(t0),
            0,
            ok && all_hits.iter().all(|h| h.item.is_some()),
        );
        let pred: Vec<usize> = all_hits
            .iter()
            .filter_map(|h| doc_id_from_key(h.key.sk.as_ref()))
            .collect();
        pushdown_matched += recall_overlap(&pred, &truth[q_idx]);
    }
    let pushdown_elapsed = nanos(pushdown_wall);
    let pushdown_latency = summarize_series(pushdown_series, pushdown_elapsed);
    let payload_byte_savings_pct = if unpushed_wire_bytes > 0 {
        (1.0 - (pushdown_wire_bytes as f64) / (unpushed_wire_bytes as f64)) * 100.0
    } else {
        0.0
    };
    let speedup_p99_ratio =
        (unpushed_latency.p99_ns as f64) / (pushdown_latency.p99_ns.max(1) as f64);

    Ok(MultiPartitionPushdownReport {
        partitions,
        corpus_docs: NUM_DENSE_DOCS,
        top_k: TOP_K,
        queries: nq,
        unpushed_wire_bytes,
        pushdown_wire_bytes,
        payload_byte_savings_pct,
        recall_at_10: (pushdown_matched as f64) / ((nq * TOP_K) as f64),
        unpushed_latency,
        pushdown_latency,
        speedup_p99_ratio,
    })
}

pub fn human(report: &VectorBenchReport) {
    let d = &report.dense_rabitq4_fastscan32;
    println!(
        "[1] Dense RaBitQ4+FastScan32: Recall@10={:.4} QPS={:.1} p99={:.3} ms",
        d.recall_at_10,
        d.latency.qps,
        d.latency.p99_ns as f64 / 1e6
    );
    let h = &report.hybrid_dense_bm25_rrf;
    println!(
        "[2] Hybrid Dense+BM25 RRF ({}): Recall@10={:.4} QPS={:.1} p99={:.3} ms",
        h.execution_path,
        h.recall_at_10,
        h.latency.qps,
        h.latency.p99_ns as f64 / 1e6
    );
    let p = &report.payload_prefilter_vs_postfilter_lt_1pct;
    println!(
        "[3] <1% Payload ({:.2}% / {} bps): PreFilter p99={:.3} ms (QPS={:.1}) vs PostFilter p99={:.3} ms (QPS={:.1}) | speedup={:.2}x QPS_ratio={:.2}x",
        p.selectivity_pct,
        p.selectivity_bps,
        p.pre_filter.latency.p99_ns as f64 / 1e6,
        p.pre_filter.latency.qps,
        p.post_filter.latency.p99_ns as f64 / 1e6,
        p.post_filter.latency.qps,
        p.speedup_p99_ratio,
        p.qps_ratio
    );
    let m = &report.multivec_maxsim;
    println!(
        "[4] Multi-Vector MaxSim: ExactF32 Recall@10={:.4} QPS={:.1} p99={:.3} ms | RaBitQ4 Recall@10={:.4} QPS={:.1} p99={:.3} ms",
        m.exact_f32.recall_at_10,
        m.exact_f32.latency.qps,
        m.exact_f32.latency.p99_ns as f64 / 1e6,
        m.rabitq4.recall_at_10,
        m.rabitq4.latency.qps,
        m.rabitq4.latency.p99_ns as f64 / 1e6
    );
    let c = &report.cascade_early_stopping;
    println!(
        "[5] SOTA #1 Cascade Early-Stop: Recall@10={:.4} Stage1_Pruned={:.1}% Rerank_Stopped={:.1}% QPS={:.1}",
        c.recall_at_10,
        c.stage1_pruned_ratio * 100.0,
        c.rerank_early_stop_ratio * 100.0,
        c.latency.qps
    );
    let mb = &report.concurrent_microbatch_gemm;
    println!(
        "[6] SOTA #2 MicroBatch GEMM ({} threads): Recall@10={:.4} Serial_QPS={:.1} Concurrent_QPS={:.1} ({:.2}x) FusedBatches={} AvgBatch={:.2}",
        mb.threads,
        mb.recall_at_10,
        mb.serial_qps,
        mb.concurrent_qps,
        mb.speedup_qps_ratio,
        mb.fused_batches,
        mb.avg_batch_size
    );
    let pd = &report.multi_partition_pushdown;
    println!(
        "[7] SOTA #3 Multi-Partition Pushdown ({} shards): Recall@10={:.4} WireSavings={:.1}% ({} -> {} B) p99_speedup={:.2}x",
        pd.partitions,
        pd.recall_at_10,
        pd.payload_byte_savings_pct,
        pd.unpushed_wire_bytes,
        pd.pushdown_wire_bytes,
        pd.speedup_p99_ratio
    );
}
