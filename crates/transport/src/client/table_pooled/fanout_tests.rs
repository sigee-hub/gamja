use super::*;
use crate::{
    AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, ServerHandle, TableServices,
};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteResp,
        BatchWriteTableOps, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
        DeleteItemReq, DeleteItemResp, FusionStrategy, GetItemReq, GetItemResp, HybridQueryReq,
        HybridQueryResp, HybridScoredItem, KeyAttribute, KeyScalar, KeySchema, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq,
        PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScoredTableItem, StreamConsumerPort, TableKey, TableMetricsSnapshot, TableName, TablePort,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp, VectorSearchHit, VectorSearchPort,
    },
};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const BARRIER_TIMEOUT: Duration = Duration::from_secs(5);

struct ConcurrencyProbe {
    parties: usize,
    state: Mutex<(usize, usize)>,
    cv: Condvar,
    enabled: AtomicBool,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    timed_out: AtomicUsize,
}

impl ConcurrencyProbe {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            state: Mutex::new((0, 0)),
            cv: Condvar::new(),
            enabled: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            timed_out: AtomicUsize::new(0),
        }
    }

    fn reset(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        self.in_flight.store(0, Ordering::Release);
        self.max_in_flight.store(0, Ordering::Release);
        self.timed_out.store(0, Ordering::Release);
        let mut guard = self.state.lock();
        guard.0 = 0;
        guard.1 = guard.1.wrapping_add(1);
    }

    fn arrive(&self) {
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        let cur = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.max_in_flight.fetch_max(cur, Ordering::AcqRel);

        let deadline = Instant::now() + BARRIER_TIMEOUT;
        let mut guard = self.state.lock();
        let my_round = guard.1;
        guard.0 += 1;
        if guard.0 >= self.parties {
            guard.0 = 0;
            guard.1 = my_round.wrapping_add(1);
            self.cv.notify_all();
        } else {
            while guard.1 == my_round {
                if self.cv.wait_until(&mut guard, deadline).timed_out() {
                    self.timed_out.fetch_add(1, Ordering::AcqRel);
                    break;
                }
            }
        }
        drop(guard);
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

struct FanoutAgent {
    rows: Mutex<BTreeMap<String, Item>>,
    unp_get: Vec<String>,
    unp_write: Vec<String>,
    vector_hits: Vec<VectorSearchHit>,
    hybrid_hits: Vec<HybridScoredItem>,
    multivec_hits: Vec<ScoredTableItem>,
    probed_lists: usize,
    probe: Arc<ConcurrencyProbe>,
    fail_moved_epoch: AtomicU64,
    current_epoch: Arc<AtomicU64>,
    batch_get_calls: AtomicUsize,
    batch_write_calls: AtomicUsize,
    vector_calls: AtomicUsize,
    hybrid_calls: AtomicUsize,
    multivec_calls: AtomicUsize,
}

impl FanoutAgent {
    fn check_moved(&self, tid: TableId) -> Result<()> {
        let fail_ep = self.fail_moved_epoch.load(Ordering::Acquire);
        if fail_ep != 0 && self.current_epoch.load(Ordering::Acquire) == fail_ep {
            return Err(contracts::table::partition_out_of_split_range(tid, fail_ep));
        }
        Ok(())
    }
}

impl TablePort for FanoutAgent {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::NotFound)
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Err(Error::NotFound)
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::NotFound)
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::NotFound)
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Err(Error::NotFound)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_calls.fetch_add(1, Ordering::AcqRel);
        if let Some(first) = req.tables.first() {
            self.check_moved(first.table_id)?;
        }
        // Only the initial scatter is concurrent. A blocked head may be
        // retried alone after all outstanding credits have been returned.
        if self.probe.max_in_flight.load(Ordering::Acquire) < self.probe.parties {
            self.probe.arrive();
        }
        let guard = self.rows.lock();
        let mut tables = Vec::new();
        for entry in &req.tables {
            let mut items = Vec::new();
            let mut unprocessed_keys = Vec::new();
            for key in &entry.keys {
                if let KeyScalar::String(pk) = &key.pk {
                    if self.unp_get.contains(pk) {
                        unprocessed_keys.push(key.clone());
                    } else if let Some(it) = guard.get(pk) {
                        items.push(it.clone());
                    }
                }
            }
            tables.push(BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys,
            });
        }
        Ok(BatchGetResp { tables })
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_calls.fetch_add(1, Ordering::AcqRel);
        if let Some(first) = req.tables.first() {
            self.check_moved(first.table_id)?;
        }
        self.probe.arrive();
        let mut guard = self.rows.lock();
        let mut unprocessed = Vec::new();
        for entry in &req.tables {
            let mut uops = Vec::new();
            for op in &entry.ops {
                let pk = match op {
                    BatchWriteOp::Put(it) => match it.get("pk") {
                        Some(AttributeValue::S(s)) => s.clone(),
                        _ => String::new(),
                    },
                    BatchWriteOp::Delete(k) => match &k.pk {
                        KeyScalar::String(s) => s.clone(),
                        _ => String::new(),
                    },
                };
                if self.unp_write.contains(&pk) {
                    uops.push(op.clone());
                } else if let BatchWriteOp::Put(it) = op {
                    guard.insert(pk, it.clone());
                } else {
                    guard.remove(&pk);
                }
            }
            if !uops.is_empty() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: entry.table_id,
                    ops: uops,
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::NotFound)
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::NotFound)
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::NotFound)
    }
}

impl VectorSearchPort for FanoutAgent {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.vector_calls.fetch_add(1, Ordering::AcqRel);
        self.check_moved(req.table_id)?;
        self.probe.arrive();
        Ok(VectorQueryResp {
            hits: self.vector_hits.clone(),
            probed_lists: self.probed_lists,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.hybrid_calls.fetch_add(1, Ordering::AcqRel);
        self.check_moved(req.table_id)?;
        self.probe.arrive();
        Ok(HybridQueryResp {
            items: self.hybrid_hits.clone(),
            plan: None,
        })
    }
    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.multivec_calls.fetch_add(1, Ordering::AcqRel);
        self.check_moved(req.table_id)?;
        self.probe.arrive();
        Ok(MultiVectorQueryResp {
            items: self.multivec_hits.clone(),
            plan: None,
        })
    }
}

impl StreamConsumerPort for FanoutAgent {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}

impl PartitionDirectoryPort for FanoutAgent {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        Ok(TableSchema {
            id: tid,
            name: format!("tbl_{}", tid.0),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 10,
            },
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        })
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let mut s = self.get_table_schema(TableId(88))?;
        s.name = name.as_str().into();
        Ok(s)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        four_partition_dir(tid, self.current_epoch.load(Ordering::Acquire))
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}

fn s_key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: None,
    }
}

fn s_item(pk: &str) -> Item {
    BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))])
}

fn vec_hit(pk: &str, score: f32) -> VectorSearchHit {
    VectorSearchHit {
        key: s_key(pk),
        item: Some(s_item(pk)),
        score,
    }
}

fn hyb_hit(pk: &str, score: f32) -> HybridScoredItem {
    HybridScoredItem {
        key: s_key(pk),
        item: Some(s_item(pk)),
        score,
        dense_rank: None,
        sparse_rank: None,
    }
}

fn pk_strings(keys: &[TableKey]) -> Vec<String> {
    keys.iter()
        .map(|k| match &k.pk {
            KeyScalar::String(s) => s.clone(),
            _ => panic!("expected String pk"),
        })
        .collect()
}

fn item_pk_strings(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|it| match &it["pk"] {
            AttributeValue::S(s) => s.clone(),
            _ => panic!("expected S pk"),
        })
        .collect()
}

fn four_partition_dir(tid: TableId, epoch: u64) -> Result<PartitionDirectorySnapshot> {
    let k1 = KeyScalar::String("f".into()).encode_order_key()?;
    let k2 = KeyScalar::String("m".into()).encode_order_key()?;
    let k3 = KeyScalar::String("t".into()).encode_order_key()?;
    let bounds: [(Vec<u8>, Option<Vec<u8>>); 4] = [
        (vec![], Some(k1.clone())),
        (k1, Some(k2.clone())),
        (k2, Some(k3.clone())),
        (k3, None),
    ];
    let partitions = bounds
        .into_iter()
        .enumerate()
        .map(|(i, (start_key, end_key))| PartitionRange {
            id: PartitionId((i + 1) as u64),
            table_id: tid,
            start_key,
            end_key,
            group_id: ReplicaGroupId([(i + 1) as u8; 16]),
            epoch,
        })
        .collect();
    Ok(PartitionDirectorySnapshot {
        table_id: tid,
        epoch,
        partitions,
    })
}

struct FourPartCluster {
    tid: TableId,
    cli: PooledTableClient,
    agents: [Arc<FanoutAgent>; 4],
    probe: Arc<ConcurrencyProbe>,
    epoch: Arc<AtomicU64>,
    refreshes: Arc<AtomicUsize>,
    servers: Vec<ServerHandle>,
}

struct PartitionSpec<'a> {
    pks: &'a [&'a str],
    unp_get: &'a [&'a str],
    unp_write: &'a [&'a str],
    vector_hits: Vec<VectorSearchHit>,
    hybrid_hits: Vec<HybridScoredItem>,
    probed_lists: usize,
}

impl FourPartCluster {
    fn start(tid: TableId) -> Result<Self> {
        let probe = Arc::new(ConcurrencyProbe::new(4));
        let epoch = Arc::new(AtomicU64::new(1));
        let specs = [
            PartitionSpec {
                pks: &["a1", "a2"],
                unp_get: &["a_unp"],
                unp_write: &["a_wunp"],
                vector_hits: vec![vec_hit("a1", 0.70), vec_hit("dup", 0.50)],
                hybrid_hits: vec![hyb_hit("a1", 0.70)],
                probed_lists: 3,
            },
            PartitionSpec {
                pks: &["g1", "g2"],
                unp_get: &["g_unp"],
                unp_write: &["g_wunp"],
                vector_hits: vec![vec_hit("g1", 0.95), vec_hit("dup", 0.85)],
                hybrid_hits: vec![hyb_hit("g1", 0.95)],
                probed_lists: 5,
            },
            PartitionSpec {
                pks: &["n1", "n2"],
                unp_get: &["n_unp"],
                unp_write: &["n_wunp"],
                vector_hits: vec![vec_hit("n1", 0.85)],
                hybrid_hits: vec![hyb_hit("n1", 0.85)],
                probed_lists: 7,
            },
            PartitionSpec {
                pks: &["z1", "z2"],
                unp_get: &["z_unp"],
                unp_write: &["z_wunp"],
                vector_hits: vec![vec_hit("z1", 0.60)],
                hybrid_hits: vec![hyb_hit("z1", 0.60)],
                probed_lists: 11,
            },
        ];

        let mut agents_vec = Vec::with_capacity(4);
        let mut servers = Vec::with_capacity(4);
        let mut endpoints = Vec::with_capacity(4);
        let mut groups = Vec::with_capacity(4);

        let pair = crate::tests::mtls_pair(
            "fanout-test",
            pki::PeerRole::Agent,
            pki::PeerRole::GatewayTable,
        )?;
        for (idx, spec) in specs.into_iter().enumerate() {
            let mut rows = BTreeMap::new();
            for &pk in spec.pks {
                rows.insert(pk.to_owned(), s_item(pk));
            }
            let multivec_hits = spec
                .vector_hits
                .iter()
                .filter(|h| h.key.pk != KeyScalar::String("dup".into()))
                .cloned()
                .collect();
            let agent = Arc::new(FanoutAgent {
                rows: Mutex::new(rows),
                unp_get: spec.unp_get.iter().map(|s| (*s).to_owned()).collect(),
                unp_write: spec.unp_write.iter().map(|s| (*s).to_owned()).collect(),
                vector_hits: spec.vector_hits,
                hybrid_hits: spec.hybrid_hits,
                multivec_hits,
                probed_lists: spec.probed_lists,
                probe: Arc::clone(&probe),
                fail_moved_epoch: AtomicU64::new(0),
                current_epoch: Arc::clone(&epoch),
                batch_get_calls: AtomicUsize::new(0),
                batch_write_calls: AtomicUsize::new(0),
                vector_calls: AtomicUsize::new(0),
                hybrid_calls: AtomicUsize::new(0),
                multivec_calls: AtomicUsize::new(0),
            });
            let srv = crate::start_multiplex_tls(
                ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                MultiplexServices::default().with_table(
                    TableServices::from_ports(agent.clone(), agent.clone(), agent.clone())
                        .with_directory(agent.clone()),
                ),
                &pair.srv_cert,
                &pair.srv_key,
                &pair.ca_pem,
            )?;
            let rep = ReplicaId([(idx + 11) as u8; 16]);
            endpoints.push(AgentEndpoint {
                node_id: format!("fanout-agent-{idx}"),
                replica_id: Some(rep),
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv.address().port())),
                is_primary: idx == 0,
                ready: true,
            });
            groups.push(ReplicaGroupRecord {
                group_id: ReplicaGroupId([(idx + 1) as u8; 16]),
                leader_replica: rep,
                term: AuthorityTerm(1),
                members: vec![rep],
                erasure: None,
                last_promotion_ms: 1,
                sub_quorum_fail_closed: false,
            });
            agents_vec.push(agent);
            servers.push(srv);
        }

        let pool = AgentPool::new(
            endpoints.clone(),
            AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
        )?;
        pool.replace_topology(1, endpoints, &groups)?;

        let refreshes = Arc::new(AtomicUsize::new(0));
        let rf = Arc::clone(&refreshes);
        let ep = Arc::clone(&epoch);
        let cli = pool
            .pooled_table()
            .with_cache_capacity(4)
            .with_directory_fetcher(Arc::new(move |t| {
                rf.fetch_add(1, Ordering::AcqRel);
                let next_ep = ep.fetch_add(1, Ordering::AcqRel) + 1;
                four_partition_dir(t, next_ep)
            }));
        cli.put_cached_directory(four_partition_dir(tid, 1)?)?;

        let agents: [Arc<FanoutAgent>; 4] = agents_vec
            .try_into()
            .unwrap_or_else(|_| panic!("expected 4 agents"));
        Ok(Self {
            tid,
            cli,
            agents,
            probe,
            epoch,
            refreshes,
            servers,
        })
    }

    fn shutdown(self) -> Result<()> {
        for srv in self.servers {
            srv.shutdown()?;
        }
        Ok(())
    }
}

fn sample_vector_req(tid: TableId, top_k: usize) -> VectorQueryReq {
    VectorQueryReq {
        table_id: tid,
        index_name: "emb_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0],
        top_k,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    }
}

fn sample_hybrid_req(tid: TableId, top_k: usize) -> HybridQueryReq {
    HybridQueryReq {
        table_id: tid,
        dense_index: Some("emb_idx".into()),
        dense_vector: Some(vec![1.0, 0.0]),
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.7,
            sparse_weight: 0.3,
        },
        payload_filter: None,
        top_k,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    }
}

fn sample_multivec_req(tid: TableId, top_k: usize) -> MultiVectorQueryReq {
    MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0]],
        payload_filter: None,
        top_k,
        consistent_read: false,
        include_item: true,
        explain: false,
    }
}

#[test]
fn four_partition_parallel_fanout_executes_concurrently_and_merges_deterministically() -> Result<()>
{
    let cluster = FourPartCluster::start(TableId(88))?;
    let tid = cluster.tid;

    // 1. vector_query: 4 partitions execute concurrently, deduplicate max-score hit, and sum probed_lists.
    cluster.probe.reset(true);
    let vq = cluster.cli.vector_query(&sample_vector_req(tid, 4))?;
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    let vq_keys: Vec<TableKey> = vq.hits.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&vq_keys), vec!["g1", "dup", "n1", "a1"]);
    assert!((vq.hits[1].score - 0.85).abs() < 1e-6);
    assert_eq!(vq.probed_lists, 3 + 5 + 7 + 11);

    // 2. hybrid_query: 4 partitions execute concurrently and merge top-K deterministically.
    cluster.probe.reset(true);
    let hq = cluster.cli.hybrid_query(&sample_hybrid_req(tid, 3))?;
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    let hq_keys: Vec<TableKey> = hq.items.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&hq_keys), vec!["g1", "n1", "a1"]);

    // 3. multi_vector_query: 4 partitions execute concurrently and merge top-K deterministically.
    cluster.probe.reset(true);
    let mv = cluster
        .cli
        .multi_vector_query(&sample_multivec_req(tid, 3))?;
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    let mv_keys: Vec<TableKey> = mv.items.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&mv_keys), vec!["g1", "n1", "a1"]);

    // 4. batch_get: scrambled keys across all 4 partitions execute concurrently and merge in request order.
    cluster.probe.reset(true);
    let bg = cluster.cli.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: ["z1", "a1", "n1", "g1", "z_unp", "a_unp", "g_unp", "n_unp"]
                .into_iter()
                .map(s_key)
                .collect(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    assert_eq!(
        item_pk_strings(&bg.tables[0].items),
        vec!["z1", "a1", "n1", "g1"]
    );
    assert_eq!(
        pk_strings(&bg.tables[0].unprocessed_keys),
        vec!["z_unp", "a_unp", "g_unp", "n_unp"]
    );

    // 5. batch_write: puts + deletes + unprocessed across all 4 partitions execute concurrently.
    cluster.probe.reset(true);
    let bw = cluster.cli.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid,
            ops: vec![
                BatchWriteOp::Put(s_item("z_new")),
                BatchWriteOp::Delete(s_key("a_wunp")),
                BatchWriteOp::Put(s_item("n_new")),
                BatchWriteOp::Delete(s_key("g_wunp")),
                BatchWriteOp::Put(s_item("a_new")),
                BatchWriteOp::Delete(s_key("z_wunp")),
                BatchWriteOp::Put(s_item("g_new")),
                BatchWriteOp::Delete(s_key("n_wunp")),
            ],
        }],
    })?;
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    assert!(cluster.agents[0].rows.lock().contains_key("a_new"));
    assert!(cluster.agents[1].rows.lock().contains_key("g_new"));
    assert!(cluster.agents[2].rows.lock().contains_key("n_new"));
    assert!(cluster.agents[3].rows.lock().contains_key("z_new"));
    assert_eq!(bw.unprocessed.len(), 1);
    let unp_write_keys: Vec<TableKey> = bw.unprocessed[0]
        .ops
        .iter()
        .map(|op| match op {
            BatchWriteOp::Delete(k) => k.clone(),
            BatchWriteOp::Put(_) => panic!("expected Delete unprocessed op"),
        })
        .collect();
    assert_eq!(
        pk_strings(&unp_write_keys),
        vec!["a_wunp", "g_wunp", "n_wunp", "z_wunp"]
    );

    // 6. Single-partition batch subset runs inline (only partition 1 invoked).
    cluster.probe.reset(false);
    let prev_p2_gets = cluster.agents[1].batch_get_calls.load(Ordering::Acquire);
    let single_bg = cluster.cli.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: vec![s_key("a1"), s_key("a2")],
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(
        item_pk_strings(&single_bg.tables[0].items),
        vec!["a1", "a2"]
    );
    assert_eq!(
        cluster.agents[1].batch_get_calls.load(Ordering::Acquire),
        prev_p2_gets
    );

    cluster.shutdown()
}

#[test]
fn four_partition_fanout_preserves_stale_directory_retry_semantics() -> Result<()> {
    let cluster = FourPartCluster::start(TableId(89))?;
    let tid = cluster.tid;

    // 1. vector_query: partition 2 returns stale-partition error -> directory refreshed once -> retried.
    cluster.probe.reset(false);
    cluster.agents[1]
        .fail_moved_epoch
        .store(cluster.epoch.load(Ordering::Acquire), Ordering::Release);
    let vq = cluster.cli.vector_query(&sample_vector_req(tid, 4))?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 1);
    assert_eq!(cluster.cli.cached_directory(tid).unwrap().epoch, 2);
    let vq_keys: Vec<TableKey> = vq.hits.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&vq_keys), vec!["g1", "dup", "n1", "a1"]);

    // 2. hybrid_query: partition 3 returns stale-partition error -> directory refreshed once -> retried.
    cluster.agents[2]
        .fail_moved_epoch
        .store(cluster.epoch.load(Ordering::Acquire), Ordering::Release);
    let hq = cluster.cli.hybrid_query(&sample_hybrid_req(tid, 3))?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 2);
    let hq_keys: Vec<TableKey> = hq.items.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&hq_keys), vec!["g1", "n1", "a1"]);

    // 3. multi_vector_query: partition 4 returns stale-partition error -> directory refreshed once -> retried.
    cluster.agents[3]
        .fail_moved_epoch
        .store(cluster.epoch.load(Ordering::Acquire), Ordering::Release);
    let mv = cluster
        .cli
        .multi_vector_query(&sample_multivec_req(tid, 3))?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 3);
    let mv_keys: Vec<TableKey> = mv.items.iter().map(|h| h.key.clone()).collect();
    assert_eq!(pk_strings(&mv_keys), vec!["g1", "n1", "a1"]);

    // 4. batch_get partial move: only partition 2 fails stale -> 1 refresh, only partition 2 retried!
    for a in &cluster.agents {
        a.batch_get_calls.store(0, Ordering::Release);
    }
    cluster.agents[1]
        .fail_moved_epoch
        .store(cluster.epoch.load(Ordering::Acquire), Ordering::Release);
    let bg = cluster.cli.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: ["z1", "n1", "g1", "a1", "g_unp", "z_unp"]
                .into_iter()
                .map(s_key)
                .collect(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 4);
    let bg_counts: Vec<usize> = cluster
        .agents
        .iter()
        .map(|a| a.batch_get_calls.load(Ordering::Acquire))
        .collect();
    // Partition 2 also receives the isolated head-credit retry for g_unp.
    assert_eq!(bg_counts, vec![1, 3, 1, 1]);
    assert_eq!(
        item_pk_strings(&bg.tables[0].items),
        vec!["z1", "n1", "g1", "a1"]
    );
    assert_eq!(
        pk_strings(&bg.tables[0].unprocessed_keys),
        vec!["g_unp", "z_unp"]
    );

    // 5. batch_write partial move: only partition 3 fails stale -> 1 refresh, already-succeeded partitions NOT re-run!
    for a in &cluster.agents {
        a.batch_write_calls.store(0, Ordering::Release);
    }
    cluster.agents[2]
        .fail_moved_epoch
        .store(cluster.epoch.load(Ordering::Acquire), Ordering::Release);
    let bw = cluster.cli.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid,
            ops: vec![
                BatchWriteOp::Put(s_item("a_retry")),
                BatchWriteOp::Put(s_item("g_retry")),
                BatchWriteOp::Put(s_item("n_retry")),
                BatchWriteOp::Put(s_item("z_retry")),
                BatchWriteOp::Delete(s_key("n_wunp")),
            ],
        }],
    })?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 5);
    let bw_counts: Vec<usize> = cluster
        .agents
        .iter()
        .map(|a| a.batch_write_calls.load(Ordering::Acquire))
        .collect();
    assert_eq!(bw_counts, vec![1, 1, 2, 1]);
    assert!(cluster.agents[0].rows.lock().contains_key("a_retry"));
    assert!(cluster.agents[1].rows.lock().contains_key("g_retry"));
    assert!(cluster.agents[2].rows.lock().contains_key("n_retry"));
    assert!(cluster.agents[3].rows.lock().contains_key("z_retry"));
    assert_eq!(bw.unprocessed.len(), 1);
    assert_eq!(bw.unprocessed[0].ops.len(), 1);

    // 6. batch_get all-moved: all 4 fail stale -> 1 refresh -> full parallel retry executes concurrently!
    let cur_ep = cluster.epoch.load(Ordering::Acquire);
    for a in &cluster.agents {
        a.fail_moved_epoch.store(cur_ep, Ordering::Release);
    }
    cluster.probe.reset(true);
    let bg_all = cluster.cli.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: ["z1", "n1", "g1", "a1"].into_iter().map(s_key).collect(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(cluster.refreshes.load(Ordering::Acquire), 6);
    assert_eq!(cluster.probe.timed_out.load(Ordering::Acquire), 0);
    assert_eq!(cluster.probe.max_in_flight.load(Ordering::Acquire), 4);
    assert_eq!(
        item_pk_strings(&bg_all.tables[0].items),
        vec!["z1", "n1", "g1", "a1"]
    );

    cluster.shutdown()
}

#[test]
fn directory_lookup_failure_fails_closed_without_misrouting_to_primary() -> Result<()> {
    use contracts::table::{KeyCondition, ScanReq, TableScanPort};

    let tid = TableId(99);
    let cluster = FourPartCluster::start(tid)?;
    let failing_cli = cluster.cli.clone().with_directory_fetcher(Arc::new(|_| {
        Err(Error::ResourceExhausted(
            "controller directory unavailable".into(),
        ))
    }));
    failing_cli.invalidate_directory(tid);

    let err_scan = failing_cli
        .scan(&ScanReq {
            table_id: tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            limit: 10,
            segment: 0,
            total_segments: 1,
            exclusive_start_key: None,
        })
        .unwrap_err();
    assert!(matches!(err_scan, Error::ResourceExhausted(_)));

    let err_query = failing_cli
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("a1".into()))]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })
        .unwrap_err();
    assert!(matches!(err_query, Error::ResourceExhausted(_)));

    let err_bg = failing_cli
        .batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![s_key("a1")],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        })
        .unwrap_err();
    assert!(matches!(err_bg, Error::ResourceExhausted(_)));

    let err_bw = failing_cli
        .batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(s_item("a1"))],
            }],
        })
        .unwrap_err();
    assert!(matches!(err_bw, Error::ResourceExhausted(_)));

    let err_vec = failing_cli
        .vector_query(&sample_vector_req(tid, 4))
        .unwrap_err();
    assert!(matches!(err_vec, Error::ResourceExhausted(_)));

    let err_hyb = failing_cli
        .hybrid_query(&HybridQueryReq {
            table_id: tid,
            dense_index: Some("v_idx".into()),
            dense_vector: Some(vec![1.0, 0.0]),
            sparse_index: Some("s_idx".into()),
            sparse_vector: None,
            text_query: Some("hello".into()),
            payload_filter: None,
            fusion: FusionStrategy::WeightedLinear {
                dense_weight: 0.5,
                sparse_weight: 0.5,
            },
            top_k: 4,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: false,
            explain: false,
        })
        .unwrap_err();
    assert!(matches!(err_hyb, Error::ResourceExhausted(_)));

    let err_mv = failing_cli
        .multi_vector_query(&MultiVectorQueryReq {
            table_id: tid,
            index_name: "mv_idx".into(),
            query_vectors: vec![vec![1.0, 0.0]],
            payload_filter: None,
            top_k: 4,
            consistent_read: false,
            include_item: false,
            explain: false,
        })
        .unwrap_err();
    assert!(matches!(err_mv, Error::ResourceExhausted(_)));

    // Zero fallback calls ever reached primary (agents[0]) or secondary (agents[1]).
    for a in &cluster.agents {
        assert_eq!(a.batch_get_calls.load(Ordering::Acquire), 0);
        assert_eq!(a.batch_write_calls.load(Ordering::Acquire), 0);
        assert_eq!(a.vector_calls.load(Ordering::Acquire), 0);
        assert_eq!(a.hybrid_calls.load(Ordering::Acquire), 0);
        assert_eq!(a.multivec_calls.load(Ordering::Acquire), 0);
    }

    cluster.shutdown()
}
