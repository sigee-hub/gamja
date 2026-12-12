use super::*;
use crate::{AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
        DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, KeyAttribute,
        KeyScalar, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp, PartitionRange,
        PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput,
        PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, ScanReq, ScanResp,
        StreamConsumerPort, TableKey, TableMetricsSnapshot, TableName, TablePort, TableScanPort,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp, VectorSearchPort,
    },
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

fn sample_dir(tid: u64, epoch: u64) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(tid),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: TableId(tid),
            start_key: vec![],
            end_key: None,
            group_id: ReplicaGroupId([1; 16]),
            epoch,
        }],
    }
}

fn sample_schema(tid: u64) -> TableSchema {
    TableSchema {
        id: TableId(tid),
        name: format!("tbl_{tid}"),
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
    }
}

struct MockPort {
    epoch: AtomicU64,
    schema_calls: AtomicUsize,
}
impl TablePort for MockPort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        if self.epoch.load(Ordering::Acquire) == 1 {
            return Err(contracts::table::partition_out_of_split_range(
                req.table_id,
                1,
            ));
        }
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp {
            item: Some(BTreeMap::from([(
                "pk".into(),
                AttributeValue::S("k1".into()),
            )])),
        })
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
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::NotFound)
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::NotFound)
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
impl VectorSearchPort for MockPort {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::NotFound)
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::NotFound)
    }
}
impl StreamConsumerPort for MockPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}
impl PartitionDirectoryPort for MockPort {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        self.schema_calls.fetch_add(1, Ordering::Relaxed);
        Ok(sample_schema(tid.0))
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let mut s = sample_schema(1);
        s.name = name.as_str().into();
        Ok(s)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(sample_dir(tid.0, self.epoch.load(Ordering::Acquire)))
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}

#[test]
fn bounded_lru_and_pooled_table_cache_eviction_and_epoch_mismatch_retry() -> Result<()> {
    let mut lru = model::cache::ClockCache::new(3);
    for (id, v) in [(1, 10), (2, 20), (3, 30)] {
        lru.insert(TableId(id), v);
    }
    assert_eq!(lru.get(&TableId(1)), Some(&10));
    lru.insert(TableId(4), 40);
    assert!(lru.get(&TableId(2)).is_none());
    assert_eq!(
        (
            lru.get(&TableId(1)).copied(),
            lru.get(&TableId(3)).copied(),
            lru.get(&TableId(4)).copied(),
        ),
        (Some(10), Some(30), Some(40))
    );
    assert_eq!(lru.remove(&TableId(3)), Some(30));
    assert_eq!(lru.len(), 2);

    let port = Arc::new(MockPort {
        epoch: AtomicU64::new(1),
        schema_calls: AtomicUsize::new(0),
    });
    let pair = crate::tests::mtls_pair(
        "table-pooled-1",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayTable,
    )?;
    let srv = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            srv.address().port(),
        ))),
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    let (fetches, epoch) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicU64::new(1)));
    let (fc, ec, pc) = (fetches.clone(), epoch.clone(), port.clone());
    let cli = pool
        .pooled_table()
        .with_cache_capacity(2)
        .with_directory_fetcher(Arc::new(move |tid| {
            fc.fetch_add(1, Ordering::Relaxed);
            let e = ec.load(Ordering::Acquire);
            pc.epoch.store(e, Ordering::Release);
            Ok(sample_dir(tid.0, e))
        }));
    assert_eq!(cli.cache_capacity(), 2);

    let pk = KeyScalar::String("k1".into()).encode_order_key()?;
    assert_eq!(cli.route_key(TableId(10), &pk)?.epoch, 1);
    for _ in 0..8 {
        assert_eq!(cli.route_key(TableId(10), &pk)?.epoch, 1);
        cli.get_item(&GetItemReq {
            table_id: TableId(10),
            key: TableKey {
                pk: KeyScalar::String("k1".into()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
    }
    assert_eq!(
        (fetches.load(Ordering::Relaxed), cli.directory_cache_len()),
        (1, 1)
    );

    cli.route_key(TableId(20), &pk)?;
    cli.route_key(TableId(10), &pk)?;
    cli.route_key(TableId(30), &pk)?;
    assert_eq!(
        (cli.directory_cache_len(), fetches.load(Ordering::Relaxed)),
        (2, 3)
    );
    assert!(
        cli.cached_directory(TableId(20)).is_none()
            && cli.cached_directory(TableId(10)).is_some()
            && cli.cached_directory(TableId(30)).is_some()
    );

    epoch.store(2, Ordering::Release);
    port.epoch.store(1, Ordering::Release);
    cli.put_item(&PutItemReq {
        table_id: TableId(10),
        item: BTreeMap::from([("pk".into(), AttributeValue::S("k1".into()))]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(
        (
            fetches.load(Ordering::Relaxed),
            cli.cached_directory(TableId(10)).unwrap().epoch,
            cli.cached_directory(TableId(30)).unwrap().epoch
        ),
        (4, 2, 1)
    );
    assert_eq!(
        (
            cli.schema_cache_len(),
            port.schema_calls.load(Ordering::Relaxed)
        ),
        (1, 1)
    );
    srv.shutdown()
}

struct PartitionAgent {
    rows: parking_lot::Mutex<BTreeMap<String, Item>>,
    unp_get: Vec<String>,
    unp_write: Vec<String>,
    hybrid_hits: Vec<contracts::table::HybridScoredItem>,
    multivec_hits: Vec<contracts::table::ScoredTableItem>,
    commits: AtomicUsize,
    aborts: AtomicUsize,
    scans: AtomicUsize,
    queries: AtomicUsize,
    batch_gets: AtomicUsize,
    batch_writes: AtomicUsize,
    batch_get_keys: parking_lot::Mutex<Vec<String>>,
    batch_write_pks: parking_lot::Mutex<Vec<String>>,
    hybrid_calls: AtomicUsize,
    multivec_calls: AtomicUsize,
}

impl PartitionAgent {
    fn new(
        pks: &[&str],
        unp_get: &[&str],
        unp_write: &[&str],
        hybrid_hits: Vec<contracts::table::HybridScoredItem>,
        multivec_hits: Vec<contracts::table::ScoredTableItem>,
    ) -> Self {
        let mut rows = BTreeMap::new();
        for &pk in pks {
            rows.insert(
                pk.to_owned(),
                BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]),
            );
        }
        Self {
            rows: parking_lot::Mutex::new(rows),
            unp_get: unp_get.iter().map(|s| (*s).to_owned()).collect(),
            unp_write: unp_write.iter().map(|s| (*s).to_owned()).collect(),
            hybrid_hits,
            multivec_hits,
            commits: AtomicUsize::new(0),
            aborts: AtomicUsize::new(0),
            scans: AtomicUsize::new(0),
            queries: AtomicUsize::new(0),
            batch_gets: AtomicUsize::new(0),
            batch_writes: AtomicUsize::new(0),
            batch_get_keys: parking_lot::Mutex::new(Vec::new()),
            batch_write_pks: parking_lot::Mutex::new(Vec::new()),
            hybrid_calls: AtomicUsize::new(0),
            multivec_calls: AtomicUsize::new(0),
        }
    }
}

impl TablePort for PartitionAgent {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        if let Some(AttributeValue::S(pk)) = req.item.get("pk") {
            self.rows.lock().insert(pk.clone(), req.item.clone());
        }
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let pk = match &req.key.pk {
            KeyScalar::String(s) => s.as_str(),
            _ => return Ok(GetItemResp { item: None }),
        };
        Ok(GetItemResp {
            item: self.rows.lock().get(pk).cloned(),
        })
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::NotFound)
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::NotFound)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        let guard = self.rows.lock();
        let wanted_pk = req.key_condition.expr_attr_values.values().find_map(|v| {
            if let AttributeValue::S(s) = v {
                Some(s.as_str())
            } else {
                None
            }
        });
        let matched: Vec<Item> = if req.index_name.is_some() {
            guard.values().cloned().collect()
        } else if let Some(pk) = wanted_pk {
            guard.get(pk).cloned().into_iter().collect()
        } else {
            guard.values().cloned().collect()
        };
        let take = matched.len().min(req.limit);
        let last_evaluated_key = (take < matched.len() && take > 0).then(|| {
            let pk = match &matched[take - 1]["pk"] {
                AttributeValue::S(s) => s.clone(),
                _ => String::new(),
            };
            TableKey {
                pk: KeyScalar::String(pk),
                sk: None,
            }
        });
        Ok(QueryResp {
            items: matched[..take].to_vec(),
            last_evaluated_key,
            scanned_count: take,
        })
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_gets.fetch_add(1, Ordering::Relaxed);
        let guard = self.rows.lock();
        let mut seen = self.batch_get_keys.lock();
        let mut tables = Vec::new();
        for entry in &req.tables {
            let mut items = Vec::new();
            let mut unprocessed_keys = Vec::new();
            for key in &entry.keys {
                if let KeyScalar::String(pk) = &key.pk {
                    seen.push(pk.clone());
                    if self.unp_get.contains(pk) {
                        unprocessed_keys.push(key.clone());
                    } else if let Some(it) = guard.get(pk) {
                        items.push(it.clone());
                    }
                }
            }
            tables.push(contracts::table::BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys,
            });
        }
        Ok(BatchGetResp { tables })
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_writes.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.rows.lock();
        let mut seen = self.batch_write_pks.lock();
        let mut unprocessed = Vec::new();
        for entry in &req.tables {
            let mut uops = Vec::new();
            for op in &entry.ops {
                let pk = match op {
                    contracts::table::BatchWriteOp::Put(it) => match it.get("pk") {
                        Some(AttributeValue::S(s)) => s.clone(),
                        _ => String::new(),
                    },
                    contracts::table::BatchWriteOp::Delete(k) => match &k.pk {
                        KeyScalar::String(s) => s.clone(),
                        _ => String::new(),
                    },
                };
                seen.push(pk.clone());
                if self.unp_write.contains(&pk) {
                    uops.push(op.clone());
                } else if let contracts::table::BatchWriteOp::Put(it) = op {
                    guard.insert(pk, it.clone());
                } else {
                    guard.remove(&pk);
                }
            }
            if !uops.is_empty() {
                unprocessed.push(contracts::table::BatchWriteTableOps {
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
        Ok(PrepareTransactResp { prepared: true })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        self.aborts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::NotFound)
    }
}

impl TableScanPort for PartitionAgent {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.scans.fetch_add(1, Ordering::Relaxed);
        let start_pk = req.exclusive_start_key.as_ref().and_then(|k| match &k.pk {
            KeyScalar::String(s) => Some(s.as_str()),
            _ => None,
        });
        let guard = self.rows.lock();
        let matched: Vec<(&String, &Item)> = guard
            .iter()
            .filter(|(pk, _)| start_pk.is_none_or(|s| pk.as_str() > s))
            .collect();
        let take = matched.len().min(req.limit);
        let last_evaluated_key = (take < matched.len() && take > 0).then(|| TableKey {
            pk: KeyScalar::String(matched[take - 1].0.clone()),
            sk: None,
        });
        Ok(ScanResp {
            items: matched[..take]
                .iter()
                .map(|(_, it)| (*it).clone())
                .collect(),
            last_evaluated_key,
            scanned_count: take,
        })
    }
}

impl VectorSearchPort for PartitionAgent {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: self.multivec_hits.clone(),
            probed_lists: 2,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.hybrid_calls.fetch_add(1, Ordering::Relaxed);
        Ok(HybridQueryResp {
            items: self.hybrid_hits.clone(),
            plan: None,
        })
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.multivec_calls.fetch_add(1, Ordering::Relaxed);
        Ok(MultiVectorQueryResp {
            items: self.multivec_hits.clone(),
            plan: None,
        })
    }
}

impl StreamConsumerPort for PartitionAgent {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}

impl PartitionDirectoryPort for PartitionAgent {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        let mut s = sample_schema(tid.0);
        s.gsis.push(contracts::table::GlobalSecondaryIndex {
            name: "gsi_status".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "status".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: contracts::table::Projection::All,
        });
        Ok(s)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let mut s = self.get_table_schema(TableId(77))?;
        s.name = name.as_str().into();
        Ok(s)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(sample_dir(tid.0, 1))
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}

fn hybrid_hit(pk: &str, score: f32) -> contracts::table::HybridScoredItem {
    contracts::table::HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )])),
        score,
        dense_rank: None,
        sparse_rank: None,
    }
}

fn scored_hit(pk: &str, score: f32) -> contracts::table::ScoredTableItem {
    contracts::table::ScoredTableItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )])),
        score,
    }
}

fn item_pks(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|it| match &it["pk"] {
            AttributeValue::S(s) => s.clone(),
            _ => panic!("expected S pk"),
        })
        .collect()
}

#[test]
fn pooled_table_client_routes_all_ops_across_split_partitions() -> Result<()> {
    use contracts::{
        controller::ReplicaGroupRecord,
        replication::{AuthorityTerm, ReplicaId},
        table::{
            BatchGetTableKeys, BatchWriteOp, BatchWriteTableOps, FusionStrategy, KeyCondition,
            TransactId, TransactWriteAction,
        },
    };

    let group1 = ReplicaGroupId([1; 16]);
    let group2 = ReplicaGroupId([2; 16]);
    let rep1 = ReplicaId([11; 16]);
    let rep2 = ReplicaId([22; 16]);
    let tid = TableId(77);
    let split_key = KeyScalar::String("m".into()).encode_order_key()?;

    let agent_a = Arc::new(PartitionAgent::new(
        &["alpha", "beta"],
        &["beta_unp"],
        &[],
        vec![hybrid_hit("alpha", 0.7), hybrid_hit("beta", 0.4)],
        vec![scored_hit("alpha", 0.7), scored_hit("beta", 0.4)],
    ));
    let agent_b = Arc::new(PartitionAgent::new(
        &["mango", "zeta"],
        &["zeta_unp"],
        &["zeta_unp"],
        vec![hybrid_hit("zeta", 0.95), hybrid_hit("mango", 0.7)],
        vec![scored_hit("zeta", 0.95), scored_hit("mango", 0.7)],
    ));

    let pair = crate::tests::mtls_pair(
        "table-pooled-2",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayTable,
    )?;
    let srv_a = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(agent_a.clone(), agent_a.clone(), agent_a.clone())
                .with_scan(agent_a.clone())
                .with_directory(agent_a.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let srv_b = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(agent_b.clone(), agent_b.clone(), agent_b.clone())
                .with_scan(agent_b.clone())
                .with_directory(agent_b.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;

    let ep_a = AgentEndpoint {
        node_id: "agent-a".into(),
        replica_id: Some(rep1),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv_a.address().port())),
        is_primary: true,
        ready: true,
    };
    let ep_b = AgentEndpoint {
        node_id: "agent-b".into(),
        replica_id: Some(rep2),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv_b.address().port())),
        is_primary: false,
        ready: true,
    };
    let groups = vec![
        ReplicaGroupRecord {
            group_id: group1,
            leader_replica: rep1,
            term: AuthorityTerm(1),
            members: vec![rep1],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
        ReplicaGroupRecord {
            group_id: group2,
            leader_replica: rep2,
            term: AuthorityTerm(1),
            members: vec![rep2],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
    ];
    let pool = AgentPool::new(
        vec![ep_a.clone(), ep_b.clone()],
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    pool.replace_topology(1, vec![ep_a, ep_b], &groups)?;

    let split_dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split_key.clone()),
                group_id: group1,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split_key,
                end_key: None,
                group_id: group2,
                epoch: 1,
            },
        ],
    };
    let dir_for_fetcher = split_dir.clone();
    let cli = pool
        .pooled_table()
        .with_cache_capacity(2)
        .with_directory_fetcher(Arc::new(move |_| Ok(dir_for_fetcher.clone())));
    cli.put_cached_directory(split_dir)?;

    // 1. commit_transact & abort_transact route to PartitionId(2) on Agent B (never primary A).
    cli.prepare_transact_item(&PrepareTransactReq {
        tx_id: TransactId([9; 16]),
        partition_id: PartitionId(2),
        action: TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("zeta".into()),
                sk: None,
            },
            condition: None,
        },
    })?;
    // Evict directory to verify table_id-addressed commit/abort refreshes and routes deterministically.
    cli.invalidate_directory(tid);
    cli.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: TransactId([9; 16]),
        partition_id: PartitionId(2),
    })?;
    cli.abort_transact(&AbortTransactReq {
        table_id: tid,
        tx_id: TransactId([10; 16]),
        partition_id: PartitionId(2),
    })?;
    assert_eq!(
        (
            agent_a.commits.load(Ordering::Relaxed),
            agent_b.commits.load(Ordering::Relaxed),
            agent_a.aborts.load(Ordering::Relaxed),
            agent_b.aborts.load(Ordering::Relaxed),
        ),
        (0, 1, 0, 1)
    );

    // 2. scan traverses both partitions, respects limit & exclusive_start_key boundary resume.
    let full = cli.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(
        item_pks(&full.items),
        vec!["alpha", "beta", "mango", "zeta"]
    );
    assert_eq!(full.scanned_count, 4);
    assert!(full.last_evaluated_key.is_none());

    let page1 = cli.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 2,
        exclusive_start_key: None,
    })?;
    assert_eq!(item_pks(&page1.items), vec!["alpha", "beta"]);
    assert_eq!(
        page1.last_evaluated_key,
        Some(TableKey {
            pk: KeyScalar::String("beta".into()),
            sk: None,
        })
    );
    let page2 = cli.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: page1.last_evaluated_key,
    })?;
    assert_eq!(item_pks(&page2.items), vec!["mango", "zeta"]);
    assert!(page2.last_evaluated_key.is_none());

    let prev_a_scans = agent_a.scans.load(Ordering::Relaxed);
    let resume_p2 = cli.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: Some(TableKey {
            pk: KeyScalar::String("mango".into()),
            sk: None,
        }),
    })?;
    assert_eq!(item_pks(&resume_p2.items), vec!["zeta"]);
    assert_eq!(agent_a.scans.load(Ordering::Relaxed), prev_a_scans);

    // 3. query extracts PK equality to route directly to Agent B, and fans out on GSI queries.
    let q_p2 = cli.query(&QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("zeta".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(item_pks(&q_p2.items), vec!["zeta"]);
    assert_eq!(
        (
            agent_a.queries.load(Ordering::Relaxed),
            agent_b.queries.load(Ordering::Relaxed),
        ),
        (0, 1)
    );

    // Hash-partitioned O(1) GSI query routes ONLY to the single partition owning hash(gsi_pk).
    let find_gsi_key_for_bucket = |target_bucket: usize| -> String {
        for i in 0..256 {
            let candidate = format!("status-{i}");
            let ord = KeyScalar::String(candidate.clone())
                .encode_order_key()
                .unwrap();
            if contracts::table::gsi_partition_index("gsi_status", &ord, 2).unwrap()
                == target_bucket
            {
                return candidate;
            }
        }
        panic!("no GSI key hashed to bucket {target_bucket}");
    };
    let key_for_a = find_gsi_key_for_bucket(0);
    let key_for_b = find_gsi_key_for_bucket(1);

    let q_gsi_a = cli.query(&QueryReq {
        table_id: tid,
        index_name: Some("gsi_status".into()),
        key_condition: KeyCondition {
            expression: "status = :st".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":st".into(), AttributeValue::S(key_for_a))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(item_pks(&q_gsi_a.items), vec!["alpha", "beta"]);
    assert_eq!(
        (
            agent_a.queries.load(Ordering::Relaxed),
            agent_b.queries.load(Ordering::Relaxed),
        ),
        (1, 1)
    );

    let q_gsi_b = cli.query(&QueryReq {
        table_id: tid,
        index_name: Some("gsi_status".into()),
        key_condition: KeyCondition {
            expression: "status = :st".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":st".into(), AttributeValue::S(key_for_b))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(item_pks(&q_gsi_b.items), vec!["mango", "zeta"]);
    assert_eq!(
        (
            agent_a.queries.load(Ordering::Relaxed),
            agent_b.queries.load(Ordering::Relaxed),
        ),
        (1, 2)
    );

    // Parenthesized base-table PK equality across the 16->17 boundary and up to MAX_EXPR_DEPTH - 1
    // must still route directly to later shard Agent B without fanning out to Agent A.
    let mut expected_b_queries = 2usize;
    for parens in [16, 17, contracts::table::MAX_EXPR_DEPTH - 1] {
        let nested_expr = format!("{}#pk = :pk{}", "(".repeat(parens), ")".repeat(parens));
        let q_nested = cli.query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: nested_expr,
                expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":pk".into(),
                    AttributeValue::S("zeta".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })?;
        expected_b_queries += 1;
        assert_eq!(item_pks(&q_nested.items), vec!["zeta"]);
        assert_eq!(
            (
                agent_a.queries.load(Ordering::Relaxed),
                agent_b.queries.load(Ordering::Relaxed),
            ),
            (1, expected_b_queries),
            "paren depth {parens} must route single-shard to Agent B without hitting Agent A"
        );
    }

    // 4. batch_get groups keys by partition and merges items + unprocessed_keys.
    let bg = cli.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: ["alpha", "beta_unp", "mango", "zeta_unp"]
                .into_iter()
                .map(|s| TableKey {
                    pk: KeyScalar::String(s.into()),
                    sk: None,
                })
                .collect(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(bg.tables.len(), 1);
    assert_eq!(item_pks(&bg.tables[0].items), vec!["alpha"]);
    let unp_pks: Vec<String> = bg.tables[0]
        .unprocessed_keys
        .iter()
        .map(|k| match &k.pk {
            KeyScalar::String(s) => s.clone(),
            _ => panic!("expected S"),
        })
        .collect();
    assert_eq!(unp_pks, vec!["beta_unp", "mango", "zeta_unp"]);
    assert_eq!(
        *agent_a.batch_get_keys.lock(),
        vec![
            "alpha".to_owned(),
            "beta_unp".to_owned(),
            "beta_unp".to_owned()
        ]
    );
    assert_eq!(
        *agent_b.batch_get_keys.lock(),
        vec!["mango".to_owned(), "zeta_unp".to_owned()]
    );

    // 5. batch_write groups ops by partition and merges unprocessed writes.
    let bw = cli.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: tid,
            ops: vec![
                BatchWriteOp::Put(BTreeMap::from([(
                    "pk".into(),
                    AttributeValue::S("charlie".into()),
                )])),
                BatchWriteOp::Put(BTreeMap::from([(
                    "pk".into(),
                    AttributeValue::S("omega".into()),
                )])),
                BatchWriteOp::Delete(TableKey {
                    pk: KeyScalar::String("zeta_unp".into()),
                    sk: None,
                }),
            ],
        }],
    })?;
    assert_eq!(bw.unprocessed.len(), 1);
    assert_eq!(bw.unprocessed[0].ops.len(), 1);
    assert!(agent_a.rows.lock().contains_key("charlie"));
    assert!(agent_b.rows.lock().contains_key("omega"));
    assert_eq!(*agent_a.batch_write_pks.lock(), vec!["charlie".to_owned()]);
    assert_eq!(
        *agent_b.batch_write_pks.lock(),
        vec!["omega".to_owned(), "zeta_unp".to_owned()]
    );

    // 6. hybrid_query & multi_vector_query fan out across partitions and merge top-K via f32::total_cmp.
    let hq = cli.hybrid_query(&HybridQueryReq {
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
        top_k: 3,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    })?;
    let hq_pks: Vec<String> = hq
        .items
        .iter()
        .map(|h| match &h.key.pk {
            KeyScalar::String(s) => s.clone(),
            _ => panic!("expected S"),
        })
        .collect();
    assert_eq!(hq_pks, vec!["zeta", "alpha", "mango"]);
    assert_eq!(
        (
            agent_a.hybrid_calls.load(Ordering::Relaxed),
            agent_b.hybrid_calls.load(Ordering::Relaxed),
        ),
        (1, 1)
    );

    let mv = cli.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0]],
        payload_filter: None,
        top_k: 3,
        consistent_read: false,
        include_item: true,
        explain: false,
    })?;
    let mv_pks: Vec<String> = mv
        .items
        .iter()
        .map(|h| match &h.key.pk {
            KeyScalar::String(s) => s.clone(),
            _ => panic!("expected S"),
        })
        .collect();
    assert_eq!(mv_pks, vec!["zeta", "alpha", "mango"]);
    assert_eq!(
        (
            agent_a.multivec_calls.load(Ordering::Relaxed),
            agent_b.multivec_calls.load(Ordering::Relaxed),
        ),
        (1, 1)
    );

    srv_a.shutdown()?;
    srv_b.shutdown()
}

struct SchemaRpcMock {
    next_id: AtomicU64,
    by_id_calls: AtomicUsize,
    by_name_calls: AtomicUsize,
}

impl TablePort for SchemaRpcMock {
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
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::NotFound)
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::NotFound)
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

impl VectorSearchPort for SchemaRpcMock {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::NotFound)
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::NotFound)
    }
}

impl StreamConsumerPort for SchemaRpcMock {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}

impl PartitionDirectoryPort for SchemaRpcMock {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        self.by_id_calls.fetch_add(1, Ordering::AcqRel);
        let mut s = sample_schema(tid.0);
        s.name = "orders".into();
        Ok(s)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.by_name_calls.fetch_add(1, Ordering::AcqRel);
        let mut s = sample_schema(self.next_id.load(Ordering::Acquire));
        s.name = name.as_str().into();
        Ok(s)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(sample_dir(tid.0, 1))
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}

#[test]
fn pooled_table_client_caches_schema_by_name_zero_rpc_and_invalidates_both_maps() -> Result<()> {
    let port = Arc::new(SchemaRpcMock {
        next_id: AtomicU64::new(100),
        by_id_calls: AtomicUsize::new(0),
        by_name_calls: AtomicUsize::new(0),
    });
    let pair = crate::tests::mtls_pair(
        "table-pooled-3",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayTable,
    )?;
    let srv = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(srv.address()),
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    let cli = pool.pooled_table();
    let orders = TableName::parse("orders")?;

    // 1. First get_table_schema_by_name performs 1 RPC and populates BOTH maps.
    let s1 = cli.get_table_schema_by_name(&orders)?;
    assert_eq!(s1.id, TableId(100));
    assert_eq!(port.by_name_calls.load(Ordering::Acquire), 1);
    assert_eq!(port.by_id_calls.load(Ordering::Acquire), 0);
    assert_eq!(
        (cli.schema_cache_len(), cli.schema_name_cache_len()),
        (1, 1)
    );

    // 2. Subsequent get_table_schema_by_name and get_table_schema perform 0 extra RPCs.
    for _ in 0..5 {
        assert_eq!(cli.get_table_schema_by_name(&orders)?.id, TableId(100));
        assert_eq!(cli.get_table_schema(TableId(100))?.name, "orders");
    }
    assert_eq!(
        (
            port.by_name_calls.load(Ordering::Acquire),
            port.by_id_calls.load(Ordering::Acquire)
        ),
        (1, 0)
    );

    // 3. DDL invalidation by name clears BOTH TableName -> TableId and TableId -> TableSchema.
    cli.invalidate_schema_by_name("orders");
    assert_eq!(
        (cli.schema_cache_len(), cli.schema_name_cache_len()),
        (0, 0)
    );
    assert!(cli.cached_schema(TableId(100)).is_none());
    assert!(cli.cached_schema_by_name("orders").is_none());

    // 4. Re-created table with same name and new TableId resolves cleanly and caches with 0 extra RPCs.
    port.next_id.store(200, Ordering::Release);
    let s2 = cli.get_table_schema_by_name(&orders)?;
    assert_eq!(s2.id, TableId(200));
    assert_eq!(port.by_name_calls.load(Ordering::Acquire), 2);
    assert_eq!(cli.get_table_schema_by_name(&orders)?.id, TableId(200));
    assert_eq!(cli.get_table_schema(TableId(200))?.name, "orders");
    assert_eq!(
        (
            port.by_name_calls.load(Ordering::Acquire),
            port.by_id_calls.load(Ordering::Acquire)
        ),
        (2, 0)
    );

    // 5. invalidate_table clears both name and id maps cleanly.
    cli.invalidate_table(TableId(200));
    assert_eq!(
        (cli.schema_cache_len(), cli.schema_name_cache_len()),
        (0, 0)
    );
    assert!(cli.cached_schema(TableId(200)).is_none());
    assert!(cli.cached_schema_by_name("orders").is_none());

    srv.shutdown()
}

#[test]
fn pooled_table_client_evicts_broken_peer_connection_on_rpc_failure() -> Result<()> {
    let port = Arc::new(MockPort {
        epoch: AtomicU64::new(1),
        schema_calls: AtomicUsize::new(0),
    });
    let pair = crate::tests::mtls_pair(
        "table-pooled-4",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayTable,
    )?;
    let srv = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let addr = srv.address();
    let tid = TableId(7);
    let pool = AgentPool::direct(
        AgentEndpoint::direct(addr),
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    let cli = pool.pooled_table();
    cli.put_cached_schema(sample_schema(tid.0))?;
    cli.put_cached_directory(sample_dir(tid.0, 1))?;

    let req = GetItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("k1".into()),
            sk: None,
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    assert!(cli.get_item(&req)?.item.is_some());
    let first_conn = pool.table_client_at(addr)?;
    assert_eq!(pool.peer_connection_cache_len(), 1);

    // Shut down peer server; next RPC fails with a transport error and evicts cached peer conn.
    srv.shutdown()?;
    assert!(cli.get_item(&req).is_err());
    assert_eq!(pool.peer_connection_cache_len(), 0);
    let rebuilt_conn = pool.table_client_at(addr)?;
    assert!(!first_conn.shares_connection(&rebuilt_conn));
    Ok(())
}

#[test]
fn with_partition_moved_retry_respects_bound_and_never_retries_outcome_unknown() {
    let refreshes = AtomicUsize::new(0);
    let attempts = AtomicUsize::new(0);
    let res = PooledTableClient::with_partition_moved_retry(
        2,
        0usize,
        || {
            let n = refreshes.fetch_add(1, Ordering::AcqRel) + 1;
            Ok(n)
        },
        |&state, attempt| {
            attempts.fetch_add(1, Ordering::AcqRel);
            if attempt < 2 {
                Err(contracts::table::partition_out_of_split_range(
                    TableId(1),
                    1,
                ))
            } else {
                Ok(state)
            }
        },
    )
    .expect("should succeed within retry bound");
    assert_eq!(res, 2);
    assert_eq!(refreshes.load(Ordering::Acquire), 2);
    assert_eq!(attempts.load(Ordering::Acquire), 3);

    // Exhausting retry bound returns PartitionMoved after exactly `max_retries` refreshes.
    let bounded_refreshes = AtomicUsize::new(0);
    let bounded_attempts = AtomicUsize::new(0);
    let bounded_err = PooledTableClient::with_partition_moved_retry(
        1,
        (),
        || {
            bounded_refreshes.fetch_add(1, Ordering::AcqRel);
            Ok(())
        },
        |(), _| -> Result<()> {
            bounded_attempts.fetch_add(1, Ordering::AcqRel);
            Err(contracts::table::partition_out_of_split_range(
                TableId(1),
                2,
            ))
        },
    )
    .expect_err("persistent PartitionMoved must stop at retry bound");
    assert!(contracts::table::is_partition_moved_error(&bounded_err));
    assert_eq!(bounded_refreshes.load(Ordering::Acquire), 1);
    assert_eq!(bounded_attempts.load(Ordering::Acquire), 2);

    // OutcomeUnknown must NEVER trigger directory refresh or retry.
    let unk_refreshes = AtomicUsize::new(0);
    let unk_attempts = AtomicUsize::new(0);
    let unk_err = PooledTableClient::with_partition_moved_retry(
        3,
        (),
        || {
            unk_refreshes.fetch_add(1, Ordering::AcqRel);
            Ok(())
        },
        |(), _| -> Result<()> {
            unk_attempts.fetch_add(1, Ordering::AcqRel);
            Err(Error::outcome_unknown("ambiguous mutation outcome"))
        },
    )
    .expect_err("OutcomeUnknown must fail closed without retry");
    assert!(matches!(unk_err, Error::OutcomeUnknown(_)));
    assert_eq!(unk_refreshes.load(Ordering::Acquire), 0);
    assert_eq!(unk_attempts.load(Ordering::Acquire), 1);
}

#[test]
fn pooled_table_client_refreshes_topology_on_demand_for_unknown_group_id() -> Result<()> {
    use crate::{ControllerHandler, ControllerHttpResponse, start_controller_tls};
    use contracts::{
        agent::NodeState,
        controller::{AgentRecord, ReplicaGroupRecord},
        replication::{AuthorityTerm, ReplicaId, ReplicaRole},
    };

    let pair = crate::tests::mtls_pair(
        "pooled-ondemand-refresh",
        pki::PeerRole::Agent,
        pki::PeerRole::GatewayTable,
    )?;
    let tid = TableId(783);
    let schema = sample_schema(783);
    let group1 = ReplicaGroupId([11; 16]);
    let group2 = ReplicaGroupId([22; 16]);
    let rep_a = ReplicaId([1; 16]);
    let rep_b = ReplicaId([2; 16]);

    let agent_a = Arc::new(PartitionAgent::new(&[], &[], &[], vec![], vec![]));
    let agent_b = Arc::new(PartitionAgent::new(&[], &[], &[], vec![], vec![]));
    let srv_a = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(agent_a.clone(), agent_a.clone(), agent_a.clone())
                .with_directory(agent_a.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let srv_b = crate::start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(agent_b.clone(), agent_b.clone(), agent_b.clone())
                .with_directory(agent_b.clone()),
        ),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;

    let ep_a = AgentEndpoint {
        node_id: "agent-a".into(),
        replica_id: Some(rep_a),
        address: srv_a.address(),
        is_primary: true,
        ready: true,
    };
    let ep_b = AgentEndpoint {
        node_id: "agent-b".into(),
        replica_id: Some(rep_b),
        address: srv_b.address(),
        is_primary: false,
        ready: true,
    };
    let g1_rec = ReplicaGroupRecord {
        group_id: group1,
        leader_replica: rep_a,
        term: AuthorityTerm(1),
        members: vec![rep_a],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    };
    let g2_rec = ReplicaGroupRecord {
        group_id: group2,
        leader_replica: rep_b,
        term: AuthorityTerm(1),
        members: vec![rep_b],
        erasure: None,
        last_promotion_ms: 2,
        sub_quorum_fail_closed: false,
    };

    // Mock controller returns both groups on /v1/ctrl/watch-delta (revision 2).
    let discover_calls = Arc::new(AtomicUsize::new(0));
    let discover_calls_h = Arc::clone(&discover_calls);
    let addr_a_str = srv_a.address().to_string();
    let addr_b_str = srv_b.address().to_string();
    let g1_h = g1_rec.clone();
    let g2_h = g2_rec.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let calls = Arc::clone(&discover_calls_h);
        let addr_a = addr_a_str.clone();
        let addr_b = addr_b_str.clone();
        let g1 = g1_h.clone();
        let g2 = g2_h.clone();
        Box::pin(async move {
            if req.path == "/v1/ctrl/watch-delta" {
                calls.fetch_add(1, Ordering::AcqRel);
                let reply = contracts::test_support::watch_delta_snapshot_body(
                    &req.body,
                    2,
                    &[
                        AgentRecord {
                            replica_id: rep_a,
                            node_id: "agent-a".into(),
                            pool_id: "01".repeat(16),
                            rack: "rack-1".into(),
                            rpc_addr: addr_a,
                            metrics_addr: None,
                            role: ReplicaRole::Primary,
                            node_state: NodeState::Active,
                            last_heartbeat_ms: 1000,
                            last_status: None,
                            zone: None,
                            media_class: None,
                            tier_role: None,
                            labels: Default::default(),
                            primary_affinity: None,
                        },
                        AgentRecord {
                            replica_id: rep_b,
                            node_id: "agent-b".into(),
                            pool_id: "01".repeat(16),
                            rack: "rack-2".into(),
                            rpc_addr: addr_b,
                            metrics_addr: None,
                            role: ReplicaRole::Follower,
                            node_state: NodeState::Active,
                            last_heartbeat_ms: 1000,
                            last_status: None,
                            zone: None,
                            media_class: None,
                            tier_role: None,
                            labels: Default::default(),
                            primary_affinity: None,
                        },
                    ],
                    &[g1, g2],
                )
                .unwrap();
                return ControllerHttpResponse::binary(200, reply);
            }
            ControllerHttpResponse::json(
                404,
                crate::http_json::encode_status_error_body(404, "not found"),
            )
        })
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let ctrl = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &pair.ca_pem,
        &pair.cli_cert,
        &pair.cli_key,
    )?;

    // Pool starts with ONLY group1 in group_leaders (stale topology before background poll).
    let pool = AgentPool::new(
        vec![ep_a.clone(), ep_b.clone()],
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    pool.replace_topology(1, vec![ep_a, ep_b], &[g1_rec])?;
    assert!(pool.group_endpoint(group2).is_err());

    let cli = pool.pooled_table_with_controller(ctrl);
    cli.put_cached_schema(schema)?;
    cli.put_cached_directory(PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: group2,
            epoch: 1,
        }],
    })?;

    // Immediate PutItem triggers on-demand topology refresh and routes deterministically to agent-b.
    let mut item1 = Item::new();
    item1.insert("pk".into(), AttributeValue::S("k-1".into()));
    cli.put_item(&PutItemReq {
        table_id: tid,
        item: item1,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(discover_calls.load(Ordering::Acquire), 1);
    assert_eq!(agent_a.rows.lock().len(), 0);
    assert!(agent_b.rows.lock().contains_key("k-1"));
    assert_eq!(pool.group_endpoint(group2)?.node_id, "agent-b");

    // Second PutItem hits cached group_leaders with zero additional controller discover calls.
    let mut item2 = Item::new();
    item2.insert("pk".into(), AttributeValue::S("k-2".into()));
    cli.put_item(&PutItemReq {
        table_id: tid,
        item: item2,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(discover_calls.load(Ordering::Acquire), 1);
    assert_eq!(agent_a.rows.lock().len(), 0);
    assert_eq!(agent_b.rows.lock().len(), 2);

    ctrl_srv.shutdown()?;
    srv_a.shutdown()?;
    srv_b.shutdown()?;
    Ok(())
}

#[test]
fn table_client_for_partition_refreshes_stale_cache_once_and_does_not_double_fetch_cold_miss()
-> Result<()> {
    let pair = crate::tests::mtls_pair("agent", pki::PeerRole::Agent, pki::PeerRole::Agent)?;
    let tid = TableId(77);
    let rep_a = contracts::replication::ReplicaId([1u8; 16]);
    let group1 = ReplicaGroupId([1u8; 16]);
    let ep = AgentEndpoint {
        node_id: "agent-a".into(),
        replica_id: Some(rep_a),
        address: "127.0.0.1:7001".parse().expect("addr"),
        is_primary: true,
        ready: true,
    };
    let pool = AgentPool::new(
        vec![ep],
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let fetch_calls_c = Arc::clone(&fetch_calls);
    let cli = pool
        .pooled_table()
        .with_directory_fetcher(Arc::new(move |id| {
            fetch_calls_c.fetch_add(1, Ordering::AcqRel);
            Ok(PartitionDirectorySnapshot {
                table_id: id,
                epoch: 2,
                partitions: vec![
                    PartitionRange {
                        id: PartitionId(1),
                        table_id: id,
                        start_key: vec![],
                        end_key: Some(vec![0x80]),
                        group_id: group1,
                        epoch: 2,
                    },
                    PartitionRange {
                        id: PartitionId(2),
                        table_id: id,
                        start_key: vec![0x80],
                        end_key: None,
                        group_id: group1,
                        epoch: 2,
                    },
                ],
            })
        }));

    // Seed stale cached directory with only PartitionId(1).
    cli.put_cached_directory(PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: group1,
            epoch: 1,
        }],
    })?;

    // Looking up newly split PartitionId(2) refreshes once and succeeds.
    let _client = cli.table_client_for_partition(tid, PartitionId(2))?;
    assert_eq!(fetch_calls.load(Ordering::Acquire), 1);

    // Cold-cache lookup for a non-existent PartitionId(99) fetches exactly once and returns NotFound.
    cli.invalidate_directory(tid);
    match cli.table_client_for_partition(tid, PartitionId(99)) {
        Err(Error::NotFound) => {}
        Err(other) => panic!("expected NotFound, got {other:?}"),
        Ok(_) => panic!("expected NotFound for missing partition"),
    }
    assert_eq!(fetch_calls.load(Ordering::Acquire), 2);
    Ok(())
}
