use super::common::{TestCerts, mtls_addr};
use contracts::{
    admission::Credits,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    table::*,
};
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ControllerClient, ControllerHandler,
    ControllerHttpResponse, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, ListTablesReply,
    ListTablesRequest, MultiplexServices, ServerConfig, SplitPartitionReply, SplitPartitionRequest,
    TableDirectoryRequest, TableServices, TableSplitPort, start_controller_tls,
};

fn schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        ownership: contracts::table::TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![VectorIndexSpec {
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Int8Scalar,
            nlist: 4,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "tag_idx".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        }],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            name: "mv_idx".into(),
            attribute: "tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: VectorCompression::RaBitQ4,
        }],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}
fn item(pk: &str, sk: &str, val: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::S(sk.into())),
        ("val".into(), AttributeValue::S(val.into())),
    ])
}
fn tkey(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}
fn get_req(tid: TableId, pk: &str, sk: &str, cr: bool) -> GetItemReq {
    GetItemReq {
        table_id: tid,
        key: tkey(pk, sk),
        consistent_read: cr,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}
fn put_req(tid: TableId, pk: &str, sk: &str, val: &str, rv: ReturnValues) -> PutItemReq {
    PutItemReq {
        table_id: tid,
        item: item(pk, sk, val),
        condition: None,
        return_values: rv,
    }
}

struct MockTable {
    schema: TableSchema,
    items: Mutex<BTreeMap<(String, String), Item>>,
    dir: PartitionDirectorySnapshot,
    moved: Mutex<Option<Vec<u8>>>,
    calls: AtomicUsize,
}
impl MockTable {
    fn new(tid: TableId, gid: ReplicaGroupId, pid: PartitionId) -> Self {
        let p = PartitionRange {
            id: pid,
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: gid,
            epoch: 1,
        };
        Self {
            schema: schema(tid, "orders"),
            items: Mutex::default(),
            dir: PartitionDirectorySnapshot {
                table_id: tid,
                epoch: 1,
                partitions: vec![p],
            },
            moved: Mutex::default(),
            calls: AtomicUsize::new(0),
        }
    }
    fn check(&self, pk: &KeyScalar) -> Result<()> {
        if let Some(th) = self.moved.lock().unwrap().as_ref()
            && pk.encode_order_key()?.as_slice() >= th.as_slice()
        {
            return Err(contracts::table::partition_out_of_split_range(
                self.schema.id,
                2,
            ));
        }
        Ok(())
    }
    fn ks(k: &TableKey) -> Result<(String, String)> {
        match (&k.pk, &k.sk) {
            (KeyScalar::String(p), Some(KeyScalar::String(s))) => Ok((p.clone(), s.clone())),
            _ => Err(Error::InvalidArgument("ks".into())),
        }
    }
}
impl TablePort for MockTable {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let k = TableKey::from_item(&r.item, &self.schema.key_schema)?;
        self.check(&k.pk)?;
        let old = self
            .items
            .lock()
            .unwrap()
            .insert(Self::ks(&k)?, r.item.clone());
        Ok(PutItemResp {
            attributes: match r.return_values {
                ReturnValues::AllOld => old,
                ReturnValues::AllNew => Some(r.item.clone()),
                _ => None,
            },
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.check(&r.key.pk)?;
        Ok(GetItemResp {
            item: self.items.lock().unwrap().get(&Self::ks(&r.key)?).cloned(),
        })
    }
    fn update_item(&self, r: &UpdateItemReq) -> Result<UpdateItemResp> {
        let (pk, sk) = Self::ks(&r.key)?;
        let mut m = self.items.lock().unwrap();
        let e = m
            .entry((pk.clone(), sk.clone()))
            .or_insert_with(|| item(&pk, &sk, "updated"));
        e.insert("val".into(), AttributeValue::S("updated".into()));
        Ok(UpdateItemResp {
            attributes: Some(e.clone()),
        })
    }
    fn delete_item(&self, r: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp {
            attributes: self.items.lock().unwrap().remove(&Self::ks(&r.key)?),
        })
    }
    fn query(&self, r: &QueryReq) -> Result<QueryResp> {
        let items: Vec<_> = self
            .items
            .lock()
            .unwrap()
            .values()
            .take(r.limit)
            .cloned()
            .collect();
        let n = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count: n,
        })
    }
    fn batch_get(&self, r: &BatchGetReq) -> Result<BatchGetResp> {
        let m = self.items.lock().unwrap();
        let tables = r
            .tables
            .iter()
            .map(|t| BatchGetTableItems {
                table_id: t.table_id,
                items: t
                    .keys
                    .iter()
                    .filter_map(|k| Self::ks(k).ok().and_then(|ks| m.get(&ks).cloned()))
                    .collect(),
                unprocessed_keys: vec![],
            })
            .collect();
        Ok(BatchGetResp { tables })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: vec![],
        })
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp {
            committed_at_ms: 12345,
        })
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}
impl VectorSearchPort for MockTable {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "hit")),
                score: 0.99,
            }],
            probed_lists: r.nprobe.unwrap_or(2),
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "h")),
                score: 0.88,
                dense_rank: Some(1),
                sparse_rank: Some(2),
            }],
            plan: r.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 32,
                selectivity_bps: 450,
            }),
        })
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: tkey("pk-1", "sk-1"),
                item: Some(item("pk-1", "sk-1", "mv")),
                score: 1.75,
            }],
            plan: r.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 16,
                selectivity_bps: 10_000,
            }),
        })
    }
}
impl TableScanPort for MockTable {
    fn scan(&self, r: &ScanReq) -> Result<ScanResp> {
        let items: Vec<_> = self
            .items
            .lock()
            .unwrap()
            .values()
            .take(r.limit)
            .cloned()
            .collect();
        let n = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key: None,
            scanned_count: n,
        })
    }
}
impl StreamConsumerPort for MockTable {
    fn poll_cdc(&self, r: &PollCdcReq) -> Result<PollCdcResp> {
        Ok(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: r.table_id,
                partition_id: r.partition_id,
                sequence: r.after_sequence + 1,
                timestamp_ms: 1000,
                kind: CdcEventKind::Insert,
                key: tkey("pk-1", "sk-1"),
                old_image: None,
                new_image: Some(item("pk-1", "sk-1", "v1")),
            }],
            high_watermark: r.after_sequence + 1,
            stream_generations: vec![],
        })
    }
}
impl PartitionDirectoryPort for MockTable {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        (tid == self.schema.id)
            .then(|| self.schema.clone())
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, n: &TableName) -> Result<TableSchema> {
        (n.as_str() == self.schema.name)
            .then(|| self.schema.clone())
            .ok_or(Error::NotFound)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        (self.dir.table_id == tid)
            .then(|| self.dir.clone())
            .ok_or(Error::NotFound)
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}
impl TableSplitPort for MockTable {
    fn find_median_split_key(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        Ok(Some(KeyScalar::String("pk-m".into()).encode_order_key()?))
    }
    fn export_range_snapshot(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>> {
        Ok(b"GJSPL1-snap".to_vec())
    }
    fn export_range_snapshot_page(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        after: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        if after.is_none() {
            Ok((b"GJSPL1-snap".to_vec(), Some(b"cursor-1".to_vec())))
        } else {
            Ok((b"GJSPL1-snap".to_vec(), None))
        }
    }
    fn import_range_snapshot(&self, b: &[u8], _: u64) -> Result<usize> {
        assert_eq!(b, b"GJSPL1-snap");
        Ok(7)
    }
    fn seal_split_range(&self, _: &SplitSealReq) -> Result<u64> {
        Ok(2)
    }
    fn purge_fenced_out_split_range(&self, _: &SplitPurgeReq) -> Result<SplitPurgePage> {
        Ok(SplitPurgePage {
            purged: 3,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, s: &TableSchema) -> Result<()> {
        assert_eq!(s.id, self.schema.id);
        Ok(())
    }
    fn drop_table_schema(&self, tid: TableId) -> Result<()> {
        assert_eq!(tid, self.schema.id);
        Ok(())
    }
}

#[test]
fn table_binary_rpc_rbac_memory_reserve_and_metrics() -> Result<()> {
    let certs = TestCerts::new("table-rpc-test")?;
    let (srv_c, gw_c, ctrl_c, con_c, csi_c) = (
        certs.issue(PeerRole::Agent, "a1")?,
        certs.issue(PeerRole::GatewayTable, "gw1")?,
        certs.issue(PeerRole::Controller, "c1")?,
        certs.issue(PeerRole::Console, "con1")?,
        certs.issue(PeerRole::CsiNode, "csi1")?,
    );
    let s3_c = certs.issue(PeerRole::GatewayS3, "s3gw1")?;
    let (be, hits, deny) = (
        Arc::new(MockTable::new(
            TableId(1),
            ReplicaGroupId([1; 16]),
            PartitionId(1),
        )),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let credits = Credits::new(4, 16 << 20, 8 << 20, [false, true, false])?;
    let mut cfg = ServerConfig::mtls(mtls_addr());
    cfg.node_credits = Some(credits.clone());
    let (hc, dc) = (hits.clone(), deny.clone());
    cfg.memory_reserve = Some(Arc::new(move |b| {
        hc.fetch_add(1, Ordering::Relaxed);
        if dc.load(Ordering::Acquire) {
            Err(Error::ResourceExhausted("full".into()))
        } else {
            Ok(Box::new(b))
        }
    }));
    let srv = srv_c.serve(
        cfg,
        MultiplexServices::default().with_table(
            TableServices::from_ports(be.clone(), be.clone(), be.clone())
                .with_scan(be.clone())
                .with_directory(be.clone())
                .with_split(be),
        ),
    )?;
    let a = srv.address();
    let (gw, ctrl, console, csi, s3gw, tid) = (
        gw_c.table(a)?,
        ctrl_c.table(a)?,
        con_c.table(a)?,
        csi_c.table(a)?,
        s3_c.table(a)?,
        TableId(1),
    );

    assert!(
        gw.put_item(&put_req(tid, "pk-1", "sk-1", "hello", ReturnValues::AllNew))?
            .attributes
            .is_some()
    );
    assert!(
        gw.get_item(&get_req(tid, "pk-1", "sk-1", true))?
            .item
            .is_some()
    );
    assert_eq!(
        gw.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("pk-1", "sk-1"),
            update: UpdateExpr {
                expression: "SET val = :v".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("u".into()))])
            },
            condition: None,
            return_values: ReturnValues::AllNew
        })?
        .attributes
        .unwrap()["val"],
        AttributeValue::S("updated".into())
    );
    assert_eq!(
        gw.query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":pk".into(),
                    AttributeValue::S("pk-1".into())
                )])
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None
        })?
        .scanned_count,
        1
    );
    assert_eq!(
        gw.scan(&ScanReq {
            table_id: tid,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            segment: 0,
            total_segments: 1,
            limit: 10,
            exclusive_start_key: None
        })?
        .scanned_count,
        1
    );
    assert_eq!(
        gw.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![tkey("pk-1", "sk-1")],
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new()
            }]
        })?
        .tables[0]
            .items
            .len(),
        1
    );
    assert!(
        gw.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Delete(tkey("pk-1", "sk-1"))]
            }]
        })?
        .unprocessed
        .is_empty()
    );
    let del_act = TransactWriteAction::Delete {
        table_id: tid,
        key: tkey("pk-1", "sk-1"),
        condition: None,
    };
    assert_eq!(
        gw.transact_write(&TransactWriteReq {
            client_request_token: Some("t1".into()),
            items: vec![del_act.clone()]
        })?
        .committed_at_ms,
        12345
    );
    assert!(
        gw.prepare_transact_item(&PrepareTransactReq {
            tx_id: TransactId([3; 16]),
            partition_id: PartitionId(1),
            action: del_act
        })?
        .prepared
    );
    gw.commit_transact(&CommitTransactReq {
        table_id: tid,
        tx_id: TransactId([3; 16]),
        partition_id: PartitionId(1),
    })?;
    gw.abort_transact(&AbortTransactReq {
        table_id: tid,
        tx_id: TransactId([4; 16]),
        partition_id: PartitionId(1),
    })?;

    let vq = gw.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "emb_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 5,
        nprobe: Some(3),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    let hq = gw.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("emb_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["rust".into()],
        }),
        top_k: 5,
        nprobe: Some(3),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let mvq = gw.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
        payload_filter: None,
        top_k: 5,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert!(
        vq.probed_lists == 3
            && hq.plan.unwrap().execution_path == ExecutionPath::HybridRrf
            && mvq.plan.unwrap().execution_path == ExecutionPath::MultiVectorMaxSim
    );
    assert_eq!(
        gw.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 10
        })?
        .records
        .len(),
        1
    );

    assert_eq!(
        (
            gw.get_table_schema(tid)?.name.as_str(),
            gw.get_table_schema_by_name(&TableName::parse("orders")?)?
                .id,
            gw.route_key(tid, b"a")?.id
        ),
        ("orders", tid, PartitionId(1))
    );
    assert!(
        gw.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("pk-1", "sk-1"),
            condition: None,
            return_values: ReturnValues::AllOld
        })?
        .attributes
        .is_some()
    );

    // RBAC checks + privileged console/controller ops.
    let (creq, sch) = (
        CompactVectorsReq {
            table_id: tid,
            index_name: "emb_idx".into(),
            partition_id: Some(PartitionId(1)),
        },
        schema(tid, "orders"),
    );
    assert!(matches!(
        gw.compact_vectors(&creq),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.find_median_split_key(tid, &[], None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.sync_table_schema(&sch),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.drop_table_schema(tid),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console.seal_split_range(&SplitSealReq::unconditional(tid, vec![], None)),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console.sync_table_schema(&sch),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        csi.get_item(&get_req(tid, "pk-1", "sk-1", false)),
        Err(Error::Unauthorized)
    ));
    // Least privilege (#797): only GatewayTable among gateways owns user table ops.
    assert!(matches!(
        s3gw.get_item(&get_req(tid, "pk-1", "sk-1", false)),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        s3gw.put_item(&put_req(tid, "pk-1", "sk-1", "x", ReturnValues::None)),
        Err(Error::Unauthorized)
    ));

    assert_eq!(console.compact_vectors(&creq)?.compacted_vectors, 42);
    ctrl.sync_table_schema(&sch)?;
    let med = ctrl.find_median_split_key(tid, &[], None)?.unwrap();
    let snap = ctrl.export_range_snapshot(tid, &med, None)?;
    let (p1, c1) = ctrl.export_range_snapshot_page(tid, &med, None, None, 4 * 1024 * 1024)?;
    let (p2, c2) =
        ctrl.export_range_snapshot_page(tid, &med, None, c1.as_deref(), 4 * 1024 * 1024)?;
    assert!(c1.is_some() && c2.is_none() && p1 == snap && p2 == snap);
    assert!(matches!(
        ctrl.import_range_snapshot(&snap, 0),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ctrl.seal_split_range(&SplitSealReq::unconditional(tid, vec![], Some(med.clone()))),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ctrl.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: tid,
            keep_start_pk: vec![],
            keep_end_pk: Some(med.clone()),
            after_row_key: None,
            op_id: 0,
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        (
            ctrl.import_range_snapshot(&snap, 1)?,
            ctrl.seal_split_range(
                &SplitSealReq::conditional(tid, vec![], Some(med.clone()), 0, 1).with_op_id(1)
            )?,
            ctrl.purge_fenced_out_split_range(&SplitPurgeReq {
                table_id: tid,
                keep_start_pk: vec![],
                keep_end_pk: Some(med),
                after_row_key: None,
                op_id: 1,
            })?
            .purged
        ),
        (7, 2, 3)
    );
    ctrl.drop_table_schema(tid)?;

    assert!(hits.load(Ordering::Relaxed) > 0);
    deny.store(true, Ordering::Release);
    assert!(matches!(
        gw.get_item(&get_req(tid, "pk-1", "sk-1", false)),
        Err(Error::ResourceExhausted(_))
    ));
    let cs = credits.stats();
    assert!(
        cs.classes[Class::S3 as usize].accepted >= 10
            && cs.classes[Class::Background as usize].accepted >= 5
    );
    let ts = srv.rpc_metrics().table_snapshot();
    assert_eq!(
        (
            ts.partition_splits_total,
            ts.vector_queries_total,
            ts.vector_compacted_delta_total
        ),
        (1, 3, 42)
    );
    srv.shutdown()
}

#[test]
fn pooled_table_client_partition_moved_1_hop_retry_and_controller_table_rpcs() -> Result<()> {
    let certs = TestCerts::new("table-pool-test")?;
    let (a1_c, a2_c, ctrl_c, gw_c) = (
        certs.issue(PeerRole::Agent, "a1")?,
        certs.issue(PeerRole::Agent, "a2")?,
        certs.issue(PeerRole::Controller, "c1")?,
        certs.issue(PeerRole::GatewayTable, "gw1")?,
    );
    let (g1, g2, r1, r2, tid) = (
        ReplicaGroupId([1; 16]),
        ReplicaGroupId([2; 16]),
        ReplicaId([11; 16]),
        ReplicaId([22; 16]),
        TableId(7),
    );
    let (b1, b2) = (
        Arc::new(MockTable::new(tid, g1, PartitionId(1))),
        Arc::new(MockTable::new(tid, g2, PartitionId(2))),
    );
    let svcs = |b: Arc<MockTable>| {
        MultiplexServices::default().with_table(
            TableServices::from_ports(b.clone(), b.clone(), b.clone())
                .with_scan(b.clone())
                .with_directory(b),
        )
    };
    let (srv1, srv2) = (
        a1_c.serve(ServerConfig::mtls(mtls_addr()), svcs(b1.clone()))?,
        a2_c.serve(ServerConfig::mtls(mtls_addr()), svcs(b2.clone()))?,
    );
    let split_key = KeyScalar::String("pk-m".into()).encode_order_key()?;
    *b1.moved.lock().unwrap() = Some(split_key.clone());

    let p = |id, start, end, g, ep| PartitionRange {
        id: PartitionId(id),
        table_id: tid,
        start_key: start,
        end_key: end,
        group_id: g,
        epoch: ep,
    };
    let d1 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![p(1, vec![], None, g1, 1)],
    };
    let d2 = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 2,
        partitions: vec![
            p(1, vec![], Some(split_key.clone()), g1, 2),
            p(2, split_key.clone(), None, g2, 2),
        ],
    };
    let mk_ag = |r, n: &str, addr: std::net::SocketAddr| AgentRecord {
        replica_id: r,
        pool_id: "p".into(),
        node_id: n.into(),
        rack: "r1".into(),
        rpc_addr: addr.to_string(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: contracts::agent::NodeState::Active,
        last_heartbeat_ms: 1,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    };
    let mk_grp = |g, r| ReplicaGroupRecord {
        group_id: g,
        leader_replica: r,
        term: AuthorityTerm(1),
        members: vec![r],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    };
    let (agents, groups) = (
        vec![
            mk_ag(r1, "a1", srv1.address()),
            mk_ag(r2, "a2", srv2.address()),
        ],
        vec![mk_grp(g1, r1), mk_grp(g2, r2)],
    );

    let (dir_calls, sch) = (Arc::new(AtomicUsize::new(0)), schema(tid, "orders"));
    let state = Arc::new((
        dir_calls.clone(),
        sch.clone(),
        d1.clone(),
        d2.clone(),
        split_key.clone(),
        agents,
        groups.clone(),
    ));
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let st = state.clone();
        Box::pin(async move {
            let (dc, sc, d1, d2, sk, ag, gr) = &*st;
            let ok = |v: Vec<u8>| ControllerHttpResponse::json(200, v);
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, 2, ag, gr)
                        .unwrap(),
                ),
                "/v1/ctrl/tables/create" => {
                    let p: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&CreateTableReply {
                        schema: p.spec.into_schema(d1.table_id),
                        directory: d1.clone(),
                    })
                    .unwrap())
                }
                "/v1/ctrl/tables/describe" => {
                    let p: DescribeTableRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&DescribeTableReply {
                        schema: sc.clone(),
                        directory: d2.clone(),
                    })
                    .unwrap())
                }
                "/v1/ctrl/tables/list" => {
                    let p: ListTablesRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&ListTablesReply {
                        tables: vec![sc.clone()],
                        last_evaluated_table_name: None,
                    })
                    .unwrap())
                }
                "/v1/ctrl/tables/delete" => {
                    let p: DeleteTableRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&DeleteTableReply {
                        deleted: true,
                        table_id: tid,
                        table_name: "orders".into(),
                    })
                    .unwrap())
                }
                "/v1/ctrl/tables/directory" => {
                    dc.fetch_add(1, Ordering::Relaxed);
                    let p: TableDirectoryRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(d2).unwrap())
                }
                "/v1/ctrl/tables/split" => {
                    let p: SplitPartitionRequest = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&SplitPartitionReply {
                        table_id: tid,
                        epoch: 2,
                        split_key: sk.clone(),
                        lower_partition: d2.partitions[0].clone(),
                        upper_partition: d2.partitions[1].clone(),
                        directory: d2.clone(),
                    })
                    .unwrap())
                }
                "/v1/ctrl/tables/compact" => {
                    let p: CompactVectorsReq = serde_json::from_slice(&req.body).unwrap();
                    p.validate().unwrap();
                    ok(serde_json::to_vec(&CompactVectorsResp {
                        compacted_vectors: 19,
                        segment_bytes: 4096,
                    })
                    .unwrap())
                }
                _ => ControllerHttpResponse::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(mtls_addr()),
        MultiplexServices::default().with_controller_api(handler),
        &ctrl_c.cert_pem,
        &ctrl_c.key_pem,
        &certs.ca_pem,
    )?;
    let ctrl_cli = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &certs.ca_pem,
        &gw_c.cert_pem,
        &gw_c.key_pem,
    )?;

    assert_eq!(
        ctrl_cli
            .create_table(&CreateTableRequest {
                spec: sch.clone().into(),
                initial_partitions: 1
            })?
            .directory
            .epoch,
        1
    );
    assert_eq!(
        ctrl_cli
            .describe_table(&DescribeTableRequest::by_name("orders"))?
            .schema
            .id,
        tid
    );
    assert_eq!(
        ctrl_cli
            .list_tables(&ListTablesRequest::default())?
            .tables
            .len(),
        1
    );
    assert_eq!(
        ctrl_cli
            .split_partition(&SplitPartitionRequest {
                table_id: tid,
                partition_id: PartitionId(1),
                split_key: Some(split_key),
                expected_epoch: Some(1)
            })?
            .epoch,
        2
    );
    assert_eq!(
        ctrl_cli
            .compact_table_vectors(&CompactVectorsReq {
                table_id: tid,
                index_name: "emb_idx".into(),
                partition_id: Some(PartitionId(1))
            })?
            .compacted_vectors,
        19
    );
    assert!(
        ctrl_cli
            .delete_table(&DeleteTableRequest::by_id(tid))?
            .deleted
    );

    let pool = AgentPool::new(
        vec![AgentEndpoint {
            node_id: "a1".into(),
            replica_id: Some(r1),
            address: srv1.address(),
            is_primary: true,
            ready: true,
        }],
        AgentPoolConfig::mtls(&certs.ca_pem, &gw_c.cert_pem, &gw_c.key_pem)?,
    )?;
    pool.replace_group_leaders(1, &groups[..1])?;
    let pooled = pool.pooled_table_with_controller(ctrl_cli);
    pooled.put_cached_schema(sch)?;
    pooled.put_cached_directory(d1)?;

    pooled.put_item(&put_req(tid, "pk-z", "sk-1", "upper", ReturnValues::None))?;
    assert_eq!(
        (
            dir_calls.load(Ordering::Relaxed),
            pooled.cached_directory(tid).unwrap().epoch,
            b2.calls.load(Ordering::Relaxed)
        ),
        (1, 2, 1)
    );
    assert_eq!(
        pooled
            .get_item(&get_req(tid, "pk-z", "sk-1", true))?
            .item
            .unwrap()["val"],
        AttributeValue::S("upper".into())
    );
    pooled.put_item(&put_req(tid, "pk-a", "sk-1", "lower", ReturnValues::None))?;
    assert_eq!(
        pooled
            .get_item(&get_req(tid, "pk-a", "sk-1", false))?
            .item
            .unwrap()["val"],
        AttributeValue::S("lower".into())
    );
    assert_eq!(
        (
            dir_calls.load(Ordering::Relaxed),
            b2.calls.load(Ordering::Relaxed)
        ),
        (1, 2)
    );

    ctrl_srv.shutdown()?;
    srv1.shutdown()?;
    srv2.shutdown()
}
