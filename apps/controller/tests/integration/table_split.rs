use super::common::{
    build_single_node_cluster, de, enroll_peer, free_port, mk_admin, replica_id,
    sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{PeerRole, WatchTopologyDeltaRequest},
    replication::{ReplicaId, ReplicaRole},
    table::*,
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    thread,
};
use transport::{
    ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
    ListTablesRequest, MultiplexServices, ServerConfig, ServerHandle, SplitPartitionRequest,
    TableDirectoryRequest, TableServices, TableSplitPort, start_multiplex_tls,
};

type SealedRange = (TableId, Vec<u8>, Option<Vec<u8>>);
type KeyRange = (Vec<u8>, Option<Vec<u8>>);
type TableFence = (u64, u64, Option<KeyRange>);

macro_rules! ok_stub {
    {$(fn $f:ident(&$a:ty) -> $r:ty = $val:expr;)*} => { $(fn $f(&self, _: &$a) -> Result<$r> { Ok($val) })* };
}

#[derive(Default)]
struct TblState {
    pks: Vec<Vec<u8>>,
    synced: Vec<TableId>,
    schemas: BTreeMap<TableId, TableSchema>,
    cdc_emitted: Vec<(TableId, String)>,
    dropped: Vec<TableId>,
    find_median_calls: usize,
    export_calls: usize,
    imported: usize,
    sealed: Vec<SealedRange>,
    seal_reqs: Vec<SplitSealReq>,
    purged: Vec<SealedRange>,
    purge_pages_remaining: usize,
    compactions: Vec<CompactVectorsReq>,
    fail_seal_tables: BTreeSet<TableId>,
    fail_sync_schema_tables: BTreeSet<TableId>,
    on_find_median: Option<Box<dyn FnMut() + Send>>,
    on_export: Option<Box<dyn FnMut() + Send>>,
    on_sync_schema: Option<Box<dyn FnOnce() + Send>>,
    epoch: u64,
    owner_token: u64,
    retired_op_watermark: u64,
    current_range: Option<KeyRange>,
    table_fences: std::collections::BTreeMap<TableId, TableFence>,
}
struct MockTableAgent(Mutex<TblState>, ControllerClient);

impl TablePort for MockTableAgent {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.0.lock();
        if g.schemas
            .get(&req.table_id)
            .is_some_and(TableSchema::stream_enabled)
        {
            let pk = match req.item.get("pk") {
                Some(AttributeValue::S(s)) => s.clone(),
                _ => String::new(),
            };
            g.cdc_emitted.push((req.table_id, pk));
        }
        Ok(PutItemResp { attributes: None })
    }
    ok_stub! {
        fn get_item(&GetItemReq) -> GetItemResp = GetItemResp { item: None };
        fn update_item(&UpdateItemReq) -> UpdateItemResp = UpdateItemResp { attributes: None };
        fn delete_item(&DeleteItemReq) -> DeleteItemResp = DeleteItemResp { attributes: None };
        fn query(&QueryReq) -> QueryResp = QueryResp { items: vec![], last_evaluated_key: None, scanned_count: 0 };
        fn batch_get(&BatchGetReq) -> BatchGetResp = BatchGetResp { tables: vec![] };
        fn batch_write(&BatchWriteReq) -> BatchWriteResp = BatchWriteResp { unprocessed: vec![] };
        fn transact_write(&TransactWriteReq) -> TransactWriteResp = TransactWriteResp { committed_at_ms: 1 };
        fn prepare_transact_item(&PrepareTransactReq) -> PrepareTransactResp = PrepareTransactResp { prepared: true };
        fn commit_transact(&CommitTransactReq) -> () = ();
        fn abort_transact(&AbortTransactReq) -> () = ();
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}
impl VectorSearchPort for MockTableAgent {
    ok_stub! { fn vector_query(&VectorQueryReq) -> VectorQueryResp = VectorQueryResp { hits: vec![], probed_lists: 0 }; }
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.0.lock().compactions.push(req.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 12,
            segment_bytes: 4096,
        })
    }
}
impl TableSplitPort for MockTableAgent {
    fn find_median_split_key(
        &self,
        _: TableId,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let mut hook = {
            let mut g = self.0.lock();
            g.find_median_calls += 1;
            g.on_find_median.take()
        };
        if let Some(ref mut cb) = hook {
            cb();
        }
        let g = self.0.lock();
        let sorted: Vec<_> = g
            .pks
            .iter()
            .filter(|k| k.as_slice() >= start && end.is_none_or(|e| k.as_slice() < e))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok((sorted.len() >= 2).then(|| sorted[sorted.len() / 2].clone()))
    }
    fn export_range_snapshot(
        &self,
        table_id: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let mut g = self.0.lock();
        g.export_calls += 1;
        encode_table_schema(g.schemas.get(&table_id).ok_or(Error::NotFound)?)
    }
    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        after: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let mut hook = {
            let mut g = self.0.lock();
            g.export_calls += 1;
            g.on_export.take()
        };
        if let Some(ref mut cb) = hook {
            cb();
        }
        let g = self.0.lock();
        let snapshot = encode_table_schema(g.schemas.get(&table_id).ok_or(Error::NotFound)?)?;
        Ok((snapshot, after.is_none().then(|| b"cursor-1".to_vec())))
    }
    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let schema = decode_table_schema(bytes)?;
        let mut g = self.0.lock();
        if op_id > 0 {
            let tid = schema.id;
            let (owner_token, retired_op_watermark, current_range) =
                g.table_fences.get(&tid).cloned().unwrap_or((
                    g.owner_token,
                    g.retired_op_watermark,
                    g.current_range.clone(),
                ));
            if op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    op_id,
                    retired_op_watermark,
                ));
            }
            if owner_token > op_id {
                return Err(split_fence_token_mismatch_error(op_id, owner_token));
            }
            let next_retired = if owner_token != 0 && owner_token < op_id {
                retired_op_watermark.max(owner_token)
            } else {
                retired_op_watermark
            };
            g.owner_token = op_id;
            g.retired_op_watermark = next_retired;
            g.table_fences
                .insert(tid, (op_id, next_retired, current_range));
        }
        g.schemas.insert(schema.id, schema);
        g.imported += 1;
        Ok(2)
    }
    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        let mut g = self.0.lock();
        if g.fail_seal_tables.contains(&req.table_id) {
            return Err(Error::Conflict("simulated seal failure".into()));
        }
        let (owner_token, retired_op_watermark, current_range) = g
            .table_fences
            .get(&req.table_id)
            .cloned()
            .unwrap_or((0, 0, None));
        let new_fence = if req.op_id == 0 {
            if let Some(expected) = req.expected_owner_token {
                let same_state = owner_token == req.owner_token
                    && current_range
                        .as_ref()
                        .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
                if !same_state && owner_token != expected {
                    return Err(split_fence_token_mismatch_error(expected, owner_token));
                }
            }
            (
                req.owner_token,
                retired_op_watermark,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else if req.owner_token == 0 {
            let same_retired = owner_token == 0
                && retired_op_watermark == req.op_id
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
            if same_retired {
                return Ok(g.epoch + 1);
            }
            if req.op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    retired_op_watermark,
                ));
            }
            let expected = req.expected_owner_token.unwrap_or(0);
            let unsealed_same_range = req.role == contracts::table::SplitSealRole::SourceAbort
                && owner_token == 0
                && current_range
                    .as_ref()
                    .map_or(req.start_pk.is_empty() && req.end_pk.is_none(), |(s, e)| {
                        s == &req.start_pk && e == &req.end_pk
                    });
            if owner_token != expected && !unsealed_same_range {
                return Err(split_fence_token_mismatch_error(expected, owner_token));
            }
            (
                0,
                retired_op_watermark.max(req.op_id),
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else {
            if req.op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    retired_op_watermark,
                ));
            }
            let same_state = owner_token == req.owner_token
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
            if same_state {
                return Ok(g.epoch + 1);
            }
            if let Some(expected) = req.expected_owner_token
                && owner_token != expected
            {
                return Err(split_fence_token_mismatch_error(expected, owner_token));
            }
            (
                req.owner_token,
                retired_op_watermark,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        };
        g.owner_token = new_fence.0;
        g.retired_op_watermark = new_fence.1;
        g.current_range = new_fence.2.clone();
        g.table_fences.insert(req.table_id, new_fence);
        g.sealed
            .push((req.table_id, req.start_pk.clone(), req.end_pk.clone()));
        g.seal_reqs.push(req.clone());
        g.epoch += 1;
        Ok(g.epoch + 1)
    }
    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let mut g = self.0.lock();
        if req.op_id > 0 {
            let (owner_token, retired_op_watermark, current_range) = g
                .table_fences
                .get(&req.table_id)
                .cloned()
                .unwrap_or((0, 0, None));
            let active = owner_token == req.op_id && req.op_id > retired_op_watermark;
            let already_retired = owner_token == 0
                && retired_op_watermark == req.op_id
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.keep_start_pk && e == &req.keep_end_pk);
            if already_retired {
                return Ok(SplitPurgePage {
                    purged: 0,
                    next_cursor: None,
                    complete: true,
                });
            }
            if !active {
                let actual = if owner_token != 0 {
                    owner_token
                } else {
                    retired_op_watermark
                };
                return Err(split_fence_token_mismatch_error(req.op_id, actual));
            }
        }
        g.purged.push((
            req.table_id,
            req.keep_start_pk.clone(),
            req.keep_end_pk.clone(),
        ));
        if g.purge_pages_remaining > 0 {
            g.purge_pages_remaining -= 1;
            let cursor = format!("purge-cursor-{}", g.purge_pages_remaining).into_bytes();
            return Ok(SplitPurgePage {
                purged: 1,
                next_cursor: Some(cursor),
                complete: false,
            });
        }
        Ok(SplitPurgePage {
            purged: 1,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, s: &TableSchema) -> Result<()> {
        let hook = self.0.lock().on_sync_schema.take();
        if let Some(cb) = hook {
            cb();
        }
        let mut g = self.0.lock();
        if g.fail_sync_schema_tables.contains(&s.id) {
            return Err(Error::Io(std::io::Error::other(
                "simulated primary schema sync failure",
            )));
        }
        if let Some(current) = g.schemas.get(&s.id) {
            current.validate_schema_revision(s)?;
        } else {
            self.1.authorize_schema_install(s)?;
        }
        g.synced.push(s.id);
        g.schemas.insert(s.id, s.clone());
        Ok(())
    }
    fn drop_table_schema(&self, id: TableId) -> Result<()> {
        let mut g = self.0.lock();
        g.dropped.push(id);
        g.schemas.remove(&id);
        g.cdc_emitted.retain(|(tid, _)| *tid != id);
        g.table_fences.remove(&id);
        Ok(())
    }
}

/// Builds a single-node cluster with the background `FailoverReconciler` disabled
/// (`failover_grace_ms = 0`) so tests that stage raw `TableSplitOp` records and invoke
/// `ControllerNode::reconcile_table_splits` explicitly never race background sweeps.
fn build_manual_reconcile_cluster(
    root: &std::path::Path,
    cid: &str,
) -> Result<(
    gamja_controller::config::ControllerConfig,
    gamja_controller::config::ClusterInitOutput,
)> {
    let (mut cfg, init) = build_single_node_cluster(root, cid)?;
    cfg.failover_grace_ms = 0;
    Ok((cfg, init))
}

/// Raises the catalog watermark so this test's tables get the process-unique id `next`: the split
/// in-flight guard is process-global per `TableId` and parallel tests each run a controller, while
/// user ids are always catalog-assigned (#889).
/// Raises the catalog watermark so the next user table gets `USER_TABLE_ID_BASE + next` (#889).
fn reserve_id_floor(node: &ControllerNode, next: u64) -> Result<()> {
    use gamja_controller::store::ControllerCommand;
    let next = USER_TABLE_ID_BASE + next;
    let record = serde_json::from_str(&format!(
        r#"{{"version":"1","name":"_gamja.sqs.test_id_floor","table_id":{},"service":"sqs","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}}}}"#,
        next - 1
    ))
    .map_err(|e| Error::InvalidArgument(e.to_string().into()))?;
    node.consensus()
        .propose(ControllerCommand::ReservePlatformTableIds {
            records: vec![record],
            audit: None,
        })
        .unwrap()
        .into_result()?;
    Ok(())
}

fn sample_spec(name: &str) -> TableSpec {
    de(&format!(
        r#"{{"name":"{name}","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{{"name":"sk","kind":"Number"}}}},"lsis":[],"gsis":[],"vector_indexes":[{{"name":"emb_idx","vector_attr":"embedding","dimension":4,"metric":"Cosine","quantization":"Float32","nlist":4}}],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000}}"#
    ))
}

fn spawn_table_agent(
    admin: &ControllerClient,
    seeds: &[String],
    name: &str,
    rep: ReplicaId,
) -> Result<(Arc<MockTableAgent>, ServerHandle)> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let (cert, kp, cli) = enroll_peer(admin, seeds, PeerRole::Agent, name)?;
    let mut st = sample_agent_status(rep, name, addr, ReplicaRole::Standalone, NodeState::Active);
    st.group_id = None;
    cli.heartbeat(&sample_heartbeat(st))?;
    let mock = Arc::new(MockTableAgent(Mutex::new(TblState::default()), cli));
    let mut scfg = ServerConfig::mtls(addr);
    (scfg.max_connections, scfg.max_workers) = (64, 4);
    let svcs = MultiplexServices::default().with_table(
        TableServices::new(mock.clone())
            .with_vector(mock.clone())
            .with_split(mock.clone()),
    );
    Ok((
        mock,
        start_multiplex_tls(
            scfg,
            svcs,
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            cert.ca_cert_pem.as_bytes(),
        )?,
    ))
}

#[test]
fn table_crud_online_partition_split_rollback_compaction_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "split-test-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, r1, r2) = (
        mk_admin(seeds.clone(), &init)?,
        replica_id(1),
        replica_id(2),
    );
    let ((m1, srv1), (m2, srv2)) = (
        spawn_table_agent(&admin, &seeds, "split-agent-1", r1)?,
        spawn_table_agent(&admin, &seeds, "split-agent-2", r2)?,
    );
    let mocks = BTreeMap::from([(r1, m1.clone()), (r2, m2.clone())]);

    let (s1, s2) = (sample_spec("alpha_orders"), sample_spec("beta_tbl"));
    reserve_id_floor(&node, 10)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: s1.clone(),
        initial_partitions: 1,
    })?;
    let t10 = created.schema.id;
    let c2 = admin.create_table(&CreateTableRequest {
        spec: s2,
        initial_partitions: 2,
    })?;
    c2.directory.validate()?;
    let p1 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 1,
        scope: Default::default(),
    })?;
    let p2 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: p1.last_evaluated_table_name.clone(),
        limit: 10,
        scope: Default::default(),
    })?;
    // Ids come from the controller catalog (#889), never from the caller.
    let expected_schema = TableSpec {
        incarnation: created.schema.incarnation,
        ..s1.clone()
    }
    .into_schema(t10);
    assert!(t10 < c2.schema.id);
    assert!(
        created.schema.incarnation != 0
            && created.schema == expected_schema
            && c2.directory.partitions.len() == 2
            && matches!(
                admin.create_table(&CreateTableRequest {
                    spec: s1,
                    initial_partitions: 1
                }),
                Err(Error::Conflict(_))
            )
            && admin
                .describe_table(&DescribeTableRequest::by_name("alpha_orders"))?
                .directory
                == created.directory
            && p1.tables[0].name == "alpha_orders"
            && p1.last_evaluated_table_name.as_deref() == Some("alpha_orders")
            && p2.tables[0].name == "beta_tbl"
            && p2.last_evaluated_table_name.is_none()
    );

    let part = &created.directory.partitions[0];
    let src_rep = node
        .store()
        .find_replica_group(part.group_id)?
        .unwrap()
        .leader_replica;
    let (src_m, dst_m) = (
        &mocks[&src_rep],
        &mocks[&if src_rep == r1 { r2 } else { r1 }],
    );
    src_m.0.lock().pks = [b"a", b"b", b"m", b"x", b"z"]
        .iter()
        .map(|k| k.to_vec())
        .collect();

    let sreq = |split_key| SplitPartitionRequest {
        table_id: t10,
        partition_id: part.id,
        split_key,
        expected_epoch: Some(1),
    };
    dst_m.0.lock().fail_seal_tables.insert(t10);
    assert!(matches!(
        admin.split_partition(&sreq(None)),
        Err(Error::Conflict(_))
    ));
    assert!(
        admin
            .table_directory(&TableDirectoryRequest::by_id(t10))?
            .epoch
            == 1
            && src_m.0.lock().purged.is_empty()
            && src_m.0.lock().sealed == [(t10, vec![], Some(b"m".to_vec())), (t10, vec![], None)]
    );

    dst_m.0.lock().fail_seal_tables.remove(&t10);
    let (rev0, wcli) = (node.store().raft_meta().revision, mk_admin(seeds, &init)?);
    let watcher = thread::spawn(move || {
        wcli.watch_topology_delta(&WatchTopologyDeltaRequest {
            since_revision: rev0,
            wait_timeout_ms: 5_000,
            max_delta_entries: None,
            snapshot_cursor: None,
        })
    });
    let split = admin.split_partition(&sreq(None))?;
    split.directory.validate()?;
    let sdir = node.store().get_partition_directory(t10)?.unwrap();
    assert!(
        split.epoch == 2
            && split.split_key == b"m"
            && split.lower_partition.end_key.as_deref() == Some(b"m".as_slice())
            && split.upper_partition.start_key == b"m"
            && split.lower_partition.group_id != split.upper_partition.group_id
            && watcher.join().unwrap()?.revision > rev0
            && dst_m.0.lock().imported == 8
            && dst_m.0.lock().sealed == [(t10, b"m".to_vec(), None)]
            && src_m.0.lock().purged == [(t10, vec![], Some(b"m".to_vec()))]
            && sdir.epoch == 2
            && sdir.locate(b"a")?.id == split.lower_partition.id
            && sdir.locate(b"m")?.id == split.upper_partition.id
            && matches!(
                admin.split_partition(&sreq(Some(b"c".to_vec()))),
                Err(Error::Conflict(_))
            )
    );

    let cmp = admin.compact_table_vectors(&CompactVectorsReq {
        table_id: t10,
        index_name: "emb_idx".into(),
        partition_id: None,
    })?;
    let del = admin.delete_table(&DeleteTableRequest::by_name("alpha_orders"))?;
    assert!(
        cmp.compacted_vectors == 24
            && cmp.segment_bytes == 8192
            && src_m.0.lock().compactions.len() == 1
            && dst_m.0.lock().compactions.len() == 1
            && del.deleted
            && del.table_id == t10
            && matches!(
                admin.describe_table(&DescribeTableRequest::by_name("alpha_orders")),
                Err(Error::NotFound)
            )
            && [&m1, &m2].iter().any(|m| m.0.lock().synced.contains(&t10))
            && [&m1, &m2].iter().any(|m| m.0.lock().dropped.contains(&t10))
    );
    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn source_only_split_rejected_fail_closed_without_flip_or_purge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "source-only-reject")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (src_m, srv1) = spawn_table_agent(&admin, &seeds, "solo-agent", replica_id(1))?;

    reserve_id_floor(&node, 612)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("solo_tbl"),
        initial_partitions: 1,
    })?;
    let t612 = created.schema.id;
    let part_id = created.directory.partitions[0].id;

    // Single-node split MUST fail closed before flipping directory or purging the sole copy (B6).
    let err = admin
        .split_partition(&SplitPartitionRequest {
            table_id: t612,
            partition_id: part_id,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        })
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict, got {err:?}"
    );

    let dir_after = admin.table_directory(&TableDirectoryRequest {
        table_id: Some(t612),
        table_name: None,
    })?;
    assert_eq!(dir_after.epoch, 1);
    assert_eq!(dir_after.partitions.len(), 1);
    assert!(
        src_m.0.lock().sealed.is_empty(),
        "source must never be fenced"
    );
    assert!(
        src_m.0.lock().purged.is_empty(),
        "source must never be purged"
    );
    assert!(node.store().get_table_split_op(t612).is_none());

    let _ = srv1.shutdown();
    node.shutdown()
}

#[test]
fn split_outcome_unknown_reconcile_prevents_split_brain_and_permanent_fence() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "b5-reconcile-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(!node.has_background_failover_reconciler());
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    // Table A: simulate OutcomeUnknown where FlipPartitionDirectory DID commit (Purging phase),
    // with multi-page purge continuation remaining (P2).
    reserve_id_floor(&node, 613)?;
    let t_a = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_committed"),
        initial_partitions: 1,
    })?;
    let t613 = t_a.schema.id;
    assert_eq!(t613, TableId(USER_TABLE_ID_BASE + 613));
    let part_a = t_a.directory.partitions[0].clone();
    let src_grp_a = node
        .store()
        .find_replica_group(part_a.group_id)?
        .expect("source group");
    let (src_a, dst_a, dst_rep_a) = if src_grp_a.leader_replica == r1 {
        (&m1, &m2, r2)
    } else {
        (&m2, &m1, r1)
    };
    let target_grp_a = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep_a,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep_a],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let op_a = TableSplitOp {
        op_id: 701,
        owner_token: 701,
        table_id: t613,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_a.clone(),
        source_group_id: part_a.group_id,
        source_leader_replica: src_grp_a.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_a.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    // Persist Preparing -> fence source with owner_token 701 -> commit FlipPartitionDirectory (Purging).
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op_a.clone()),
        })
        .unwrap()
        .into_result()?;
    src_a.seal_split_range(
        &SplitSealReq::conditional(t613, vec![], Some(b"m".to_vec()), 0, 701).with_op_id(701),
    )?;
    let snapshot = encode_table_schema(&node.store().get_table_by_id(t613)?.unwrap())?;
    dst_a.import_range_snapshot(&snapshot, 701)?;
    src_a.0.lock().purge_pages_remaining = 2; // 3 total purge pages required!

    let flipped_dir = PartitionDirectorySnapshot {
        table_id: t613,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part_a.id,
                table_id: t613,
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part_a.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op_a.new_partition_id,
                table_id: t613,
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp_a.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: t613,
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(701),
            directory: Box::new(flipped_dir),
            replica_groups: vec![target_grp_a].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;
    assert_eq!(
        node.store().get_table_split_op(t613).unwrap().phase,
        TableSplitPhase::Purging
    );

    // Reconcile after OutcomeUnknown / failover: MUST resume forward, NEVER unfence source!
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(t613).is_none());
    assert_eq!(src_a.0.lock().owner_token, 0);
    assert_eq!(
        src_a.0.lock().current_range,
        Some((vec![], Some(b"m".to_vec()))),
        "committed split MUST keep source fenced to lower half (no split-brain)"
    );
    assert_eq!(
        src_a.0.lock().purged.len(),
        3,
        "controller must drain all 3 paginated purge batches until complete"
    );
    assert_eq!(
        dst_a.0.lock().current_range,
        Some((b"m".to_vec(), None)),
        "target must be sealed to upper half"
    );

    // Table B: simulate crash/OutcomeUnknown where FlipPartitionDirectory did NOT commit (Preparing).
    let t_b = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_aborted"),
        initial_partitions: 1,
    })?;
    let t614 = t_b.schema.id;
    assert_eq!(t614, TableId(USER_TABLE_ID_BASE + 614));
    let part_b = t_b.directory.partitions[0].clone();
    let src_grp_b = node
        .store()
        .find_replica_group(part_b.group_id)?
        .expect("source group");
    let (src_b, dst_rep_b) = if src_grp_b.leader_replica == r1 {
        (&m1, r2)
    } else {
        (&m2, r1)
    };
    let target_grp_b = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep_b,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep_b],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let op_b = TableSplitOp {
        op_id: 702,
        owner_token: 702,
        table_id: t614,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_b.clone(),
        source_group_id: part_b.group_id,
        source_leader_replica: src_grp_b.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_b,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op_b) })
        .unwrap()
        .into_result()?;
    src_b.seal_split_range(&SplitSealReq::conditional(
        t614,
        vec![],
        Some(b"m".to_vec()),
        0,
        702,
    ))?;

    // Reconcile uncommitted split: MUST abort in Raft and conditionally unfence source (no permanent fence).
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(t614).is_none());
    assert_eq!(src_b.0.lock().owner_token, 0);
    assert_eq!(
        src_b.0.lock().current_range,
        Some((vec![], None)),
        "aborted split must conditionally restore full source range"
    );
    assert_eq!(
        node.store().get_partition_directory(t614)?.unwrap().epoch,
        1
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn delayed_first_source_seal_rejected_after_leader_abort_and_complete() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "delayed-first-seal")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(!node.has_background_failover_reconciler());
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 615)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("delayed_first_seal"),
        initial_partitions: 1,
    })?;
    let t615 = created.schema.id;
    let part = created.directory.partitions[0].clone();
    let src_grp = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let (src_agent, dst_rep) = if src_grp.leader_replica == r1 {
        (&m1, r2)
    } else {
        (&m2, r1)
    };
    let target_grp = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Old leader persists Preparing op 710, then loses leadership BEFORE sending first source seal.
    let op = TableSplitOp {
        op_id: 710,
        owner_token: 710,
        table_id: t615,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part.clone(),
        source_group_id: part.group_id,
        source_leader_replica: src_grp.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op) })
        .unwrap()
        .into_result()?;

    // Source is still unfenced (`owner_token == 0`). New leader reconciles, aborts, retires op 710
    // on source, and completes the Raft operation.
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(t615).is_none());
    assert_eq!(src_agent.0.lock().owner_token, 0);
    assert_eq!(src_agent.0.lock().retired_op_watermark, 710);

    // Delayed first source seal from old leader arrives AFTER Raft op 710 is gone -> MUST FAIL CLOSED!
    let delayed_seal =
        SplitSealReq::conditional(t615, part.start_key.clone(), Some(b"m".to_vec()), 0, 710)
            .with_op_id(710);
    assert!(
        matches!(
            src_agent.seal_split_range(&delayed_seal),
            Err(Error::Conflict(_))
        ),
        "delayed first source seal for retired op 710 must be rejected fail-closed"
    );
    assert_eq!(src_agent.0.lock().owner_token, 0);
    assert_eq!(
        src_agent.0.lock().current_range,
        Some((vec![], None)),
        "source must remain on full directory range [vec![], None)"
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn paused_old_reconciliation_cannot_clobber_subsequent_split_on_old_target() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "paused-reconcile")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(!node.has_background_failover_reconciler());
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 616)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("paused_reconcile_superseded"),
        initial_partitions: 1,
    })?;
    let t616 = created.schema.id;
    let part = created.directory.partitions[0].clone();
    let src_grp = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let (src_agent, dst_agent, dst_rep) = if src_grp.leader_replica == r1 {
        (&m1, &m2, r2)
    } else {
        (&m2, &m1, r1)
    };
    let target_grp = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Split 1 (op 801) commits FlipPartitionDirectory -> Purging.
    let op1 = TableSplitOp {
        op_id: 801,
        owner_token: 801,
        table_id: t616,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part.clone(),
        source_group_id: part.group_id,
        source_leader_replica: src_grp.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op1.clone()),
        })
        .unwrap()
        .into_result()?;
    src_agent.seal_split_range(
        &SplitSealReq::conditional(t616, vec![], Some(b"m".to_vec()), 0, 801).with_op_id(801),
    )?;
    let snapshot = encode_table_schema(&node.store().get_table_by_id(t616)?.unwrap())?;
    dst_agent.import_range_snapshot(&snapshot, 801)?;
    let dir2 = PartitionDirectorySnapshot {
        table_id: t616,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part.id,
                table_id: t616,
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op1.new_partition_id,
                table_id: t616,
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: t616,
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(801),
            directory: Box::new(dir2),
            replica_groups: vec![target_grp].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;

    // Former leader pauses right before reconciling op 801. New leader reconciles & finishes op 801.
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(t616).is_none());
    assert_eq!(dst_agent.0.lock().retired_op_watermark, 801);
    assert_eq!(
        dst_agent.0.lock().current_range,
        Some((b"m".to_vec(), None))
    );

    // New leader starts Split 2 (op 802) on the OLD TARGET (`dst_agent`) -> fences [b"m", b"s").
    dst_agent.seal_split_range(
        &SplitSealReq::conditional(t616, b"m".to_vec(), Some(b"s".to_vec()), 0, 802)
            .with_op_id(802),
    )?;
    assert_eq!(dst_agent.0.lock().owner_token, 802);

    // Former leader resumes paused reconciliation for op 801:
    // 1. Delayed target seal on `dst_agent` MUST fail closed and NEVER overwrite op 802's fence.
    assert!(matches!(
        dst_agent.seal_split_range(&SplitSealReq::target_seal(t616, b"m".to_vec(), None, 801,)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(dst_agent.0.lock().owner_token, 802);
    assert_eq!(
        dst_agent.0.lock().current_range,
        Some((b"m".to_vec(), Some(b"s".to_vec())))
    );
    // 2. Delayed snapshot import for op 801 on `dst_agent` MUST fail closed.
    assert!(matches!(
        dst_agent.import_range_snapshot(&snapshot, 801),
        Err(Error::Conflict(_))
    ));
    // 3. Once `src_agent` starts a newer split op 803, delayed purge for op 801 MUST fail closed.
    src_agent.seal_split_range(
        &SplitSealReq::conditional(t616, vec![], Some(b"f".to_vec()), 0, 803).with_op_id(803),
    )?;
    assert!(matches!(
        src_agent.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: t616,
            keep_start_pk: vec![],
            keep_end_pk: Some(b"m".to_vec()),
            after_row_key: None,
            op_id: 801,
        }),
        Err(Error::Conflict(_))
    ));

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn reconcile_sweep_completes_independent_table_when_earlier_table_fails() -> Result<()> {
    use gamja_controller::{
        consensus::ProposeError,
        store::{ControllerCommand, TableSplitOp, TableSplitPhase},
    };

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "reconcile-independent")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(!node.has_background_failover_reconciler());
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2, r3) = (replica_id(1), replica_id(2), replica_id(3));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;
    let (m3, srv3) = spawn_table_agent(&admin, &seeds, "agent-3", r3)?;

    reserve_id_floor(&node, 617)?;
    let t_a = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_failing_first"),
        initial_partitions: 1,
    })?;
    let t_b = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_healthy_second"),
        initial_partitions: 1,
    })?;
    let tid_a = t_a.schema.id;
    let tid_b = t_b.schema.id;
    assert!(
        tid_a < tid_b,
        "failing table must be visited before healthy table"
    );

    let part_a = t_a.directory.partitions[0].clone();
    let part_b = t_b.directory.partitions[0].clone();
    let target_grp_a = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: r3,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![r3],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let target_grp_b = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: r3,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![r3],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Table A (visited first): Preparing split whose source agent (m1) persistently fails seal RPCs.
    let op_a = TableSplitOp {
        op_id: 901,
        owner_token: 901,
        table_id: tid_a,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_a.clone(),
        source_group_id: part_a.group_id,
        source_leader_replica: r1,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_a,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    // Fence Table A's source and arm the table-scoped seal failure BEFORE persisting op_a.
    m1.seal_split_range(
        &SplitSealReq::conditional(tid_a, vec![], Some(b"m".to_vec()), 0, 901).with_op_id(901),
    )?;
    m1.0.lock().fail_seal_tables.insert(tid_a);
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op_a) })
        .unwrap()
        .into_result()?;

    // Table B (visited second): Committed Purging split on independent healthy agents (m2 -> m3).
    let op_b = TableSplitOp {
        op_id: 902,
        owner_token: 902,
        table_id: tid_b,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_b.clone(),
        source_group_id: part_b.group_id,
        source_leader_replica: r2,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_b.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op_b.clone()),
        })
        .unwrap()
        .into_result()?;
    m2.seal_split_range(
        &SplitSealReq::conditional(tid_b, vec![], Some(b"m".to_vec()), 0, 902).with_op_id(902),
    )?;
    let snapshot = encode_table_schema(&node.store().get_table_by_id(tid_b)?.unwrap())?;
    m3.import_range_snapshot(&snapshot, 902)?;
    let flipped_dir_b = PartitionDirectorySnapshot {
        table_id: tid_b,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part_b.id,
                table_id: tid_b,
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part_b.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op_b.new_partition_id,
                table_id: tid_b,
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp_b.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: tid_b,
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(902),
            directory: Box::new(flipped_dir_b),
            replica_groups: vec![target_grp_b].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;

    // Sweep must reconcile Table B despite Table A failing, retain Table A's durable op,
    // and return an aggregate error naming Table A and its error.
    let err = node
        .reconcile_table_splits()
        .expect_err("sweep must report Table A's failure");
    let ProposeError::Other(err) = err else {
        panic!("expected ProposeError::Other(..), got {err:?}");
    };
    let rendered = err.to_string();
    assert!(rendered.contains(&format!("table {tid_a}")), "{rendered}");
    assert!(rendered.contains("simulated seal failure"), "{rendered}");
    assert!(rendered.contains("reconciled 1"), "{rendered}");

    // Table B finished completely in the same sweep.
    assert!(node.store().get_table_split_op(tid_b).is_none());
    assert_eq!(m2.0.lock().owner_token, 0);
    assert_eq!(
        m2.0.lock().current_range,
        Some((vec![], Some(b"m".to_vec())))
    );
    assert_eq!(m3.0.lock().current_range, Some((b"m".to_vec(), None)));

    // Table A retained its durable state for retry.
    assert_eq!(
        node.store()
            .get_table_split_op(tid_a)
            .expect("failed op must remain durable for retry")
            .phase,
        TableSplitPhase::Aborting
    );

    // Once Table A's source recovers, a subsequent sweep finishes it cleanly.
    m1.0.lock().fail_seal_tables.remove(&tid_a);
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(tid_a).is_none());
    assert_eq!(m1.0.lock().owner_token, 0);
    assert_eq!(m1.0.lock().current_range, Some((vec![], None)));

    let _ = (srv1.shutdown(), srv2.shutdown(), srv3.shutdown());
    node.shutdown()
}

#[test]
fn reconcile_sweep_table_scoped_seal_failure_completes_sibling_table_on_same_agent() -> Result<()> {
    use gamja_controller::{
        consensus::ProposeError,
        store::{ControllerCommand, TableSplitOp, TableSplitPhase},
    };

    // Default single-node config runs the background FailoverReconciler (which races explicit
    // sweeps), whereas manual-reconcile clusters deterministically disable it.
    let default_dir = tempfile::tempdir()?;
    let (default_cfg, _) = build_single_node_cluster(default_dir.path(), "default-bg-reconciler")?;
    let default_node = ControllerNode::start(default_cfg)?;
    assert!(
        default_node.has_background_failover_reconciler(),
        "default cluster config must run the background failover reconciler"
    );
    default_node.shutdown()?;

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "reconcile-shared-agent")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    assert!(
        !node.has_background_failover_reconciler(),
        "manual-reconcile cluster must disable the background failover reconciler"
    );
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 619)?;
    let t_a = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_shared_failing_first"),
        initial_partitions: 1,
    })?;
    let t_b = admin.create_table(&CreateTableRequest {
        spec: sample_spec("reconcile_shared_healthy_second"),
        initial_partitions: 1,
    })?;
    let tid_a = t_a.schema.id;
    let tid_b = t_b.schema.id;
    assert!(tid_a < tid_b);

    let part_a = t_a.directory.partitions[0].clone();
    let part_b = t_b.directory.partitions[0].clone();
    let target_grp_a = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: r2,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![r2],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let target_grp_b = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: r2,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![r2],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Commit higher TableId (Table B) FIRST in Raft to prove sweep order is sorted by TableId
    // rather than insertion order, while both tables share source agent m1.
    let op_b = TableSplitOp {
        op_id: 912,
        owner_token: 912,
        table_id: tid_b,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_b.clone(),
        source_group_id: part_b.group_id,
        source_leader_replica: r1,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_b.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    m1.seal_split_range(
        &SplitSealReq::conditional(tid_b, vec![], Some(b"m".to_vec()), 0, 912).with_op_id(912),
    )?;
    let snapshot = encode_table_schema(&node.store().get_table_by_id(tid_b)?.unwrap())?;
    m2.import_range_snapshot(&snapshot, 912)?;
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op_b.clone()),
        })
        .unwrap()
        .into_result()?;
    let flipped_dir_b = PartitionDirectorySnapshot {
        table_id: tid_b,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part_b.id,
                table_id: tid_b,
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part_b.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op_b.new_partition_id,
                table_id: tid_b,
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp_b.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: tid_b,
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(912),
            directory: Box::new(flipped_dir_b),
            replica_groups: vec![target_grp_b].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;

    // Stage lower TableId (Table A) SECOND on the same source agent m1, with seal failure scoped
    // exclusively to tid_a.
    let op_a = TableSplitOp {
        op_id: 911,
        owner_token: 911,
        table_id: tid_a,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part_a.clone(),
        source_group_id: part_a.group_id,
        source_leader_replica: r1,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_a,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    m1.seal_split_range(
        &SplitSealReq::conditional(tid_a, vec![], Some(b"m".to_vec()), 0, 911).with_op_id(911),
    )?;
    m1.0.lock().fail_seal_tables.insert(tid_a);
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op_a) })
        .unwrap()
        .into_result()?;

    // Persisted ops must iterate in deterministic ascending TableId order regardless of commit order.
    let listed_ids: Vec<TableId> = node
        .store()
        .list_table_split_ops()
        .into_iter()
        .map(|op| op.table_id)
        .collect();
    assert_eq!(listed_ids, vec![tid_a, tid_b]);

    let err = node
        .reconcile_table_splits()
        .expect_err("sweep must report Table A's table-scoped seal failure");
    let ProposeError::Other(err) = err else {
        panic!("expected ProposeError::Other(..), got {err:?}");
    };
    let rendered = err.to_string();
    assert!(rendered.contains(&format!("table {tid_a}")), "{rendered}");
    assert!(rendered.contains("simulated seal failure"), "{rendered}");
    assert!(rendered.contains("reconciled 1"), "{rendered}");

    // Table B completed on shared source agent m1 despite Table A failing on m1.
    assert!(node.store().get_table_split_op(tid_b).is_none());
    assert_eq!(
        m1.0.lock().table_fences.get(&tid_b).cloned(),
        Some((0, 912, Some((vec![], Some(b"m".to_vec())))))
    );
    assert_eq!(
        m2.0.lock().table_fences.get(&tid_b).cloned(),
        Some((0, 912, Some((b"m".to_vec(), None))))
    );
    assert_eq!(
        node.store()
            .get_table_split_op(tid_a)
            .expect("Table A op must remain durable for retry")
            .phase,
        TableSplitPhase::Aborting
    );

    // Clearing Table A's fault allows the follow-up sweep to finish Table A cleanly.
    m1.0.lock().fail_seal_tables.remove(&tid_a);
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(tid_a).is_none());
    assert_eq!(
        m1.0.lock().table_fences.get(&tid_a).cloned(),
        Some((0, 911, Some((vec![], None))))
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn schema_publication_recovers_a_primary_that_missed_initial_create_fanout() -> Result<()> {
    use contracts::{controller::ReplicaGroupRecord, replication::AuthorityTerm};
    use gamja_controller::store::ControllerCommand;
    use transport::control::UpdateTableSchemaRequest;

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "initial-schema-recovery")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let restart_cfg = cfg.clone();
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 704)?;
    let tid = node.store().allocate_user_table_id()?;
    let mut spec = sample_spec("missed_initial_fanout");
    spec.incarnation = allocate_table_incarnation();
    let schema = spec.into_schema(tid);
    // Commit the same CreateTable command as the HTTP handler, with a fixed
    // four-partition directory spanning two distinct primaries, so the
    // interrupted fan-out is deterministic rather than placement-dependent.
    let groups = [r1, r2].map(|leader_replica| {
        Ok::<_, Error>(ReplicaGroupRecord {
            group_id: node.store().allocate_replica_group_id()?,
            leader_replica,
            term: AuthorityTerm(1),
            members: vec![leader_replica],
            erasure: None,
            last_promotion_ms: 1000,
            sub_quorum_fail_closed: false,
        })
    });
    let [g1, g2] = groups;
    let (g1, g2) = (g1?, g2?);
    let base_pid = node.store().allocate_partition_id().get();
    let bounds = [vec![], b"a".to_vec(), b"m".to_vec(), b"z".to_vec()];
    let directory = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: bounds
            .iter()
            .enumerate()
            .map(|(i, start)| PartitionRange {
                id: PartitionId(base_pid + i as u64),
                table_id: tid,
                start_key: start.clone(),
                end_key: bounds.get(i + 1).cloned(),
                group_id: if i < 2 { g1.group_id } else { g2.group_id },
                epoch: 1,
            })
            .collect(),
    };
    node.consensus()
        .propose(ControllerCommand::CreateTable {
            schema: Box::new(schema.clone()),
            directory: Box::new(directory.clone()),
            replica_groups: vec![g1, g2],
            audit: None,
        })
        .unwrap()
        .into_result()?;
    // Simulate the post-commit initial synchronization: one primary installs
    // v0, the other is unavailable before it can install any descriptor.
    m2.0.lock().fail_sync_schema_tables.insert(tid);
    m1.sync_table_schema(&schema)?;
    assert!(matches!(m2.sync_table_schema(&schema), Err(Error::Io(_))));
    assert_eq!(m1.0.lock().schemas.get(&tid), Some(&schema));
    assert!(!m2.0.lock().schemas.contains_key(&tid));
    let described = admin.describe_table(&DescribeTableRequest::by_id(tid))?;
    assert_eq!(described.schema, schema);
    assert_eq!(described.directory, directory);

    // While the second primary is still down, the enable request stages v1
    // and reaches only the first primary. The catalog stays at v0.
    let enable = UpdateTableSchemaRequest {
        table_id: tid,
        expected_schema_version: 0,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1_700_000_004_000,
        }),
    };
    assert!(admin.update_table_schema(&enable).is_err());
    let pending = node.store().get_table_schema_publication(tid).unwrap();
    assert_eq!(pending.target_schema.schema_version, 1);
    assert_eq!(m1.0.lock().schemas.get(&tid), Some(&pending.target_schema));
    assert!(!m2.0.lock().schemas.contains_key(&tid));
    assert_eq!(
        admin
            .describe_table(&DescribeTableRequest::by_id(tid))?
            .schema,
        schema
    );

    // The pending target and the committed incarnation survive restart.
    node.shutdown()?;
    let node = ControllerNode::start(restart_cfg)?;
    let admin = mk_admin(seeds, &init)?;
    assert_eq!(
        node.store().get_table_schema_publication(tid),
        Some(pending.clone())
    );

    // On recovery the controller sends the positive target, not a stale v0
    // create. The catalog lifecycle check permits the missing installation,
    // and reconciliation can finish without a client retry.
    m2.0.lock().fail_sync_schema_tables.remove(&tid);
    gamja_controller::failover::reconcile_once(node.consensus())?;
    assert!(node.store().get_table_schema_publication(tid).is_none());
    let enabled = admin
        .describe_table(&DescribeTableRequest::by_id(tid))?
        .schema;
    assert_eq!(enabled, pending.target_schema);
    assert!(enabled.stream_enabled());
    for agent in [&m1, &m2] {
        assert_eq!(agent.0.lock().schemas.get(&tid), Some(&enabled));
    }
    assert_eq!(m2.0.lock().synced, vec![tid]);

    // Future updates are no longer blocked by the recovered publication.
    let disabled = admin
        .update_table_schema(&UpdateTableSchemaRequest {
            table_id: tid,
            expected_schema_version: 1,
            update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: false,
                view_type: None,
                label_ms: 0,
            }),
        })?
        .schema;
    assert_eq!(disabled.schema_version, 2);
    assert!(!disabled.stream_enabled());
    assert!(node.store().get_table_schema_publication(tid).is_none());
    assert!(admin.delete_table(&DeleteTableRequest::by_id(tid))?.deleted);
    for agent in [&m1, &m2] {
        assert!(matches!(
            agent.sync_table_schema(&enabled),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            agent.sync_table_schema(&schema),
            Err(Error::NotFound)
        ));
        assert!(!agent.0.lock().schemas.contains_key(&tid));
    }
    srv1.shutdown()?;
    srv2.shutdown()?;
    node.shutdown()
}

#[test]
fn schema_publication_recovers_across_partial_fanout_and_controller_restart() -> Result<()> {
    use gamja_controller::store::ControllerCommand;
    use transport::control::UpdateTableSchemaRequest;

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "schema-pub-recovery")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let restart_cfg = cfg.clone();
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 701)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("multi_part_stream_recovery"),
        initial_partitions: 1,
    })?;
    let tid = created.schema.id;
    let split = admin.split_partition(&SplitPartitionRequest {
        table_id: tid,
        partition_id: created.directory.partitions[0].id,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    assert_eq!(split.directory.partitions.len(), 2);
    assert_ne!(
        split.directory.partitions[0].group_id,
        split.directory.partitions[1].group_id
    );
    assert_eq!(m1.0.lock().schemas.get(&tid).unwrap().schema_version, 0);
    assert_eq!(m2.0.lock().schemas.get(&tid).unwrap().schema_version, 0);

    // Part A: Partial fan-out failure (m2 fails sync_table_schema while m1 succeeds).
    m2.0.lock().fail_sync_schema_tables.insert(tid);
    let enable_req = UpdateTableSchemaRequest {
        table_id: tid,
        expected_schema_version: 0,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewAndOldImages),
            label_ms: 1_700_000_001_000,
        }),
    };
    assert!(admin.update_table_schema(&enable_req).is_err());

    // Catalog MUST NOT report streams enabled while m2 still runs v0; pending pub is durable.
    let described = admin.describe_table(&DescribeTableRequest {
        table_id: Some(tid),
        table_name: None,
    })?;
    assert_eq!(described.schema.schema_version, 0);
    assert!(!described.schema.stream_enabled());
    let pending = node
        .store()
        .get_table_schema_publication(tid)
        .expect("pending schema publication must remain durable after partial fan-out");
    assert_eq!(pending.target_schema.schema_version, 1);
    assert_eq!(m2.0.lock().schemas.get(&tid).unwrap().schema_version, 0);

    // Recover m2 with NO client retry: autonomous failover reconciler converges all primaries.
    m2.0.lock().fail_sync_schema_tables.remove(&tid);
    gamja_controller::failover::reconcile_once(node.consensus())?;
    assert!(node.store().get_table_schema_publication(tid).is_none());
    let described = admin.describe_table(&DescribeTableRequest {
        table_id: Some(tid),
        table_name: None,
    })?;
    assert_eq!(described.schema.schema_version, 1);
    assert!(described.schema.stream_enabled());
    assert_eq!(m1.0.lock().schemas.get(&tid).unwrap().schema_version, 1);
    assert_eq!(m2.0.lock().schemas.get(&tid).unwrap().schema_version, 1);

    let put_pk = |agent: &Arc<MockTableAgent>, pk: &str| -> Result<()> {
        agent.put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::N("1".into())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    };
    put_pk(&m1, "p1-after-partial")?;
    put_pk(&m2, "p2-after-partial")?;
    assert_eq!(
        m1.0.lock().cdc_emitted,
        vec![(tid, "p1-after-partial".to_owned())]
    );
    assert_eq!(
        m2.0.lock().cdc_emitted,
        vec![(tid, "p2-after-partial".to_owned())]
    );

    // Part B: Partial disable must withdraw the advertised stream before either
    // primary stops emitting. The still-enabled primary may emit extra records
    // until autonomous recovery, but no advertised stream can lose a record.
    let disable_req = UpdateTableSchemaRequest {
        table_id: tid,
        expected_schema_version: 1,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: false,
            view_type: None,
            label_ms: 0,
        }),
    };
    let first_group = node
        .store()
        .find_replica_group(split.directory.partitions[0].group_id)?
        .unwrap();
    let (first, second) = if first_group.leader_replica == r1 {
        (&m1, &m2)
    } else {
        (&m2, &m1)
    };
    first.0.lock().cdc_emitted.clear();
    second.0.lock().cdc_emitted.clear();
    put_pk(first, "first-before-disable")?;
    put_pk(second, "second-before-disable")?;
    second.0.lock().fail_sync_schema_tables.insert(tid);
    assert!(admin.update_table_schema(&disable_req).is_err());
    let disabled = admin.describe_table(&DescribeTableRequest {
        table_id: Some(tid),
        table_name: None,
    })?;
    assert_eq!(disabled.schema.schema_version, 2);
    assert!(!disabled.schema.stream_enabled());
    assert_eq!(
        node.store()
            .get_table_schema_publication(tid)
            .unwrap()
            .target_schema,
        disabled.schema
    );
    assert_eq!(first.0.lock().schemas.get(&tid).unwrap().schema_version, 2);
    assert_eq!(second.0.lock().schemas.get(&tid).unwrap().schema_version, 1);

    // An expected version of 1 is already stale, even though the v2 fan-out
    // remains pending. Reject it before any primary receives another RPC.
    let synced = first.0.lock().synced.len();
    assert!(matches!(
        admin.update_table_schema(&disable_req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(first.0.lock().synced.len(), synced);

    put_pk(first, "first-during-disable")?;
    put_pk(second, "second-during-disable")?;
    assert_eq!(
        first.0.lock().cdc_emitted,
        vec![(tid, "first-before-disable".into())]
    );
    assert_eq!(
        second.0.lock().cdc_emitted,
        vec![
            (tid, "second-before-disable".into()),
            (tid, "second-during-disable".into())
        ]
    );

    second.0.lock().fail_sync_schema_tables.remove(&tid);
    gamja_controller::failover::reconcile_once(node.consensus())?;
    assert!(node.store().get_table_schema_publication(tid).is_none());
    assert_eq!(first.0.lock().schemas.get(&tid).unwrap().schema_version, 2);
    assert_eq!(second.0.lock().schemas.get(&tid).unwrap().schema_version, 2);
    put_pk(first, "first-after-disable")?;
    put_pk(second, "second-after-disable")?;
    assert_eq!(
        first.0.lock().cdc_emitted,
        vec![(tid, "first-before-disable".into())]
    );
    assert_eq!(
        second.0.lock().cdc_emitted,
        vec![
            (tid, "second-before-disable".into()),
            (tid, "second-during-disable".into())
        ]
    );

    // Part C: Controller restart right after Raft commit of UpdateTableSchema before fan-out.
    m1.0.lock().cdc_emitted.clear();
    m2.0.lock().cdc_emitted.clear();

    // Commit UpdateTableSchema (v2 -> v3 enable) in Raft, then shut down controller before fan-out.
    node.consensus()
        .propose(ControllerCommand::UpdateTableSchema {
            table_id: tid,
            expected_schema_version: 2,
            update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 1_700_000_002_000,
            }),
        })
        .unwrap()
        .into_result()?;
    assert!(node.store().get_table_schema_publication(tid).is_some());
    assert_eq!(m1.0.lock().schemas.get(&tid).unwrap().schema_version, 2);
    assert_eq!(m2.0.lock().schemas.get(&tid).unwrap().schema_version, 2);

    node.shutdown()?;
    let node2 = ControllerNode::start(restart_cfg)?;
    let admin2 = mk_admin(seeds, &init)?;
    // Restarted controller reloads the durable pending publication without reporting v3 active yet.
    assert_eq!(
        node2
            .store()
            .get_table_schema_publication(tid)
            .expect("pending publication must survive controller restart")
            .target_schema
            .schema_version,
        3
    );
    let before_reconcile = admin2.describe_table(&DescribeTableRequest {
        table_id: Some(tid),
        table_name: None,
    })?;
    assert_eq!(before_reconcile.schema.schema_version, 2);
    assert!(!before_reconcile.schema.stream_enabled());

    // Autonomous reconciliation on the restarted leader converges all primaries with no retry.
    gamja_controller::failover::reconcile_once(node2.consensus())?;
    assert!(node2.store().get_table_schema_publication(tid).is_none());
    let after_reconcile = admin2.describe_table(&DescribeTableRequest {
        table_id: Some(tid),
        table_name: None,
    })?;
    assert_eq!(after_reconcile.schema.schema_version, 3);
    assert!(after_reconcile.schema.stream_enabled());
    assert_eq!(m1.0.lock().schemas.get(&tid).unwrap().schema_version, 3);
    assert_eq!(m2.0.lock().schemas.get(&tid).unwrap().schema_version, 3);

    put_pk(&m1, "p1-after-restart")?;
    put_pk(&m2, "p2-after-restart")?;
    assert_eq!(
        m1.0.lock().cdc_emitted,
        vec![(tid, "p1-after-restart".to_owned())]
    );
    assert_eq!(
        m2.0.lock().cdc_emitted,
        vec![(tid, "p2-after-restart".to_owned())]
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node2.shutdown()
}

#[test]
fn delayed_schema_publication_cannot_recreate_deleted_table() -> Result<()> {
    use transport::control::UpdateTableSchemaRequest;

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "schema-pub-delete")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (agent, srv) = spawn_table_agent(&admin, &seeds, "agent-1", replica_id(1))?;
    reserve_id_floor(&node, 703)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("publication_delete"),
        initial_partitions: 1,
    })?;
    let tid = created.schema.id;
    let deleting_admin = mk_admin(seeds, &init)?;
    let delete_result = Arc::new(Mutex::new(None));
    let observed_delete = Arc::clone(&delete_result);
    agent.0.lock().on_sync_schema = Some(Box::new(move || {
        *observed_delete.lock() = Some(deleting_admin.delete_table(&DeleteTableRequest {
            table_id: Some(tid),
            table_name: None,
        }));
    }));

    // Pause the already-sent publication RPC before the agent applies it,
    // commit DeleteTable and drop its local schema, then resume that stale RPC.
    let result = admin.update_table_schema(&UpdateTableSchemaRequest {
        table_id: tid,
        expected_schema_version: 0,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1_700_000_003_000,
        }),
    });
    assert!(
        delete_result
            .lock()
            .take()
            .expect("delete hook ran")?
            .deleted
    );
    assert!(matches!(result, Err(Error::NotFound)));
    assert!(node.store().get_table_by_id(tid)?.is_none());
    assert!(node.store().get_table_schema_publication(tid).is_none());
    gamja_controller::failover::reconcile_once(node.consensus())?;
    let state = agent.0.lock();
    assert_eq!(state.dropped, vec![tid]);
    assert!(!state.schemas.contains_key(&tid));
    assert!(!state.table_fences.contains_key(&tid));
    assert!(state.cdc_emitted.iter().all(|(id, _)| *id != tid));
    drop(state);
    srv.shutdown()?;
    node.shutdown()
}

#[test]
fn overlapping_split_and_stream_enable_fenced_across_pre_begin_and_pre_flip_windows() -> Result<()>
{
    use transport::control::UpdateTableSchemaRequest;

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_manual_reconcile_cluster(dir.path(), "split-schema-fence")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    reserve_id_floor(&node, 702)?;
    let created = admin.create_table(&CreateTableRequest {
        spec: sample_spec("overlap_split_stream"),
        initial_partitions: 1,
    })?;
    let tid = created.schema.id;
    let part = created.directory.partitions[0].clone();
    let src_grp = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let (src_agent, dst_agent) = if src_grp.leader_replica == r1 {
        (&m1, &m2)
    } else {
        (&m2, &m1)
    };
    src_agent.0.lock().pks = vec![b"a".to_vec(), b"m".to_vec(), b"z".to_vec()];

    // Window 1 (pre-Begin): stream enable commits AFTER split read schema v0 and BEFORE
    // BeginTableSplit proposes -> BeginTableSplit MUST fail closed with Conflict!
    let admin_pre_begin = mk_admin(seeds.clone(), &init)?;
    let pre_begin_res = Arc::new(Mutex::new(None));
    let pre_begin_res_cb = Arc::clone(&pre_begin_res);
    src_agent.0.lock().on_find_median = Some(Box::new(move || {
        let res = admin_pre_begin.update_table_schema(&UpdateTableSchemaRequest {
            table_id: tid,
            expected_schema_version: 0,
            update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 1_700_000_010_000,
            }),
        });
        *pre_begin_res_cb.lock() = Some(res);
    }));
    let split_err = admin
        .split_partition(&SplitPartitionRequest {
            table_id: tid,
            partition_id: part.id,
            split_key: None,
            expected_epoch: Some(1),
        })
        .expect_err("split with stale pre-Begin schema revision must fail closed");
    assert!(
        matches!(split_err, Error::Conflict(_)),
        "expected Conflict on pre-Begin schema change, got {split_err:?}"
    );
    let enabled_reply = pre_begin_res
        .lock()
        .take()
        .expect("pre-Begin hook must have fired")?;
    assert_eq!(enabled_reply.schema.schema_version, 1);
    assert!(enabled_reply.schema.stream_enabled());
    assert!(node.store().get_table_split_op(tid).is_none());
    assert!(!dst_agent.0.lock().schemas.contains_key(&tid));

    // Window 2 (pre-Flip): BeginTableSplit commits at v1 (enabled); overlapping UpdateTableSchema
    // during warm-copy MUST be fenced with Conflict, and BOTH resulting partitions must hold v1!
    let admin_pre_flip = mk_admin(seeds, &init)?;
    let pre_flip_res = Arc::new(Mutex::new(None));
    let pre_flip_res_cb = Arc::clone(&pre_flip_res);
    src_agent.0.lock().on_export = Some(Box::new(move || {
        let res = admin_pre_flip.update_table_schema(&UpdateTableSchemaRequest {
            table_id: tid,
            expected_schema_version: 1,
            update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: false,
                view_type: None,
                label_ms: 0,
            }),
        });
        *pre_flip_res_cb.lock() = Some(res);
    }));

    let split_ok = admin.split_partition(&SplitPartitionRequest {
        table_id: tid,
        partition_id: part.id,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    assert_eq!(split_ok.epoch, 2);
    assert_eq!(split_ok.directory.partitions.len(), 2);

    let overlap_err = pre_flip_res
        .lock()
        .take()
        .expect("pre-Flip hook must have fired")
        .expect_err("UpdateTableSchema during active split must fail closed");
    assert!(
        matches!(overlap_err, Error::Conflict(_)),
        "expected Conflict during active split, got {overlap_err:?}"
    );

    // Both lower (src_agent) and upper (dst_agent) partitions MUST have v1 enabled and emit CDC.
    let src_schema = src_agent.0.lock().schemas.get(&tid).cloned().unwrap();
    let dst_schema = dst_agent.0.lock().schemas.get(&tid).cloned().unwrap();
    assert_eq!(src_schema.schema_version, 1);
    assert!(src_schema.stream_enabled());
    assert_eq!(dst_schema.schema_version, 1);
    assert!(dst_schema.stream_enabled());

    src_agent.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("a-lower".into())),
            ("sk".into(), AttributeValue::N("1".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    dst_agent.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("z-upper".into())),
            ("sk".into(), AttributeValue::N("2".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(
        src_agent.0.lock().cdc_emitted,
        vec![(tid, "a-lower".to_owned())]
    );
    assert_eq!(
        dst_agent.0.lock().cdc_emitted,
        vec![(tid, "z-upper".to_owned())]
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}
