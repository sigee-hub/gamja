use super::{item, key, user_schema};
use crate::{
    lifecycle::ApprovalWorkers, runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::TableRuntimeConfig,
};
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    table::*,
};
use gateway_kit::ShutdownSignal;
use model::{Error, Result};
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, approval::Runtime};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier, slab::SlabFabric};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use table::{
    engine::{
        TableEngine,
        hybrid::codec::{SparseDocRecord, SparseIndexMeta},
    },
    keys,
    workers::TtlReaper,
};

const GROUP: ReplicaGroupId = ReplicaGroupId([81; 16]);
const BATCH: usize = 64;
const GSI_ROWS: usize = 2 * BATCH;
const LEGACY_INDEXES: [&str; 4] = ["terms-a", "terms-b", "terms-c", "terms-d"];

struct Replica {
    router: Arc<MicroStoreRouter>,
    fabric: Arc<SlabFabric>,
    root: Arc<Runtime>,
    applier: Arc<ReplicaApplier>,
    id: ReplicaId,
}

impl Replica {
    fn open(dir: &Path, number: u8) -> Result<Self> {
        let dir = dir.join(format!("replica-{number}"));
        std::fs::create_dir_all(&dir)?;
        let fabric = Arc::new(SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits: volume::Limits {
                    max_write_operations: 1024,
                    ..volume::Limits::default()
                },
                ..MicroStoreConfig::default()
            },
            vec![DiskSpec {
                disk_id: "budget-disk".into(),
                control_path: dir.join("disk.img"),
                devices: Vec::new(),
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            32 << 20,
            Some(fabric.clone()),
        )?);
        assert_eq!(router.shards().len(), 4);
        router.install_shard_replication_router();
        let shard = router.primary_shard();
        let root = shard.runtime().clone();
        let id = ReplicaId([number; 16]);
        let applier = Arc::new(ReplicaApplier::new(
            GROUP,
            id,
            root.clone(),
            Arc::new(shard.repl_state()),
            Arc::new(shard.open_catchup_log(dir.join("log"), 4 << 20)?),
        )?);
        Ok(Self {
            router,
            fabric,
            root,
            applier,
            id,
        })
    }

    fn start_workers(&self) -> Result<ApprovalWorkers> {
        // Requests use shard 3. Keep the root's replicated journal held for inspection.
        let shard = self.router.shard_by_id(3).unwrap();
        ApprovalWorkers::start(&[(shard.owner.as_ref(), 1)])
    }

    fn tables(&self) -> MicroStoreTableRouter {
        MicroStoreTableRouter::new(
            self.router.clone(),
            TableRuntimeConfig::default(),
            self.fabric.clone(),
            None,
        )
    }

    fn table_id(&self, start: u64) -> Result<TableId> {
        for n in start..start + 1000 {
            if self
                .router
                .shard_for_key_healthy(&n.to_be_bytes())?
                .shard_id
                == 3
            {
                return Ok(TableId(n));
            }
        }
        panic!("no table route found to secondary shard");
    }

    fn peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: format!("replica-{}", self.id.0[0]),
            client: self.applier.clone(),
        }
    }

    fn snapshot(&self) -> Result<volume::Snapshot> {
        self.router.shard_by_id(3).unwrap().raw_store().snapshot()
    }

    fn commit_through(&self, order: u64) -> Result<()> {
        let log = self.applier.replicated_log();
        let deadline = Instant::now() + Duration::from_secs(5);
        let signal = ShutdownSignal::new();
        // The quorum can commit while the other peer is still appending the final entry.
        while log.last_log()?.order < order {
            assert!(
                Instant::now() < deadline,
                "replica {:?} did not receive order {order}",
                self.id
            );
            signal.wait_timeout(Duration::from_millis(5));
        }
        log.commit_through(order)?;
        Ok(())
    }
}

fn batch(table_id: TableId, items: Vec<Item>) -> BatchWriteReq {
    BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id,
            ops: items.into_iter().map(BatchWriteOp::Put).collect(),
        }],
    }
}

fn mixed_batch(replica: &Replica, table_id: TableId) -> Result<u64> {
    let tables = replica.tables();
    let mut schema = user_schema(table_id, "page-budget-batch");
    // Each sparse index materializes 32 distinct posting buckets and two metadata keys.
    // Four indexes alone exceed the page bound for this one item.
    schema.sparse_indexes = (0..4)
        .map(|n| SparseIndexSpec {
            name: format!("sparse-{n}"),
            attribute: "terms".into(),
            metric: SparseMetric::DotProduct,
            tokenizer: SparseTokenizerMode::PreTokenizedSparse,
        })
        .collect();
    tables.create_table_with_id(&schema)?;
    let mut rejected = item("oversized", "rejected");
    rejected.insert(
        "terms".into(),
        AttributeValue::SparseVector((0..keys::SPARSE_EXTENT_BUCKETS).map(|n| (n, 1.0)).collect()),
    );
    let baseline = replica.root.last_order();
    let response = tables.batch_write(&batch(
        table_id,
        vec![item("left", "ok"), rejected.clone(), item("right", "ok")],
    ))?;
    assert_eq!(response.unprocessed, batch(table_id, vec![rejected]).tables);
    let err = tables
        .batch_write(&BatchWriteReq {
            tables: response.unprocessed,
        })
        .expect_err("singleton must map to the gateway's ValidationException");
    assert!(matches!(err, Error::InvalidArgument(msg)
        if msg.contains("too large for a history-bearing write") && msg.contains("oversized")));
    assert_eq!(replica.root.last_order(), baseline + 2);
    Ok(baseline)
}

fn assert_mixed_log(replica: &Replica, table_id: TableId, baseline: u64) -> Result<()> {
    let journal = replica
        .root
        .read_replicated_log(baseline, None, 2, 32 << 10, true)?;
    assert_eq!(journal.entries.len(), 2);
    for (entry, neighbor) in journal.entries.iter().zip(["left", "right"]) {
        let payload = entry.payload.as_deref().expect("requested journal payload");
        let ops = decode_tkv1_ops(payload, &Tkv1Limits::default(), |_| true)?;
        let neighbor_key = keys::row_key(table_id, &key(neighbor))?;
        assert!(
            ops.iter()
                .any(|op| matches!(op, TableKvOp::Put(k, _) if *k == neighbor_key))
        );
        assert!(
            !payload
                .windows(b"oversized".len())
                .any(|window| window == b"oversized")
        );
    }
    Ok(())
}

fn assert_mixed_contents(replica: &Replica, table_id: TableId) -> Result<()> {
    let snap = replica.snapshot()?;
    assert_eq!(
        snap.scan_prefix(&keys::row_prefix(table_id)?, None, 3)?
            .entries
            .len(),
        2
    );
    for neighbor in ["left", "right"] {
        assert!(
            snap.get(&keys::row_key(table_id, &key(neighbor))?)?
                .is_some()
        );
    }
    assert!(
        snap.get(&keys::row_key(table_id, &key("oversized"))?)?
            .is_none()
    );
    for n in 0..4 {
        let index = keys::deterministic_index_id(&format!("sparse-{n}"));
        assert!(
            snap.get(&keys::sparse_meta_key(table_id, index)?)?
                .is_none()
        );
        for bucket in 0..keys::SPARSE_EXTENT_BUCKETS {
            assert!(
                snap.get(&keys::sparse_extent_key(table_id, index, bucket)?)?
                    .is_none()
            );
        }
    }
    Ok(())
}

fn seed_gsi(replica: &Replica, table_id: TableId) -> Result<usize> {
    let tables = replica.tables();
    let mut schema = user_schema(table_id, "page-budget-gsi");
    schema.gsis = [("by-first", "first"), ("by-second", "second")]
        .into_iter()
        .map(|(name, attr)| GlobalSecondaryIndex {
            name: name.into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: attr.into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::KeysOnly,
        })
        .collect();
    tables.create_table_with_id(&schema)?;
    for start in (0..GSI_ROWS).step_by(16) {
        let items = (start..start + 16)
            .map(|n| {
                let mut row = item(&format!("row-{n:02}"), "ok");
                row.insert("first".into(), AttributeValue::S("first".into()));
                row.insert("second".into(), AttributeValue::S("second".into()));
                row
            })
            .collect();
        assert!(
            tables
                .batch_write(&batch(table_id, items))?
                .unprocessed
                .is_empty()
        );
    }
    let runtime = tables.engine_for_table(table_id)?;
    let prefix = runtime.gsi_apply_step()?;
    assert!((1..BATCH).contains(&prefix));
    Ok(prefix)
}

fn assert_gsi(replica: &Replica, table_id: TableId, count: usize) -> Result<()> {
    let snap = replica.snapshot()?;
    for (index, attr) in [("by-first", "first"), ("by-second", "second")] {
        let index_id = keys::deterministic_index_id(index);
        let page =
            snap.scan_prefix(&keys::gsi_index_prefix(table_id, index_id)?, None, GSI_ROWS)?;
        assert_eq!(page.entries.len(), count);
        assert!(page.next_cursor.is_none());
        for n in 0..GSI_ROWS {
            let index_key = keys::gsi_key(
                table_id,
                index_id,
                &KeyScalar::String(attr.into()),
                None,
                &key(&format!("row-{n:02}")),
            )?;
            assert_eq!(snap.get(&index_key)?.is_some(), n < count);
        }
    }
    Ok(())
}

fn reap_ttl(replica: &Replica, table_id: TableId) -> Result<()> {
    let tables = replica.tables();
    let mut schema = user_schema(table_id, "page-budget-ttl");
    schema.ttl = Some(TtlSpec {
        attr_name: "expires".into(),
        enabled: true,
    });
    tables.create_table_with_id(&schema)?;
    for start in (0..BATCH).step_by(16) {
        let items = (start..start + 16)
            .map(|n| {
                let mut row = item(&format!("expired-{n:02}"), "ok");
                row.insert("expires".into(), AttributeValue::N("100".into()));
                row
            })
            .collect();
        assert!(
            tables
                .batch_write(&batch(table_id, items))?
                .unprocessed
                .is_empty()
        );
    }
    let runtime = tables.engine_for_table(table_id)?;
    let reaper = TtlReaper::new(runtime.engine());
    let before = replica.root.last_order();
    assert_eq!(reaper.reap_expired_once(table_id, 100, BATCH)?, BATCH);
    assert_eq!(reaper.reap_expired_once(table_id, 100, BATCH)?, 0);
    assert_eq!(replica.root.last_order(), before + 2);
    Ok(())
}

fn assert_ttl_drained(replica: &Replica, table_id: TableId) -> Result<()> {
    let snapshot = replica.snapshot()?;
    for prefix in [keys::row_prefix(table_id)?, keys::ttl_prefix(table_id)?] {
        assert!(snapshot.scan_prefix(&prefix, None, 1)?.entries.is_empty());
    }
    let cas = replica.fabric.cas_index();
    assert_eq!(cas.live_bytes(), 0);
    for slab_id in replica.fabric.directory().list_slab_ids(None, usize::MAX) {
        assert_eq!(cas.slab_live_extents(slab_id).unwrap_or(0), 0);
    }
    Ok(())
}

fn seed_legacy_sparse_ttl(replica: &Replica, table_id: TableId) -> Result<()> {
    let shard = replica.router.shard_by_id(3).unwrap();
    // Standalone writes reproduce the pre-guard state without relaxing replicated approval.
    let engine = TableEngine::new(shard.raw_store(), replica.fabric.clone());
    let mut schema = user_schema(table_id, "legacy-sparse-ttl");
    schema.ttl = Some(TtlSpec {
        attr_name: "expires".into(),
        enabled: true,
    });
    schema.sparse_indexes = LEGACY_INDEXES
        .into_iter()
        .map(|name| SparseIndexSpec {
            name: name.into(),
            attribute: name.into(),
            tokenizer: SparseTokenizerMode::PreTokenizedSparse,
            metric: SparseMetric::DotProduct,
        })
        .collect();
    engine.create_table(&schema)?;
    let mut legacy = item("legacy", "ok");
    legacy.insert("expires".into(), AttributeValue::N("99".into()));
    for name in LEGACY_INDEXES {
        legacy.insert(
            name.into(),
            AttributeValue::SparseVector(
                (0..keys::SPARSE_EXTENT_BUCKETS)
                    .map(|id| (id, 1.0))
                    .collect(),
            ),
        );
    }
    let mut ordinary = item("ordinary", "ok");
    ordinary.insert("expires".into(), AttributeValue::N("100".into()));
    for row in [legacy, ordinary] {
        engine.put_item(&PutItemReq {
            table_id,
            item: row,
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    assert_legacy_sparse_state(replica, table_id, 4, true)
}

fn assert_legacy_visibility(replica: &Replica, table_id: TableId, visible: bool) -> Result<()> {
    // Read the same projected store on the primary, followers, and after reopening.
    let engine = TableEngine::new(
        replica.router.shard_by_id(3).unwrap().raw_store(),
        replica.fabric.clone(),
    );
    let legacy_key = key("legacy");
    let row = engine
        .get_item(&GetItemReq {
            table_id,
            key: legacy_key.clone(),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?
        .item;
    assert_eq!(row.is_some(), visible);

    for index in LEGACY_INDEXES {
        for include_item in [false, true] {
            let response = engine.hybrid_query(&HybridQueryReq {
                table_id,
                dense_index: None,
                dense_vector: None,
                sparse_index: Some(index.into()),
                sparse_vector: Some(vec![(0, 1.0)]),
                text_query: None,
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: None,
                top_k: 1,
                nprobe: None,
                ef_search: None,
                consistent_read: true,
                include_item,
                explain: false,
            })?;
            assert_eq!(
                response.items.len(),
                usize::from(visible),
                "{index}, include_item={include_item}"
            );
            if let Some(hit) = response.items.first() {
                assert_eq!(hit.key, legacy_key);
                assert_eq!(hit.item.as_ref(), row.as_ref().filter(|_| include_item));
            }
        }
    }
    Ok(())
}

fn assert_legacy_sparse_state(
    replica: &Replica,
    table_id: TableId,
    remaining_indexes: usize,
    ordinary_present: bool,
) -> Result<()> {
    let snapshot = replica.snapshot()?;
    let legacy_present = remaining_indexes != 0;
    for (pk, timestamp, present) in [
        ("legacy", 99, legacy_present),
        ("ordinary", 100, ordinary_present),
    ] {
        assert_eq!(
            snapshot.get(&keys::row_key(table_id, &key(pk))?)?.is_some(),
            present
        );
        assert_eq!(
            snapshot
                .get(&keys::ttl_key(table_id, timestamp, &key(pk))?)?
                .is_some(),
            present
        );
    }
    let buckets = keys::SPARSE_EXTENT_BUCKETS as usize;
    for (n, name) in LEGACY_INDEXES.into_iter().enumerate() {
        let index = keys::deterministic_index_id(name);
        let present = n >= LEGACY_INDEXES.len() - remaining_indexes;
        assert_eq!(
            snapshot
                .scan_prefix(
                    &keys::sparse_extent_index_prefix(table_id, index)?,
                    None,
                    buckets + 1
                )?
                .entries
                .len(),
            usize::from(present) * buckets,
        );
        let docs = snapshot.scan_prefix(&keys::sparse_doc_prefix(table_id, index)?, None, 2)?;
        assert_eq!(docs.entries.len(), usize::from(present));
        if let Some((_, doc)) = docs.entries.first() {
            let doc = SparseDocRecord::decode(doc)?;
            assert_eq!(
                doc.term_ids,
                (0..keys::SPARSE_EXTENT_BUCKETS).collect::<Vec<_>>()
            );
        }
        let meta = snapshot
            .get(&keys::sparse_meta_key(table_id, index)?)?
            .expect("sparse metadata");
        let meta = SparseIndexMeta::decode(&meta)?;
        assert_eq!(meta.doc_count, u64::from(present));
        assert_eq!(meta.total_doc_len, u64::from(present) * buckets as u64);
    }
    if !legacy_present {
        for prefix in [
            keys::doc_map_prefix(table_id)?,
            keys::doc_key_prefix(table_id)?,
        ] {
            assert!(snapshot.scan_prefix(&prefix, None, 1)?.entries.is_empty());
        }
        assert_ttl_drained(replica, table_id)?;
    }
    Ok(())
}

#[test]
fn replicated_page_budget_keeps_maintenance_and_batch_write_moving() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::open(dir.path(), 1)?;
    let b = Replica::open(dir.path(), 2)?;
    let c = Replica::open(dir.path(), 3)?;
    let legacy_id = a.table_id(4000)?;
    for replica in [&a, &b, &c] {
        seed_legacy_sparse_ttl(replica, legacy_id)?;
        assert_legacy_visibility(replica, legacy_id, true)?;
    }
    b.router.set_all_follower_mode();
    c.router.set_all_follower_mode();
    let term = AuthorityTerm(1);
    let primary = QuorumCoordinator::new(
        QuorumConfig::new(GROUP, a.id, term),
        vec![b.peer(), c.peer()],
        a.applier.repl_state().clone(),
        a.applier.replicated_log().clone(),
    )?;
    a.applier.attach_coordinator(&primary);
    a.router.attach_quorum_all(&primary)?;
    let mut a_workers = a.start_workers()?;
    let batch_id = a.table_id(1000)?;
    let gsi_id = a.table_id(2000)?;
    let ttl_id = a.table_id(3000)?;
    let baseline = mixed_batch(&a, batch_id)?;
    let order = primary.committed_order();
    for follower in [&b, &c] {
        follower.commit_through(order)?;
    }
    for replica in [&a, &b, &c] {
        assert_mixed_log(replica, batch_id, baseline)?;
        assert_mixed_contents(replica, batch_id)?;
    }

    reap_ttl(&a, ttl_id)?;
    let tables = a.tables();
    let runtime = tables.engine_for_table(legacy_id)?;
    let before = a.root.last_order();
    let reaper = TtlReaper::new(runtime.engine());
    // End this wake immediately after committing logical expiration. A subsequent
    // wake must rediscover the row from its persisted TTL entry.
    assert_eq!(reaper.reap_expired_once(legacy_id, 99, 1)?, 0);
    assert_eq!(a.root.last_order(), before + 1);
    for follower in [&b, &c] {
        follower.commit_through(before + 1)?;
    }
    for replica in [&a, &b, &c] {
        assert_legacy_sparse_state(replica, legacy_id, 4, true)?;
        assert_legacy_visibility(replica, legacy_id, false)?;
    }
    assert_eq!(reaper.reap_expired_once(legacy_id, 100, BATCH)?, 1);
    assert_eq!(a.root.last_order(), before + 3);
    for follower in [&b, &c] {
        follower.commit_through(before + 2)?;
        assert_legacy_sparse_state(follower, legacy_id, 3, true)?;
        assert_legacy_visibility(follower, legacy_id, false)?;
    }
    assert_legacy_visibility(&a, legacy_id, false)?;
    drop((runtime, tables));
    let prefix = seed_gsi(&a, gsi_id)?;
    let order = primary.committed_order();
    for follower in [&b, &c] {
        follower.commit_through(order)?;
    }
    for replica in [&a, &b, &c] {
        assert_mixed_contents(replica, batch_id)?;
        assert_gsi(replica, gsi_id, prefix)?;
        assert_ttl_drained(replica, ttl_id)?;
        assert_legacy_sparse_state(replica, legacy_id, 3, false)?;
        assert_legacy_visibility(replica, legacy_id, false)?;
    }

    a_workers
        .shutdown()
        .expect("drain initial primary approvals");
    let (_, step_down_order) = primary.planned_step_down(term, Duration::from_secs(5))?;
    a.router.demote_all_shards_to_follower();
    primary.shutdown();
    let term = AuthorityTerm(2);
    // Settle routed follower proofs before this shard switches to local approval publication.
    let next_shard = b.router.shard_by_id(3).unwrap();
    let next_runtime = next_shard.runtime();
    while next_runtime.checkpoint(next_runtime.checkpoint_batch_limit())? > 0 {}
    drop(next_shard);
    b.applier.promote_to_term(term, step_down_order)?;
    let promoted = b.applier.assume_leadership(
        QuorumConfig::new(GROUP, b.id, term),
        vec![a.peer(), c.peer()],
    )?;
    b.router.replace_quorum_all(&promoted)?;
    let mut b_workers = b.start_workers()?;
    let tables = b.tables();
    let runtime = tables.engine_for_table(gsi_id)?;
    let batches = runtime.gsi_apply_single_wake()?;
    assert!(batches.first().is_some_and(|n| (1..BATCH).contains(n)));
    assert_eq!(batches.into_iter().sum::<usize>(), GSI_ROWS - prefix);
    assert_legacy_visibility(&b, legacy_id, false)?;
    let reaper = TtlReaper::new(runtime.engine());
    assert_eq!(reaper.reap_expired_once(legacy_id, 100, BATCH)?, 1);
    assert_legacy_visibility(&b, legacy_id, false)?;
    assert_eq!(reaper.reap_expired_once(legacy_id, 100, BATCH)?, 0);

    let order = promoted.committed_order();
    for follower in [&a, &c] {
        follower.commit_through(order)?;
    }
    b_workers
        .shutdown()
        .expect("drain promoted primary approvals");
    b.router.demote_all_shards_to_follower();
    promoted.shutdown();
    drop((runtime, tables, primary, promoted, a, b, c));

    for n in 1..=3 {
        let reopened = Replica::open(dir.path(), n)?;
        reopened.root.project_through(order)?;
        let generation = reopened.snapshot()?.generation();
        reopened.root.project_through(order)?;
        assert_eq!(reopened.snapshot()?.generation(), generation);
        assert_mixed_contents(&reopened, batch_id)?;
        assert_gsi(&reopened, gsi_id, GSI_ROWS)?;
        assert_ttl_drained(&reopened, ttl_id)?;
        assert_legacy_sparse_state(&reopened, legacy_id, 0, false)?;
        assert_legacy_visibility(&reopened, legacy_id, false)?;
    }
    Ok(())
}
