//! Multi-disk unit/integration tests proving tables, block volumes, S3 COW branches,
//! batch/transact ops, and housekeeping spread across non-primary shards without `self.primary`.

use super::*;
use crate::{
    catalog::BranchObjectRouter,
    runtime::housekeeping::{NodeHousekeeping, NodeHousekeepingParams},
    table_runtime::TableRuntimeConfig,
};
use ::table::engine::TableEngine;
use contracts::{
    ObjectService,
    agent::OnlineGcRequest,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, RelocationChange,
        RelocationImport, SECTOR_BYTES, VolumeId,
    },
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq},
    routing::{OwnerEpoch, ShardId},
    slab::SlabPort,
    table::*,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, ScrubConfig, gc::OnlineGcConfig};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};
use tempfile::TempDir;
use transport::TableSplitPort;

mod page_budget;

struct MultiDiskFixture {
    workers: crate::lifecycle::ApprovalWorkers,
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    owner: Arc<pool::approval::Owner>,
    _dir: TempDir,
}

impl Drop for MultiDiskFixture {
    fn drop(&mut self) {
        let _ = self.workers.shutdown();
    }
}

impl MultiDiskFixture {
    fn open(shard_count: usize) -> Result<Self> {
        let dir = TempDir::new()?;
        let limits = volume::Limits::default();
        let primary_img = dir.path().join("primary.img");
        drop(pool::Pool::create_image(
            &primary_img,
            32 << 20,
            limits.clone(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.path().join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;

        let disks: Vec<DiskSpec> = (0..shard_count)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.path().join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            disks,
            16 << 20,
            Some(fabric),
        )?);
        assert_eq!(router.shards().len(), shard_count);
        let shards_guard = router.shards();
        let mut owner_specs: Vec<(&pool::approval::Owner, usize)> =
            Vec::with_capacity(shards_guard.len() + 1);
        owner_specs.push((owner.as_ref(), 1));
        for shard in shards_guard.iter() {
            owner_specs.push((shard.owner.as_ref(), 1));
        }
        let workers = crate::lifecycle::ApprovalWorkers::start(&owner_specs)?;
        drop(shards_guard);
        Ok(Self {
            workers,
            router,
            slab,
            owner,
            _dir: dir,
        })
    }

    fn find_table_id_for_shard(&self, target_shard: u32, start: u64) -> TableId {
        for raw in start..start + 10_000 {
            let tid = TableId(raw);
            let s = self
                .router
                .shard_for_key_healthy(&tid.0.to_be_bytes())
                .unwrap();
            if s.shard_id == target_shard {
                return tid;
            }
        }
        panic!("no TableId mapped to shard {target_shard}");
    }

    fn find_volume_id_for_shard(&self, target_shard: u32, seed: u8) -> VolumeId {
        for i in 1u16..10_000 {
            let mut bytes = [0u8; 16];
            bytes[0] = seed;
            bytes[14..16].copy_from_slice(&i.to_be_bytes());
            let vid = VolumeId(bytes);
            let s = self.router.shard_for_key_healthy(&vid.0).unwrap();
            if s.shard_id == target_shard {
                return vid;
            }
        }
        panic!("no VolumeId mapped to shard {target_shard}");
    }

    fn find_dataset_id_for_shard(&self, target_shard: u32, start: u64) -> DatasetId {
        for raw in start..start + 10_000 {
            let ds = DatasetId(raw);
            let s = self.router.shard_for_dataset_healthy(ds).unwrap();
            if s.shard_id == target_shard {
                return ds;
            }
        }
        panic!("no DatasetId mapped to shard {target_shard}");
    }
}

fn user_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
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

fn item(pk: &str, val: &str) -> Item {
    let mut attrs = BTreeMap::new();
    attrs.insert("pk".into(), AttributeValue::S(pk.into()));
    attrs.insert("val".into(), AttributeValue::S(val.into()));
    attrs
}

fn key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: None,
    }
}

#[test]
fn projected_cold_manifest_delete_updates_open_follower_through_promotion() -> Result<()> {
    use ::table::{keys::table_prefix, workers::SpfreshMaintainer};
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
    use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
    use std::time::Duration;

    let primary = MultiDiskFixture::open(4)?;
    let follower = MultiDiskFixture::open(4)?;
    let dir = TempDir::new()?;
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        dir.path().join("cold-slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let group = ReplicaGroupId([42; 16]);
    let primary_id = ReplicaId([1; 16]);
    let follower_id = ReplicaId([2; 16]);
    let make_replica = |fixture: &MultiDiskFixture, tag: &str, id| -> Result<_> {
        fixture.router.install_shard_replication_router();
        let shard = fixture.router.primary_shard();
        Ok(Arc::new(ReplicaApplier::new(
            group,
            id,
            shard.runtime().clone(),
            Arc::new(shard.repl_state()),
            Arc::new(shard.open_catchup_log(dir.path().join(tag), 1 << 20)?),
        )?))
    };
    let p_applier = make_replica(&primary, "primary-log", primary_id)?;
    let f_applier = make_replica(&follower, "follower-log", follower_id)?;
    follower.router.set_all_follower_mode();
    let term = AuthorityTerm(1);
    let coordinator = QuorumCoordinator::new(
        QuorumConfig::new(group, primary_id, term),
        vec![QuorumPeer {
            replica: follower_id,
            node: "follower".into(),
            client: f_applier.clone(),
        }],
        Arc::clone(p_applier.repl_state()),
        p_applier.replicated_log().clone(),
    )?;
    p_applier.attach_coordinator(&coordinator);
    primary.router.attach_quorum_all(&coordinator)?;

    let table_a = primary.find_table_id_for_shard(1, 100);
    let table_b = primary.find_table_id_for_shard(1, 200);
    let open_tables = |fixture: &MultiDiskFixture| {
        MicroStoreTableRouter::new(
            Arc::clone(&fixture.router),
            TableRuntimeConfig::default(),
            fabric.clone(),
            None,
        )
    };
    let primary_tables = open_tables(&primary);
    let p_view = primary_tables.engine_for_table(table_a)?;
    let index = "vec-idx";
    let seed_index = |engine: &TableEngine, tid, name: &str| {
        let mut schema = user_schema(tid, name);
        schema.vector_indexes.push(VectorIndexSpec {
            name: index.into(),
            vector_attr: "embedding".into(),
            dimension: 8,
            metric: DistanceMetric::L2,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        });
        engine.create_table(&schema)?;
        for i in 0..8 {
            let mut embedding = vec![0.0; 8];
            embedding[i] = 1.0;
            engine.put_item(&PutItemReq {
                table_id: tid,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S(format!("row-{i}"))),
                    ("embedding".into(), AttributeValue::V(embedding)),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        SpfreshMaintainer::new(engine).maintain_once(tid, index)?;
        engine.seal_cold_vector_lists(tid, index, None)
    };
    let a = seed_index(p_view.engine(), table_a, "cold-index-a")?;
    assert!(a.segment_bytes > 0);
    f_applier
        .replicated_log()
        .commit_through(coordinator.committed_order())?;

    // Exhaust follower read views before opening the shard engine so initial accounting hits
    // transient ResourceExhausted, then verify it reconciles once read pressure clears.
    let follower_tables = open_tables(&follower);
    let f_shard = follower.router.shard_by_id(1).expect("routed table shard");
    let exhaust_read_views = |store: &volume::Store| {
        let mut held = Vec::new();
        while let Ok(snap) = store.snapshot() {
            held.push(snap);
        }
        assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
        held
    };
    let held = exhaust_read_views(&f_shard.raw_store());
    let f_view = follower_tables.resolve_shard_engine(&f_shard)?;
    let gauge = || f_view.engine().vector_perf_metrics().cold_lrc_segment_bytes;
    assert_eq!(
        gauge(),
        0,
        "initial reload is deferred while read views are exhausted"
    );
    drop(held);
    assert_eq!(
        gauge(),
        a.segment_bytes,
        "deferred initial reload must recover once read pressure clears"
    );

    // Exhaust read views again while projecting the delete: committed deletes must update
    // the gauge immediately without acquiring a Store read view.
    let held = exhaust_read_views(&f_shard.raw_store());
    p_view.delete_table(table_a)?;
    f_applier
        .replicated_log()
        .commit_through(coordinator.committed_order())?;
    assert_eq!(
        gauge(),
        0,
        "committed delete must update the open follower without acquiring a read view"
    );
    drop(held);
    let prefix = table_prefix(table_a)?;
    for shard in [primary.router.shard_by_id(1).unwrap(), f_shard] {
        assert!(
            shard
                .raw_store()
                .snapshot()?
                .scan_prefix(&prefix, None, 1)?
                .entries
                .is_empty()
        );
    }
    assert_eq!(fabric.cas_index().live_bytes(), 0);
    assert_eq!(gauge(), 0, "the already-open follower must forget A");

    let (_, final_order) = coordinator.planned_step_down(term, Duration::from_secs(5))?;
    primary.router.demote_all_shards_to_follower();
    coordinator.shutdown();
    let term = AuthorityTerm(2);
    f_applier.promote_to_term(term, final_order)?;
    let next = f_applier.assume_leadership(
        QuorumConfig::new(group, follower_id, term),
        vec![QuorumPeer {
            replica: primary_id,
            node: "old-primary".into(),
            client: p_applier,
        }],
    )?;
    follower.router.replace_quorum_all(&next);
    let b = seed_index(f_view.engine(), table_b, "cold-index-b")?;
    assert!(b.segment_bytes > 0);
    assert_eq!(gauge(), b.segment_bytes, "only B survives promotion");
    next.shutdown();
    Ok(())
}

#[test]
fn multidisk_tables_route_ddl_crud_directory_split_and_platform_ensure_without_primary_fallback()
-> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let router = MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    );

    let tid0 = fx.find_table_id_for_shard(0, 100);
    let tid1 = fx.find_table_id_for_shard(1, 200);
    let tid2 = fx.find_table_id_for_shard(2, 300);

    let s0 = user_schema(tid0, "orders_s0");
    let s1 = user_schema(tid1, "orders_s1");
    let s2 = user_schema(tid2, "orders_s2");

    router.create_table_with_id(&s0)?;
    router.create_table_with_id(&s1)?;
    router.sync_table_schema(&s2)?;

    // Direct mode (#889): the id-less DDL port assigns ids from `TableIdCatalog`, strictly above
    // every table this agent holds (including `sync_table_schema` installs), and returns them.
    let max_held = [tid0, tid1, tid2].into_iter().max().unwrap();
    let a = TableDdlPort::create_table(&router, &user_schema(TableId(1), "direct_a").into())?;
    let b = TableDdlPort::create_table(&router, &user_schema(TableId(1), "direct_b").into())?;
    assert_eq!(a.id, TableIdCatalog::next_user_id(0, max_held.get())?);
    assert!(b.id > a.id);
    assert_eq!(router.get_table_schema(b.id)?, b);
    assert!(matches!(
        TableDdlPort::create_table(&router, &user_schema(TableId(1), "direct_a").into()),
        Err(Error::Conflict(_))
    ));
    router.delete_table(a.id)?;
    router.delete_table(b.id)?;

    // Duplicate name across shards must conflict cleanly.
    let dup_id = fx.find_table_id_for_shard(2, 900);
    assert!(matches!(
        router.create_table_with_id(&user_schema(dup_id, "orders_s1")),
        Err(Error::Conflict(_))
    ));

    // Verify tid1 lives strictly on shard[1] and NOT on shard[0] or Disk 0 primary!
    let shards = fx.router.shards();
    let shard0_eng = TableEngine::new(shards[0].raw_store(), Arc::clone(&fx.slab));
    let shard1_eng = TableEngine::new(shards[1].raw_store(), Arc::clone(&fx.slab));
    let primary_eng = TableEngine::new(fx.owner.raw_store(), Arc::clone(&fx.slab));
    assert!(matches!(
        shard0_eng.get_table_schema(tid1),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        primary_eng.get_table_schema(tid1),
        Err(Error::NotFound)
    ));
    assert_eq!(shard1_eng.get_table_schema(tid1)?.name, "orders_s1");

    // PartitionDirectoryPort + list_tables + CRUD route directly to shard[1].
    assert_eq!(
        PartitionDirectoryPort::get_table_schema(&router, tid1)?.name,
        "orders_s1"
    );
    assert_eq!(
        PartitionDirectoryPort::get_table_schema_by_name(&router, &TableName::parse("orders_s1")?)?
            .id,
        tid1
    );
    assert_eq!(router.get_directory(tid1)?.table_id, tid1);
    assert_eq!(router.route_key(tid1, b"k1")?.table_id, tid1);

    let listed = router.list_tables()?;
    let listed_ids: Vec<TableId> = listed.iter().map(|s| s.id).collect();
    assert_eq!(listed_ids, vec![tid0, tid1, tid2]);

    router.put_item(&PutItemReq {
        table_id: tid1,
        item: item("k1", "on-shard-1"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let got = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("k1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(got.item, Some(item("k1", "on-shard-1")));

    // TableSplitPort export/import routes deterministically to shard[1].
    let snap_bytes = router.export_range_snapshot(tid1, &[], None)?;
    assert_eq!(router.import_range_snapshot(&snap_bytes, 1)?, 1);

    // PlatformTableEnsurePort allocates across shards and stays idempotent.
    let pk_only = || KeySchema {
        partition_key: KeyAttribute {
            name: "pk".into(),
            kind: AttributeType::String,
        },
        sort_key: None,
    };
    let ensure_req = EnsurePlatformTablesRequest {
        tables: vec![
            EnsurePlatformTableSpec {
                name: "_gamja.auth.policies".into(),
                service: PlatformService::Auth,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
            EnsurePlatformTableSpec {
                name: "_gamja.auth.sessions".into(),
                service: PlatformService::Auth,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
            EnsurePlatformTableSpec {
                name: "_gamja.s3.uploads".into(),
                service: PlatformService::S3,
                key_schema: pk_only(),
                lsis: Vec::new(),
                gsis: Vec::new(),
                ttl: None,
            },
        ],
    };
    let r1 = router.ensure_platform_tables(&ensure_req)?;
    assert_eq!(r1.tables.len(), 3);
    assert!(r1.tables.iter().all(|t| t.created));
    let r2 = router.ensure_platform_tables(&ensure_req)?;
    assert!(r2.tables.iter().all(|t| !t.created));
    for t in &r1.tables {
        assert_eq!(
            PartitionDirectoryPort::is_platform_managed_table(&router, t.table_id),
            Some(true)
        );
        router.put_item(&PutItemReq {
            table_id: t.table_id,
            item: item("p1", "ok"),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    router.delete_table(tid2)?;
    assert!(matches!(
        PartitionDirectoryPort::get_table_schema(&router, tid2),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn multidisk_batch_and_transact_write_span_shards_atomically() -> Result<()> {
    let fx = MultiDiskFixture::open(2)?;
    let router = MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    );

    let tid0 = fx.find_table_id_for_shard(0, 10);
    let tid1 = fx.find_table_id_for_shard(1, 50);
    router.create_table_with_id(&user_schema(tid0, "batch_s0"))?;
    router.create_table_with_id(&user_schema(tid1, "batch_s1"))?;

    // Empty batch/transact requests fail validation cleanly (no primary fallback).
    assert!(matches!(
        router.batch_get(&BatchGetReq {
            page_bytes: None,
            tables: Vec::new()
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        router.batch_write(&BatchWriteReq { tables: Vec::new() }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        router.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: Vec::new(),
        }),
        Err(Error::InvalidArgument(_))
    ));

    // Cross-shard BatchWrite spanning shard[0] and shard[1].
    let bw = router.batch_write(&BatchWriteReq {
        tables: vec![
            BatchWriteTableOps {
                table_id: tid0,
                ops: vec![BatchWriteOp::Put(item("a1", "v0"))],
            },
            BatchWriteTableOps {
                table_id: tid1,
                ops: vec![BatchWriteOp::Put(item("b1", "v1"))],
            },
        ],
    })?;
    assert!(bw.unprocessed.is_empty());

    // Cross-shard BatchGet preserves requested table ordering [tid1, tid0].
    let bg = router.batch_get(&BatchGetReq {
        page_bytes: None,
        tables: vec![
            BatchGetTableKeys {
                table_id: tid1,
                keys: vec![key("b1")],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            BatchGetTableKeys {
                table_id: tid0,
                keys: vec![key("a1")],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
        ],
    })?;
    assert_eq!(bg.tables.len(), 2);
    assert_eq!(bg.tables[0].table_id, tid1);
    assert_eq!(bg.tables[0].items, vec![item("b1", "v1")]);
    assert_eq!(bg.tables[1].table_id, tid0);
    assert_eq!(bg.tables[1].items, vec![item("a1", "v0")]);

    // Cross-shard TransactWrite rolls back shard[0] when shard[1] condition fails.
    let failing_tx = TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id: tid0,
                item: item("tx-rollback", "should-not-commit"),
                condition: None,
            },
            TransactWriteAction::ConditionCheck {
                table_id: tid1,
                key: key("b1"),
                condition: ConditionExpr {
                    expression: "attribute_not_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
            },
        ],
    };
    assert!(router.transact_write(&failing_tx).is_err());
    let rolled_back = router.get_item(&GetItemReq {
        table_id: tid0,
        key: key("tx-rollback"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(rolled_back.item, None);

    // Cross-shard TransactWrite commits atomically across shard[0] + shard[1] with idempotency.
    let ok_tx = TransactWriteReq {
        client_request_token: Some("tok-cross-shard-1".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid0,
                item: item("tx-ok-0", "s0"),
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: tid1,
                item: item("tx-ok-1", "s1"),
                condition: None,
            },
        ],
    };
    let resp1 = router.transact_write(&ok_tx)?;
    assert!(resp1.committed_at_ms > 0);
    // Replay on the same router AND on a fresh restarted router (zero volatile token cache!)
    // converges idempotently via durable 2pc_done/ without re-applying.
    let resp2 = router.transact_write(&ok_tx)?;
    assert!(resp2.committed_at_ms >= resp1.committed_at_ms);

    let restarted_router = MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    );
    let resp3 = restarted_router.transact_write(&ok_tx)?;
    assert!(resp3.committed_at_ms >= resp1.committed_at_ms);

    let got0 = router.get_item(&GetItemReq {
        table_id: tid0,
        key: key("tx-ok-0"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    let got1 = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("tx-ok-1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(got0.item, Some(item("tx-ok-0", "s0")));
    assert_eq!(got1.item, Some(item("tx-ok-1", "s1")));

    // Explicit 2PC prepare -> cold commit on a fresh router (zero volatile tx_shards cache)
    // routes deterministically in O(1) via req.table_id to shard[1].
    let tx_id = TransactId([0x42; 16]);
    let pid = PartitionId(7);
    router.prepare_transact_item(&PrepareTransactReq {
        tx_id,
        partition_id: pid,
        action: TransactWriteAction::Put {
            table_id: tid1,
            item: item("2pc-cold", "from-shard-1"),
            condition: None,
        },
    })?;
    restarted_router.commit_transact(&CommitTransactReq {
        table_id: tid1,
        tx_id,
        partition_id: pid,
    })?;
    let cold_item = router.get_item(&GetItemReq {
        table_id: tid1,
        key: key("2pc-cold"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(cold_item.item, Some(item("2pc-cold", "from-shard-1")));
    Ok(())
}

#[test]
fn multidisk_block_admin_owner_and_import_route_to_non_primary_shard() -> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let block_shard = ShardId(1);
    let block_router = Arc::new(MicroStoreBlockRouter::new(
        Arc::clone(&fx.router),
        MicroStoreBlockRouterConfig {
            pool_id: fx.owner.raw_store().id(),
            cold: None,
            standalone_attachment_recovery: true,
        },
    ));
    let block_admin = block_router.stripe_admin(block_shard);

    let vol0 = fx.find_volume_id_for_shard(0, 0x10);
    let vol1 = fx.find_volume_id_for_shard(1, 0x20);
    let vol_imp = fx.find_volume_id_for_shard(2, 0x30);
    let epoch = OwnerEpoch(1);
    let att = Attachment {
        generation: 1,
        writer: [0xaa; 16],
    };
    let cap = (SECTOR_BYTES * 8) as u64;

    block_admin.create(vol0, epoch, cap)?;
    block_admin.grant(vol0, epoch, att)?;
    block_admin.create(vol1, epoch, cap)?;
    block_admin.grant(vol1, epoch, att)?;

    let access1 = Access {
        volume: vol1,
        shard: block_shard,
        owner_epoch: epoch,
        attachment: att,
    };
    let payload = vec![0x5c; SECTOR_BYTES];
    block_router.write_and_flush(access1, 0, &payload)?;
    let mut readback = vec![0u8; SECTOR_BYTES];
    block_router.read(access1, 0, &mut readback)?;
    assert_eq!(readback, payload);

    // vol1 MUST reside strictly on shard[1] and NEVER on shard[0] or Disk 0 primary.
    let shards = fx.router.shards();
    assert!(
        shards[1]
            .get_block_volume(Some(block_shard), vol1)?
            .is_some()
    );
    assert!(
        shards[0]
            .get_block_volume(Some(block_shard), vol1)?
            .is_none()
    );
    assert!(pool::block::get_block_volume(&fx.owner.raw_store(), None, vol1)?.is_none());

    // Cross-shard list_volumes enumerates both vol0 and vol1.
    let listed = block_router.list_volumes(Some(block_shard), 64)?;
    let listed_ids: Vec<String> = listed.into_iter().map(|v| v.volume_id).collect();
    assert!(listed_ids.contains(&vol0.to_hex()));
    assert!(listed_ids.contains(&vol1.to_hex()));

    // Unknown volume fails closed with NotFound (no fallback).
    let missing = fx.find_volume_id_for_shard(1, 0x99);
    let missing_access = Access {
        volume: missing,
        shard: block_shard,
        owner_epoch: epoch,
        attachment: att,
    };
    assert!(matches!(
        block_router.read(missing_access, 0, &mut readback),
        Err(Error::NotFound)
    ));

    // BlockImport routes directly to shard[2] without touching shard[0].
    let import = RelocationImport {
        volume: vol_imp,
        epoch: OwnerEpoch(2),
        source_pool: [0xbb; 16],
        bytes: cap,
        attachment: att,
    };
    let ticket = block_admin.begin_import(import, false)?;
    let sector = [0x77u8; SECTOR_BYTES];
    block_admin.import_batch(
        import,
        ticket.revision,
        1,
        &[RelocationChange {
            index: 0,
            data: Some(&sector),
        }],
    )?;
    block_admin.check_import(import, ticket.revision, 1)?;
    block_admin.publish_import(import, ticket.revision, 1)?;
    assert!(
        shards[2]
            .get_block_volume(Some(block_shard), vol_imp)?
            .is_some()
    );
    assert!(
        shards[0]
            .get_block_volume(Some(block_shard), vol_imp)?
            .is_none()
    );
    Ok(())
}

#[test]
fn multidisk_s3_cow_branch_object_router_resolves_per_dataset_shard() -> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let ds1 = fx.find_dataset_id_for_shard(1, 100);
    let inner: Arc<dyn ObjectService> =
        Arc::new(MicroStoreObjectRouter::new(Arc::clone(&fx.router)));
    let branched = BranchObjectRouter::with_microstore(inner, Arc::clone(&fx.router));

    // Put base object on main (routed to shard[1]).
    branched.put_object_bytes(ds1, "doc.txt", b"main-v1", ObjectCondition::Any, b"m1")?;

    // Create branch on shard[1]'s BranchStore.
    let shards = fx.router.shards();
    let bs = shards[1].branch_store();
    let branch_id = BranchId::parse("feat-s1")?;
    bs.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("test-bucket".into()),
        as_of: None,
    })?;

    let sel = BranchSelector {
        branch_name: Some(branch_id.as_str().to_owned()),
        as_of_ms: None,
    };
    let br_key = objects::encode_branch_object_key(&sel, "doc.txt")?;
    branched.put_object_bytes(ds1, &br_key, b"branch-v2", ObjectCondition::Any, b"b2")?;

    // Main still reads main-v1; branch reads branch-v2.
    let main_info = branched.head_object(ds1, "doc.txt")?;
    let mut main_buf = Vec::new();
    branched.get_range(&main_info, 0, main_info.size, &mut main_buf)?;
    assert_eq!(main_buf, b"main-v1");

    let br_info = branched.head_object(ds1, &br_key)?;
    let mut br_buf = Vec::new();
    branched.get_range(&br_info, 0, br_info.size, &mut br_buf)?;
    assert_eq!(br_buf, b"branch-v2");

    // Shard 0 must have zero objects for ds1.
    assert!(
        shards[0]
            .owner
            .user_objects()
            .head_object(ds1, "doc.txt")
            .is_err()
    );
    Ok(())
}

#[test]
fn s3_cow_rename_requires_matching_branch_selectors() -> Result<()> {
    let fx = MultiDiskFixture::open(4)?;
    let dataset = fx.find_dataset_id_for_shard(3, 100);
    let inner = Arc::new(MicroStoreObjectRouter::new(Arc::clone(&fx.router)));
    let router = BranchObjectRouter::with_microstore(inner, Arc::clone(&fx.router));
    let store = fx.router.shard_for_dataset_healthy(dataset)?.branch_store();

    for name in ["feature-a", "feature-b"] {
        store.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse(name)?,
            parent_branch: None,
            scope: BranchScope::Bucket("test-bucket".into()),
            as_of: None,
        })?;
    }

    let feature_a = BranchSelector {
        branch_name: Some("feature-a".into()),
        as_of_ms: None,
    };
    let feature_b = BranchSelector {
        branch_name: Some("feature-b".into()),
        as_of_ms: None,
    };
    let historical_a = BranchSelector {
        as_of_ms: Some(1),
        ..feature_a.clone()
    };
    let branch_src = feature_a.encode_envelope("src.txt")?;
    let branch_dst = feature_a.encode_envelope("dst.txt")?;
    let other_dst = feature_b.encode_envelope("dst.txt")?;
    let historical_dst = historical_a.encode_envelope("dst.txt")?;
    let (main_src, main_dst) = ("src.txt", "dst.txt");

    router.put_object_bytes(dataset, main_src, b"main", ObjectCondition::Any, b"")?;
    router.put_object_bytes(dataset, &branch_src, b"branch", ObjectCondition::Any, b"")?;

    for (source, destination) in [
        (branch_src.as_str(), other_dst.as_str()),
        (branch_src.as_str(), historical_dst.as_str()),
        (branch_src.as_str(), main_dst),
        (main_src, branch_dst.as_str()),
    ] {
        assert!(matches!(
            router.rename_object(dataset, source, destination),
            Err(Error::InvalidArgument(message))
                if &*message == "rename source and destination must use the same branch selector"
        ));
        assert_eq!(router.head_object(dataset, &branch_src)?.size, 6);
        assert_eq!(router.head_object(dataset, main_src)?.size, 4);
        for key in [branch_dst.as_str(), other_dst.as_str(), main_dst] {
            assert!(matches!(
                router.head_object(dataset, key),
                Err(Error::NotFound)
            ));
        }
    }

    router.rename_object(dataset, &branch_src, &branch_dst)?;
    assert_eq!(router.head_object(dataset, &branch_dst)?.size, 6);
    assert!(matches!(
        router.head_object(dataset, &branch_src),
        Err(Error::NotFound)
    ));

    router.rename_object(dataset, main_src, main_dst)?;
    assert_eq!(router.head_object(dataset, main_dst)?.size, 4);
    assert!(matches!(
        router.head_object(dataset, main_src),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn multidisk_housekeeping_gc_and_scrub_run_across_all_shards() -> Result<()> {
    let fx = MultiDiskFixture::open(2)?;
    let ds1 = fx.find_dataset_id_for_shard(1, 50);
    let obj_router = MicroStoreObjectRouter::new(Arc::clone(&fx.router));
    obj_router.put_object_bytes(ds1, "live", b"hello-shard-1", ObjectCondition::Any, b"")?;

    let gc_config = OnlineGcConfig::default();
    let scrub_iops_limit = Arc::new(AtomicU32::new(0));
    let scrub_config = ScrubConfig {
        source: "test-agent".into(),
        ..ScrubConfig::default()
    };
    let housekeeping = NodeHousekeeping::new(NodeHousekeepingParams {
        router: Arc::clone(&fx.router),
        gc_config,
        scrub_config,
        scrub_iops_limit,
    });

    let gc_report = housekeeping.run_gc_once(OnlineGcRequest::default())?;
    assert!(gc_report.ran);
    // Driven strictly from MicroStoreRouter::shards() (2 independent GC engines executed, zero zombie raw_store).
    assert_eq!(
        housekeeping.online_gc_snapshot().runs_total,
        fx.router.shards().len() as u64
    );

    let scrub_report = housekeeping.scrub_once(None)?;
    assert_eq!(scrub_report.corruptions_detected, 0);
    assert!(scrub_report.extents_checked > 0);
    Ok(())
}

struct VecFrameSink {
    buf: Vec<u8>,
}

impl contracts::frames::FrameSink for VecFrameSink {
    fn frame_bytes(&self) -> usize {
        64 * 1024
    }

    fn reserve_credit(&mut self) -> Result<contracts::frames::FrameCredit> {
        Ok(Box::new(()))
    }

    fn push(
        &mut self,
        _credit: contracts::frames::FrameCredit,
        bytes: contracts::frames::Bytes,
    ) -> Result<()> {
        self.buf.extend_from_slice(&bytes);
        Ok(())
    }
}

#[test]
fn multidisk_object_router_zero_copy_cloning_compose_frames_and_colocated_multipart_scopes()
-> Result<()> {
    let fx = MultiDiskFixture::open(3)?;
    let ds1 = fx.find_dataset_id_for_shard(1, 500);
    let ds2 = fx.find_dataset_id_for_shard(2, 600);

    let user = Arc::new(MicroStoreObjectRouter::new(Arc::clone(&fx.router)));
    let s3_parts = Arc::new(MicroStoreObjectRouter::tenant_protocol(
        Arc::clone(&fx.router),
        "s3-parts",
    )?);
    let web_parts = Arc::new(MicroStoreObjectRouter::tenant_protocol(
        Arc::clone(&fx.router),
        "web-multipart-parts",
    )?);
    let registry = Arc::new(MicroStoreObjectRouter::protocol(
        Arc::clone(&fx.router),
        "registry",
    )?);

    // All scopes share identical domain_id so S3 CompleteMultipartUpload & UploadPartCopy stay 100% zero-copy.
    let domain = user.cloning().unwrap().domain_id();
    assert_ne!(domain, [0u8; 16]);
    assert_eq!(s3_parts.cloning().unwrap().domain_id(), domain);
    assert_eq!(web_parts.cloning().unwrap().domain_id(), domain);
    assert_eq!(registry.cloning().unwrap().domain_id(), domain);

    // Upload two multipart parts to tenant:s3-parts on non-primary shard[1].
    let p1 = s3_parts
        .put_object_bytes(
            ds1,
            "upload-1/part-1",
            b"hello-",
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();
    let p2 = s3_parts
        .put_object_bytes(
            ds1,
            "upload-1/part-2",
            b"multidisk-zero-copy!",
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();

    // Zero-copy CompleteMultipartUpload via ObjectPublication::put_composed_once onto shard[1]!
    let pub_req = model::PublicationRequest {
        request_id: model::ChunkId::from_bytes(b"mpu-complete-1"),
        dataset_id: ds1,
        key: "final/composed.txt".into(),
        condition: ObjectCondition::Missing,
        application_metadata: b"text/plain".to_vec(),
        signature: model::ChunkId([0xAB; 32]),
    };
    let composed = user.publication().unwrap().put_composed_once(
        &pub_req,
        domain,
        &[p1.clone(), p2.clone()],
    )?;
    assert_eq!(composed.size, 26);

    // Zero-copy VerifiedFrameSource read on non-primary shard[1].
    let vf = user
        .verified_frames(&composed)
        .expect("verified_frames active on non-primary shard");
    let mut sink = VecFrameSink { buf: Vec::new() };
    vf.get_range_frames(&composed, 0, composed.size, &mut sink)?;
    assert_eq!(sink.buf, b"hello-multidisk-zero-copy!");

    // Zero-copy ObjectCloning::clone_object + compose_objects on non-primary shard[1].
    let cloned = user.cloning().unwrap().clone_object(
        domain,
        &composed,
        "final/cloned.txt",
        ObjectCondition::Missing,
        b"cloned",
    )?;
    let mut cloned_out = Vec::new();
    user.get_range(&cloned, 0, cloned.size, &mut cloned_out)?;
    assert_eq!(cloned_out, b"hello-multidisk-zero-copy!");

    let composed2 = user.cloning().unwrap().compose_objects(
        domain,
        &[p1, p2],
        "final/composed2.txt",
        ObjectCondition::Missing,
        b"",
    )?;
    assert_eq!(composed2.size, 26);

    // Verify shard[0] has ZERO objects for ds1!
    let shards = fx.router.shards();
    assert!(
        shards[0]
            .user_objects()
            .head_object(ds1, "final/composed.txt")
            .is_err()
    );

    // Cross-dataset compose must fail closed with InvalidArgument.
    let other = user
        .put_object_bytes(ds2, "other.txt", b"x", ObjectCondition::Missing, b"")?
        .into_info();
    assert!(matches!(
        user.cloning().unwrap().compose_objects(
            domain,
            &[composed, other],
            "bad.txt",
            ObjectCondition::Missing,
            b"",
        ),
        Err(Error::InvalidArgument(_))
    ));

    // Co-located web-multipart-parts and protocol:registry route cleanly.
    let wp = web_parts
        .put_object_bytes(ds2, "w1", b"web-part", ObjectCondition::Missing, b"")?
        .into_info();
    assert_eq!(wp.size, 8);
    let reg = registry
        .put_object_bytes(
            DatasetId::SYSTEM,
            "blobs/sha256:abc",
            b"oci-layer",
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();
    assert_eq!(reg.size, 9);
    Ok(())
}

#[test]
fn multidisk_catalog_delete_bucket_checks_non_primary_shard_and_routes_shares() -> Result<()> {
    use crate::catalog::Catalog;
    use contracts::containers::{Create, Directory, Kind, UploadActivity};

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    let fx = MultiDiskFixture::open(3)?;
    let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    let catalog = Catalog::open(
        Arc::clone(&fx.owner),
        Arc::clone(&fx.router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let objects = MicroStoreObjectRouter::new(Arc::clone(&fx.router));

    // Create buckets until one lands on a non-primary shard (shard_id != 0).
    let mut non_primary_bucket = None;
    for i in 0..32 {
        let b = catalog.create(Create {
            kind: Kind::Bucket,
            name: format!("b-{i}"),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let shard = fx.router.shard_for_dataset_healthy(DatasetId(b.dataset))?;
        if shard.shard_id != 0 {
            non_primary_bucket = Some((b, shard.shard_id));
            break;
        }
    }
    let (bucket, shard_id) = non_primary_bucket.expect("expected bucket on non-primary shard");
    let ds = DatasetId(bucket.dataset);

    // Put an object onto the non-primary shard -> DeleteBucket MUST reject as non-empty!
    objects.put_object_bytes(ds, "live.txt", b"non-empty", ObjectCondition::Missing, b"")?;
    assert!(matches!(
        catalog.delete(Kind::Bucket, &bucket.name, bucket.revision),
        Err(Error::Conflict(_))
    ));

    // After deleting the object from the non-primary shard, DeleteBucket succeeds!
    objects.delete_object(ds, "live.txt", ObjectCondition::Any)?;
    catalog.delete(Kind::Bucket, &bucket.name, bucket.revision)?;
    assert!(shard_id > 0);

    // Create dynamic Kind::Share until one lands on a non-primary shard, verify filesystem lives there.
    let mut non_primary_share = None;
    for i in 0..32 {
        let sh = catalog.create(Create {
            kind: Kind::Share,
            name: format!("sh-{i}"),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let shard = fx.router.shard_for_dataset_healthy(DatasetId(sh.dataset))?;
        if shard.shard_id != 0 {
            non_primary_share = Some((sh, shard));
            break;
        }
    }
    let (share, shard) = non_primary_share.expect("expected share on non-primary shard");
    let ds_share = DatasetId(share.dataset);
    assert!(shard.pool().contains_filesystem(ds_share)?);
    assert!(!fx.owner.contains_filesystem(ds_share)?);
    let port = catalog.files_port(ds_share)?;
    assert_eq!(
        port.export_info()?.root,
        shard.filesystem(ds_share, false)?.root()
    );
    catalog.delete(Kind::Share, &share.name, share.revision)?;
    Ok(())
}

#[test]
fn multidisk_sqs_store_router_shards_queue_cells_across_disks() -> Result<()> {
    use crate::runtime::sqs::MicroStoreSqsRouter;
    use contracts::sqs::{CreateQueueReq, ReceiveMessageReq, SendMessageReq, SqsPort};
    use sqs::{SqsConfig, SqsEngine, SqsStoreRouter, cell::store::queue_hash};

    let fx = MultiDiskFixture::open(3)?;
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    ));
    let sqs_router: Arc<dyn SqsStoreRouter> =
        Arc::new(MicroStoreSqsRouter::new(Arc::clone(&fx.router)));
    let engine = SqsEngine::open_with_router(
        sqs_router,
        Arc::clone(&fx.slab),
        Arc::clone(&table_router) as Arc<dyn TablePort>,
        Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
        SqsConfig::default(),
    );

    // Find a queue name whose pk ("root/<name>") hashes to shard[1].
    let mut target_name = None;
    for i in 0..256 {
        let name = format!("orders-q-{i}");
        let pk = sqs::catalog::SqsCatalog::queue_pk("root", &name);
        let route_key = pool::microstore::sqs_queue_route_key(pk.as_bytes());
        if fx.router.shard_for_key_healthy(&route_key)?.shard_id == 1 {
            target_name = Some((name, pk));
            break;
        }
    }
    let (qname, qpk) = target_name.expect("queue mapping to shard 1");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let created = engine
            .create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name: qname.clone(),
                attributes: BTreeMap::new(),
                tags: BTreeMap::new(),
            })
            .await
            .unwrap();
        engine
            .send_message(&SendMessageReq {
                queue_url: created.queue_url.clone(),
                message_body: "sharded-sqs-payload".into(),
                delay_seconds: None,
                message_attributes: BTreeMap::new(),
                message_system_attributes: BTreeMap::new(),
                message_deduplication_id: None,
                message_group_id: None,
            })
            .await
            .unwrap();

        // Durable SQS cell record MUST live on shard[1] and NOT on shard[0]!
        let qhash = queue_hash(&qpk);
        let shards = fx.router.shards();
        let s0_store =
            sqs::cell::store::CellDurableStore::new(shards[0].raw_store(), Arc::clone(&fx.slab));
        let s1_store =
            sqs::cell::store::CellDurableStore::new(shards[1].raw_store(), Arc::clone(&fx.slab));
        let mut s0_count = 0usize;
        s0_store
            .visit_queue_messages(&qhash, |_| {
                s0_count += 1;
                Ok(())
            })
            .unwrap();
        let mut s1_count = 0usize;
        s1_store
            .visit_queue_messages(&qhash, |_| {
                s1_count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(s0_count, 0);
        assert_eq!(s1_count, 1);

        let rx = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url,
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                wait_time_seconds: Some(0),
                attribute_names: vec![],
                message_system_attribute_names: vec![],
                message_attribute_names: vec![],
                receive_request_attempt_id: None,
            })
            .await
            .unwrap();
        assert_eq!(rx.messages.len(), 1);
        assert_eq!(rx.messages[0].body, "sharded-sqs-payload");
    });
    Ok(())
}

#[test]
fn multidisk_autorag_and_telemetry_aggregate_across_all_shards() -> Result<()> {
    use crate::{
        catalog::Catalog, runtime::telemetry::AgentTelemetryEngine, table_runtime::AgentAutoRagRpc,
    };
    use contracts::{
        auto_rag::{
            CreateAutoRagPolicyReq,
            rpc::{AutoRagRpcReq, AutoRagRpcResp},
        },
        containers::{Create, Directory, Kind, UploadActivity},
        events::{CloudEvent, EventSeverity},
    };
    use transport::AutoRagRpcHandler;

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    let fx = MultiDiskFixture::open(4)?;
    let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    let catalog = Catalog::open(
        Arc::clone(&fx.owner),
        Arc::clone(&fx.router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let user_objects: Arc<dyn ObjectService> =
        Arc::new(MicroStoreObjectRouter::new(Arc::clone(&fx.router)));
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    ));
    table_router.attach_auto_rag_objects(Arc::clone(&catalog), Arc::clone(&user_objects));

    let rag_rpc = AgentAutoRagRpc::new(Arc::clone(&table_router));

    // Create target RAG tables on shard[0] and shard[1].
    let tid0 = fx.find_table_id_for_shard(0, 700);
    let tid1 = fx.find_table_id_for_shard(1, 800);
    let bucket = catalog.create(Create {
        kind: Kind::Bucket,
        name: "docs-kb".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);

    let p0: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"rag-s0","source_bucket":"docs-kb","prefix_filter":"a/","target_table":"rag_t0","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();
    let p1: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"rag-s1","source_bucket":"docs-kb","prefix_filter":"b/","target_table":"rag_t1","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();

    rag_rpc.handle(AutoRagRpcReq::EnsureTableAndUpsertPolicy {
        table_id: tid0,
        policy: p0.into_policy(1_700_000_000_000)?,
    })?;
    rag_rpc.handle(AutoRagRpcReq::EnsureTableAndUpsertPolicy {
        table_id: tid1,
        policy: p1.into_policy(1_700_000_000_000)?,
    })?;

    // Both ensured targets are visible through the same lookup the indexer uses.
    for (name, expected_id) in [("rag_t0", tid0), ("rag_t1", tid1)] {
        assert_eq!(
            table_router
                .get_table_schema_by_name(&TableName::parse(name)?)?
                .id,
            expected_id
        );
    }

    let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag resp: {other:?}"),
    };
    let ids: Vec<&str> = listed.iter().map(|p| p.policy_id.as_str()).collect();
    assert_eq!(ids, vec!["rag-s0", "rag-s1"]);

    // Put object in docs-kb and process event on shard[1]'s Auto-RAG worker!
    user_objects.put_object_bytes(
        ds,
        "b/architecture.md",
        b"gamja multidisk microstore zero-copy architecture guide",
        ObjectCondition::Missing,
        b"",
    )?;
    let evt = CloudEvent::new(
        "evt-rag-s1",
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        1_700_000_001_000,
        "docs-kb/b/architecture.md",
        EventSeverity::Info,
        serde_json::json!({"bucket": "docs-kb", "key": "b/architecture.md", "dataset_id": ds.0, "etag": "e1"}),
    );
    rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
        event: evt,
        dataset_hint_id: Some(ds.0),
    })?;
    let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
        AutoRagRpcResp::Drained(n) => n,
        other => panic!("unexpected drain resp: {other:?}"),
    };
    assert!(drained >= 1);
    let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
        policy_id: "rag-s1".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected status resp: {other:?}"),
    };
    assert_eq!(status.stats.indexed_objects, 1);

    // AgentTelemetryEngine aggregates total/used/available disk bytes strictly across MicroStoreRouter shards!
    let mut tcfg = cfg;
    tcfg.datasets.metadata_directory = Some(fx._dir.path().join("telem"));
    std::fs::create_dir_all(tcfg.datasets.metadata_directory.as_ref().unwrap())?;
    let telemetry = AgentTelemetryEngine::open(&tcfg, Arc::clone(&fx.router))?;
    let agg = telemetry.aggregate_disk_bytes()?;
    let shards_cap: u64 = fx
        .router
        .shards()
        .iter()
        .map(|s| {
            s.raw_store()
                .nonblocking_probe_stats()
                .unwrap()
                .devices
                .iter()
                .map(|d| d.capacity)
                .sum::<u64>()
        })
        .sum();
    assert_eq!(agg.total_bytes, shards_cap);
    assert_eq!(agg.total_bytes, agg.used_bytes + agg.available_bytes);
    assert!(telemetry.sample_once()?.flushed_1m > 0);
    Ok(())
}

#[path = "block_tests.rs"]
mod block_tests;

#[test]
fn microstore_router_migrates_legacy_sqs_platform_tables_across_four_shards() -> Result<()> {
    use crate::runtime::sqs::MicroStoreSqsRouter;
    use contracts::{
        sqs::{
            GetQueueUrlReq, ListMessageMoveTasksReq, ListQueuesReq, SqsPort, platform_table_specs,
        },
        table::{
            AttributeType, AttributeValue, EnsurePlatformTableSpec, GlobalSecondaryIndex,
            KeyAttribute, KeySchema, PlatformService, Projection, PutItemReq, ReturnValues,
            TableId,
            platform_specs::{SQS_MOVE_TASKS_TABLE, SQS_QUEUES_TABLE},
        },
    };
    use sqs::{SqsConfig, SqsEngine, SqsStoreRouter};

    let fx = MultiDiskFixture::open(4)?;
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&fx.router),
        TableRuntimeConfig::default(),
        Arc::clone(&fx.slab),
        None,
    ));

    // Place the two legacy SQS tables on distinct shards (`TableId(2)` and `TableId(3)`).
    let legacy_queues = EnsurePlatformTableSpec {
        name: SQS_QUEUES_TABLE.to_owned(),
        service: PlatformService::Sqs,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: vec![
            GlobalSecondaryIndex {
                name: "by_arn".to_owned(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "queue_arn".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                projection: Projection::All,
            },
            GlobalSecondaryIndex {
                name: "by_dlq_target".to_owned(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "dlq_target_arn".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "pk".to_owned(),
                        kind: AttributeType::String,
                    }),
                },
                projection: Projection::All,
            },
        ],
        ttl: None,
    }
    .to_table_schema(TableId(2), 100)?;

    let legacy_move_tasks = EnsurePlatformTableSpec {
        name: SQS_MOVE_TASKS_TABLE.to_owned(),
        service: PlatformService::Sqs,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "source_arn".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "task_id".to_owned(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: vec![GlobalSecondaryIndex {
            name: "by_handle".to_owned(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "task_handle".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::All,
        }],
        ttl: None,
    }
    .to_table_schema(TableId(3), 101)?;

    table_router.create_table_with_id(&legacy_queues)?;
    table_router.create_table_with_id(&legacy_move_tasks)?;

    // Seed the AWS-form partition key as persisted before the ARN hard cut.
    let dlq_arn = "arn:aws:sqs:us-east-1:root:multi-dlq";
    let dlq_wire_arn = "arn:aws:sqs:us-east-1:000000000000:multi-dlq";
    let q_url = "http://sqs.local/000000000000/multi-dlq";
    table_router.put_item(&PutItemReq {
        table_id: TableId(2),
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("root/multi-dlq".into())),
            ("namespace".into(), AttributeValue::S("root".into())),
            ("queue_name".into(), AttributeValue::S("multi-dlq".into())),
            ("queue_arn".into(), AttributeValue::S(dlq_arn.into())),
            ("queue_url".into(), AttributeValue::S(q_url.into())),
            ("fifo".into(), AttributeValue::Bool(false)),
            ("content_based_dedup".into(), AttributeValue::Bool(false)),
            ("tags_json".into(), AttributeValue::S("{}".into())),
            ("created_ts".into(), AttributeValue::N("1700000000".into())),
            (
                "last_modified_ts".into(),
                AttributeValue::N("1700000000".into()),
            ),
            ("last_purge_ms".into(), AttributeValue::N("0".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    table_router.put_item(&PutItemReq {
        table_id: TableId(3),
        item: BTreeMap::from([
            ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
            ("task_id".into(), AttributeValue::S("mt-shard".into())),
            ("status".into(), AttributeValue::S("COMPLETED".into())),
            ("approx_moved".into(), AttributeValue::N("9".into())),
            ("started_ts".into(), AttributeValue::N("1700000300".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let sqs_router: Arc<dyn SqsStoreRouter> =
        Arc::new(MicroStoreSqsRouter::new(Arc::clone(&fx.router)));
    let engine = SqsEngine::open_with_router(
        sqs_router,
        Arc::clone(&fx.slab),
        Arc::clone(&table_router) as Arc<dyn TablePort>,
        Arc::clone(&table_router) as Arc<dyn PlatformTableEnsurePort>,
        SqsConfig::default(),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listed = engine
            .list_queues(&ListQueuesReq {
                namespace: "root".into(),
                queue_name_prefix: Some("multi-".into()),
                max_results: None,
                next_token: None,
            })
            .await
            .unwrap();
        assert_eq!(listed.queue_urls, vec![q_url.to_owned()]);

        let got = engine
            .get_queue_url(&GetQueueUrlReq {
                namespace: "root".into(),
                queue_name: "multi-dlq".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(got.queue_url, q_url);

        let moves = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq_wire_arn.into(),
                max_results: Some(10),
            })
            .await
            .unwrap();
        assert_eq!(moves.results.len(), 1);
        assert_eq!(moves.results[0].source_arn, dlq_wire_arn);
        assert_eq!(moves.results[0].approximate_number_of_messages_moved, 9);
        assert_eq!(moves.results[0].task_handle.as_deref(), Some("mt-shard"));

        engine.shutdown().await;
    });

    // Idempotent second ensure preserves the exact TableIds on their original shards.
    let reply = table_router.ensure_platform_tables(&platform_table_specs())?;
    assert_eq!(reply.tables.len(), 2);
    assert_eq!(reply.tables[0].table_id, TableId(2));
    assert_eq!(reply.tables[1].table_id, TableId(3));
    assert!(!reply.tables[0].created);
    assert!(!reply.tables[1].created);
    Ok(())
}

fn pure_rendezvous_winner(domain: &[u8], key: &[u8], shard_ids: &[u32]) -> u32 {
    let mut best: Option<(u64, u32)> = None;
    for &sid in shard_ids {
        let mut h = blake3::Hasher::new();
        h.update(domain);
        h.update(&sid.to_be_bytes());
        h.update(key);
        let digest = h.finalize();
        let score = u64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap());
        let rank = (score, sid);
        if best.is_none_or(|b| rank > b) {
            best = Some(rank);
        }
    }
    best.unwrap().1
}

fn read_routed_object(
    svc: &MicroStoreObjectRouter,
    dataset: DatasetId,
    key: &str,
) -> Result<Vec<u8>> {
    let reply = svc.open_read(dataset, key).ok_or(Error::NotFound)??;
    let mut buf = Vec::new();
    svc.get_range(&reply.object, 0, reply.object.size, &mut buf)?;
    Ok(buf)
}

#[test]
fn object_router_preserves_existing_objects_across_add_disk_and_reopen_while_new_datasets_use_new_shards()
-> Result<()> {
    let dir = TempDir::new()?;
    let limits = volume::Limits::default();
    let fabric_path = dir.path().join("slabs.img");
    let make_disk = |idx: usize| DiskSpec {
        disk_id: format!("disk-{idx}"),
        control_path: dir.path().join(format!("disk-{idx}")),
        devices: Vec::new(),
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    };

    // Deterministically select datasets whose pure rendezvous winner flips from shard 0..4 to 4..6.
    let mut flipping = Vec::new();
    for raw in 10..2000u64 {
        let k = raw.to_be_bytes();
        let before = pure_rendezvous_winner(b"gamja/microstore/dataset/v1", &k, &[0, 1, 2, 3]);
        let after = pure_rendezvous_winner(b"gamja/microstore/dataset/v1", &k, &[0, 1, 2, 3, 4, 5]);
        if before < 4 && after >= 4 {
            flipping.push((DatasetId(raw), before, after));
            if flipping.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(flipping.len(), 2);
    let (existing_ds, old_sid, flipped_new_sid) = flipping[0];
    let (new_ds, _, new_ds_sid) = flipping[1];

    let small_v1 = b"small-inline-object-v1".to_vec();
    let small_v2 = b"small-inline-object-v2-updated".to_vec();
    let large_v1 = vec![0x5Au8; 128 * 1024];

    // Phase 1: Start with 4 shards, store small + large objects via normal MicroStoreObjectRouter.
    {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            fabric_path.clone(),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits: limits.clone(),
                ..MicroStoreConfig::default()
            },
            (0..4).map(make_disk).collect(),
            16 << 20,
            Some(fabric),
        )?);
        let shards_guard = router.shards();
        let specs: Vec<_> = shards_guard
            .iter()
            .map(|s| (s.owner.as_ref(), 1usize))
            .collect();
        let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);

        let obj_router = MicroStoreObjectRouter::new(Arc::clone(&router));
        obj_router.put_object_bytes(
            existing_ds,
            "alpha.txt",
            &small_v1,
            ObjectCondition::Any,
            b"",
        )?;
        obj_router.put_object_bytes(
            existing_ds,
            "blob.bin",
            &large_v1,
            ObjectCondition::Any,
            b"",
        )?;
        assert_eq!(
            router.shard_for_dataset_healthy(existing_ds)?.shard_id,
            old_sid
        );

        // Phase 2: Add 2 new disks (shards 4 & 5) live.
        let added4 = router.add_disk(make_disk(4))?;
        let added5 = router.add_disk(make_disk(5))?;
        assert_eq!(added4, vec![4]);
        assert_eq!(added5, vec![5]);
        let s4 = router.shard_by_id(4).unwrap();
        let s5 = router.shard_by_id(5).unwrap();
        let mut extra_workers = crate::lifecycle::ApprovalWorkers::start(&[
            (s4.owner.as_ref(), 1),
            (s5.owner.as_ref(), 1),
        ])?;

        // Existing dataset must STILL route to `old_sid`, remain readable, and update in-place
        // with zero divergent copy on `flipped_new_sid`.
        assert_eq!(
            router.shard_for_dataset_healthy(existing_ds)?.shard_id,
            old_sid
        );
        assert_eq!(
            read_routed_object(&obj_router, existing_ds, "alpha.txt")?,
            small_v1
        );
        assert_eq!(
            read_routed_object(&obj_router, existing_ds, "blob.bin")?,
            large_v1
        );
        obj_router.put_object_bytes(
            existing_ds,
            "alpha.txt",
            &small_v2,
            ObjectCondition::Any,
            b"",
        )?;
        assert_eq!(
            read_routed_object(&obj_router, existing_ds, "alpha.txt")?,
            small_v2
        );

        let flipped_shard = router.shard_by_id(flipped_new_sid).unwrap();
        assert!(
            matches!(
                flipped_shard
                    .user_objects()
                    .head_object(existing_ds, "alpha.txt"),
                Err(Error::NotFound)
            ),
            "post-add update must not create a divergent split copy on the new shard"
        );

        // New dataset whose pure rendezvous winner is in 4..6 must use the newly added shard.
        obj_router.put_object_bytes(
            new_ds,
            "fresh.txt",
            b"uses-new-shard",
            ObjectCondition::Any,
            b"",
        )?;
        assert_eq!(
            router.shard_for_dataset_healthy(new_ds)?.shard_id,
            new_ds_sid
        );
        assert_eq!(
            read_routed_object(&obj_router, new_ds, "fresh.txt")?,
            b"uses-new-shard"
        );

        extra_workers.shutdown()?;
        workers.shutdown()?;
    }

    // Phase 3: Reopen all 6 shards after restart; both existing and new datasets stay reachable.
    {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            fabric_path,
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let reopened = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            (0..6).map(make_disk).collect(),
            16 << 20,
            Some(fabric),
        )?);
        let shards_guard = reopened.shards();
        let specs: Vec<_> = shards_guard
            .iter()
            .map(|s| (s.owner.as_ref(), 1usize))
            .collect();
        let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);

        let obj_router = MicroStoreObjectRouter::new(Arc::clone(&reopened));
        assert_eq!(
            reopened.shard_for_dataset_healthy(existing_ds)?.shard_id,
            old_sid
        );
        assert_eq!(
            read_routed_object(&obj_router, existing_ds, "alpha.txt")?,
            small_v2
        );
        assert_eq!(
            read_routed_object(&obj_router, existing_ds, "blob.bin")?,
            large_v1
        );
        assert_eq!(
            reopened.shard_for_dataset_healthy(new_ds)?.shard_id,
            new_ds_sid
        );
        assert_eq!(
            read_routed_object(&obj_router, new_ds, "fresh.txt")?,
            b"uses-new-shard"
        );

        workers.shutdown()?;
    }
    Ok(())
}

#[test]
fn table_router_preserves_existing_tables_across_add_disk_and_reopen() -> Result<()> {
    let dir = TempDir::new()?;
    let limits = volume::Limits::default();
    let fabric_path = dir.path().join("slabs.img");
    let make_disk = |idx: usize| DiskSpec {
        disk_id: format!("disk-{idx}"),
        control_path: dir.path().join(format!("disk-{idx}")),
        devices: Vec::new(),
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    };

    let mut flipping = Vec::new();
    for raw in 10..2000u64 {
        let k = raw.to_be_bytes();
        let before = pure_rendezvous_winner(b"gamja/microstore/key/v1", &k, &[0, 1, 2, 3]);
        let after = pure_rendezvous_winner(b"gamja/microstore/key/v1", &k, &[0, 1, 2, 3, 4]);
        if before < 4 && after == 4 {
            flipping.push((TableId(raw), before));
            if flipping.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(flipping.len(), 2);
    let (existing_tid, old_sid) = flipping[0];
    let (new_tid, _) = flipping[1];

    {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            fabric_path.clone(),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits: limits.clone(),
                ..MicroStoreConfig::default()
            },
            (0..4).map(make_disk).collect(),
            16 << 20,
            Some(fabric),
        )?);
        let shards_guard = router.shards();
        let specs: Vec<_> = shards_guard
            .iter()
            .map(|s| (s.owner.as_ref(), 1usize))
            .collect();
        let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);

        let table_router = MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig::default(),
            slab,
            None,
        );
        table_router.create_table_with_id(&user_schema(existing_tid, "orders"))?;
        table_router.put_item(&PutItemReq {
            table_id: existing_tid,
            item: item("ord-1", "42"),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let added = router.add_disk(make_disk(4))?;
        assert_eq!(added, vec![4]);
        let s4 = router.shard_by_id(4).unwrap();
        let mut extra = crate::lifecycle::ApprovalWorkers::start(&[(s4.owner.as_ref(), 1)])?;

        // Existing table stays on `old_sid` and serves reads & updates.
        assert_eq!(
            router
                .shard_for_key_healthy(&existing_tid.0.to_be_bytes())?
                .shard_id,
            old_sid
        );
        let got = table_router.get_item(&GetItemReq {
            table_id: existing_tid,
            key: key("ord-1"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        assert_eq!(
            got.item.unwrap().get("val"),
            Some(&AttributeValue::S("42".into()))
        );

        // New table whose pure rendezvous winner is shard 4 lands on shard 4.
        table_router.create_table_with_id(&user_schema(new_tid, "invoices"))?;
        assert_eq!(
            router
                .shard_for_key_healthy(&new_tid.0.to_be_bytes())?
                .shard_id,
            4
        );

        extra.shutdown()?;
        workers.shutdown()?;
    }

    // Reopen with all 5 shards: both tables remain reachable on their pinned shards.
    {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            fabric_path,
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let reopened = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            (0..5).map(make_disk).collect(),
            16 << 20,
            Some(fabric),
        )?);
        let shards_guard = reopened.shards();
        let specs: Vec<_> = shards_guard
            .iter()
            .map(|s| (s.owner.as_ref(), 1usize))
            .collect();
        let mut workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(shards_guard);

        let table_router = MicroStoreTableRouter::new(
            Arc::clone(&reopened),
            TableRuntimeConfig::default(),
            slab,
            None,
        );
        let got = table_router.get_item(&GetItemReq {
            table_id: existing_tid,
            key: key("ord-1"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        assert_eq!(
            got.item.unwrap().get("val"),
            Some(&AttributeValue::S("42".into()))
        );
        assert_eq!(
            reopened
                .shard_for_key_healthy(&new_tid.0.to_be_bytes())?
                .shard_id,
            4
        );
        table_router.delete_table(new_tid)?;
        workers.shutdown()?;
    }
    Ok(())
}

#[test]
fn shield_observes_local_publication_once_and_transport_only_forwards() -> Result<()> {
    use crate::{
        catalog::Catalog,
        runtime::{AgentQuotaRuntime, AgentShieldRuntime},
    };
    use contracts::{
        containers::{Create, Directory, Kind, UploadActivity},
        security_shield::{RansomwareAlertPayload, ShieldPolicy},
    };
    use model::{ChunkId, ObjectReference, PublicationRequest, PutOutcome};
    use transport::{
        ClientConfig, MultiplexServices, ObjectClient, ObjectServices, ServerConfig,
        start_multiplex,
    };

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    let mut fx = MultiDiskFixture::open(4)?;
    let cfg: crate::AgentConfig =
        toml::from_str("devices = []\n[nfs_root]\ndataset = 20\ncreate = true").unwrap();
    let catalog = Catalog::open(
        Arc::clone(&fx.owner),
        Arc::clone(&fx.router),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let bucket = catalog.create(Create {
        kind: Kind::Bucket,
        name: "shield-outcome".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let dataset = DatasetId(bucket.dataset);
    let root = DatasetId(20);
    let files = fx.owner.filesystem(root, true)?;

    // Exercise the exact serving stack produced by the production builder.
    let quota = Arc::new(AgentQuotaRuntime::new(
        Arc::clone(&fx.router),
        Arc::clone(&catalog),
    )?);
    let user = crate::runtime::start::build_user_object_router(
        &fx.router,
        Some(&files),
        &catalog,
        &quota,
    )?;
    let shield = Arc::new(AgentShieldRuntime::new(
        "shield-outcome",
        Arc::clone(&fx.router),
        catalog,
    ));
    let wrapped = shield.wrap_objects(user);
    shield.detector().update_policy(ShieldPolicy {
        min_burst_ops: 2,
        min_burst_bytes: 1,
        compression_ratio_floor: 0.01,
        auto_quarantine_principal: false,
        auto_worm_freeze: false,
        ..Default::default()
    })?;

    let body = b"sample";
    // The latest main's mutation classification correctly excludes fresh creates.
    for key in [
        "once.txt",
        "forwarded.txt",
        "journal-over.txt",
        "oneshot-over.txt",
        "multibatch-over.txt",
        "resumed-over.txt",
    ] {
        assert!(matches!(
            wrapped.put_object_bytes(dataset, key, b"prior", ObjectCondition::Missing, &[])?,
            PutOutcome::Committed { .. }
        ));
    }
    let shard = fx.router.shard_for_dataset_healthy(dataset)?;
    let manifest_stored_bytes = |receipt: &model::PreparedReceipt| -> Result<(u64, usize)> {
        let mut cursor = shard.pool().blob().manifest(receipt)?;
        let mut total = 0u64;
        let mut extents = 0usize;
        while let Some((_, ptr)) = cursor.next_extent()? {
            total += u64::from(ptr.unwrap().stored_len);
            extents += 1;
        }
        Ok((total, extents))
    };
    let mixed_payload = |len: usize, seed: u64| -> Vec<u8> {
        // Tile a 512 KiB mixed compressible/pseudo-random block so FastCDC cuts at its
        // 64 KiB target cadence (~80+ extents for 5+ MiB) while CAS keeps slab usage tiny.
        let tile_len = len.min(512 * 1024);
        let mut tile = Vec::with_capacity(tile_len);
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ seed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let pattern = b"gamja-shield-exact-stored-bytes-segment-0123456789abcdef\n";
        while tile.len() < tile_len {
            let text_end = (tile.len() + 16 * 1024).min(tile_len);
            while tile.len() < text_end {
                let take = pattern.len().min(text_end - tile.len());
                tile.extend_from_slice(&pattern[..take]);
            }
            let rand_end = (tile.len() + 16 * 1024).min(tile_len);
            while tile.len() < rand_end {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                tile.push(state as u8);
            }
        }
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let take = tile.len().min(len - out.len());
            out.extend_from_slice(&tile[..take]);
        }
        out
    };
    struct FailAfterBytes {
        data: Vec<u8>,
        fail_at: usize,
        pos: usize,
    }
    impl std::io::Read for FailAfterBytes {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.fail_at {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "injected mid-stream failure",
                ));
            }
            let remain = (self.fail_at - self.pos).min(self.data.len() - self.pos);
            let n = buf.len().min(remain);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let req = PublicationRequest {
        dataset_id: dataset,
        key: "once.txt".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"signature"),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    };
    let publication = wrapped.publication().expect("local publication receiver");
    let first = publication.put_object_once(&req, &mut body.as_slice())?;
    let PutOutcome::Committed { info, stored_bytes } = &first else {
        panic!("local PUT must never be Forwarded");
    };
    let ObjectReference::Blob(receipt) = &info.reference else {
        panic!("ordinary bucket must use Blob");
    };
    let (expected, _) = manifest_stored_bytes(receipt)?;
    assert_eq!(*stored_bytes, expected);
    assert!(expected > 0);
    assert!(shield.recent_events().is_empty());

    let replay = publication.put_object_once(&req, &mut body.as_slice())?;
    assert!(matches!(replay, PutOutcome::Replayed { .. }));
    assert_eq!(replay.info(), first.info());
    assert!(
        shield.recent_events().is_empty(),
        "replay must not count as another write"
    );

    let root_outcome =
        wrapped.put_object_bytes(root, "root.txt", body, ObjectCondition::Missing, &[])?;
    assert!(
        matches!(root_outcome, PutOutcome::Committed { stored_bytes, .. } if stored_bytes == body.len() as u64)
    );
    assert!(matches!(
        root_outcome.info().reference,
        ObjectReference::File(_)
    ));

    let zero = vec![0u8; 128 * 1024];
    let root_zero =
        wrapped.put_object_bytes(root, "root-zero.txt", &zero, ObjectCondition::Missing, &[])?;
    assert!(matches!(
        root_zero,
        PutOutcome::Committed {
            stored_bytes: 0,
            ..
        }
    ));
    assert_eq!(root_zero.info().size, zero.len() as u64);

    let config = ServerConfig::loopback(0, "shield-outcome-local-fixture-token-32");
    let server = start_multiplex(
        config,
        MultiplexServices::default().with_objects(ObjectServices::single(
            Arc::clone(&wrapped),
            std::num::NonZeroU64::MIN,
        )),
    )?;
    let client = ObjectClient::with_config(
        ClientConfig::new(server.address(), "shield-outcome-local-fixture-token-32"),
        1,
    )?;
    let forwarded =
        client.put_object_bytes(dataset, "forwarded.txt", body, ObjectCondition::Any, &[])?;
    assert!(matches!(forwarded, PutOutcome::Forwarded { .. }));
    assert_eq!(
        wrapped.head_object(dataset, "forwarded.txt")?,
        *forwarded.info()
    );
    let events = shield.recent_events();
    assert_eq!(events.len(), 1);
    let event = RansomwareAlertPayload::from_cloud_event(&events[0])?;
    assert_eq!(event.burst_ops, 2);
    assert_eq!(event.burst_bytes, 2 * body.len() as u64);
    assert_eq!(event.observed_ratio_pct, 100);
    server.shutdown()?;

    // Exercise all four Shield-wrapped publication paths (uncheckpointed journal, one-shot,
    // multi-batch exceeding the former extent bound, and resumed publication) and assert exact
    // detector-side observed stored bytes against independent authoritative extent totals.
    shield.detector().update_policy(ShieldPolicy {
        min_burst_ops: 1,
        min_burst_bytes: 1,
        compression_ratio_floor: 0.01,
        auto_quarantine_principal: false,
        auto_worm_freeze: false,
        ..Default::default()
    })?;

    // 1. Uncheckpointed journal publication (observed before checkpoint).
    let journal_body = mixed_payload(256 * 1024, 1);
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let hold_shard = Arc::clone(&shard);
    let hold_checkpoint = std::thread::spawn(move || -> Result<()> {
        let store = hold_shard.pool().raw_store();
        let _writer = store.begin_write()?;
        let _ = held_tx.send(());
        let _ = release_rx.recv();
        Ok(())
    });
    held_rx.recv().expect("checkpoint blocker acquired writer");
    let journal_outcome = crate::runtime::shield::with_principal("shield-path:journal", || {
        wrapped.put_object_bytes(
            dataset,
            "journal-over.txt",
            &journal_body,
            ObjectCondition::Any,
            &[],
        )
    })?;
    let PutOutcome::Committed {
        info: journal_info,
        stored_bytes: journal_stored,
    } = &journal_outcome
    else {
        panic!("journal PUT must commit locally");
    };
    let ObjectReference::Blob(journal_receipt) = &journal_info.reference else {
        panic!("journal PUT must use Blob");
    };
    assert!(
        matches!(
            shard.pool().blob().manifest(journal_receipt),
            Err(Error::NotFound)
        ),
        "journal publication must be observed before checkpoint materializes its manifest"
    );
    let journal_observed_before_checkpoint = shield.detector().observed_window_totals(
        "shield-path:journal",
        "shield-outcome",
        model::time::now_ms(),
    );
    let journal_alert =
        RansomwareAlertPayload::from_cloud_event(shield.recent_events().last().unwrap())?;
    let _ = release_tx.send(());
    hold_checkpoint.join().expect("checkpoint blocker joined")?;
    shard.owner.runtime().settle_pending(|| {
        Ok(matches!(
            shard.pool().blob().manifest(journal_receipt),
            Err(Error::NotFound)
        ))
    })?;
    let (journal_expected, journal_extents) = manifest_stored_bytes(journal_receipt)?;
    assert!(journal_extents > 0);
    assert!(journal_expected > 0 && journal_expected < journal_body.len() as u64);
    assert_eq!(*journal_stored, journal_expected);
    assert_eq!(
        journal_observed_before_checkpoint,
        Some((1, journal_body.len() as u64, journal_expected))
    );
    assert_eq!(journal_alert.principal_id, "shield-path:journal");
    assert_eq!(journal_alert.burst_ops, 1);
    assert_eq!(journal_alert.burst_bytes, journal_body.len() as u64);
    assert_eq!(
        journal_alert.observed_ratio_pct,
        (journal_expected * 100 / journal_body.len() as u64) as u32
    );

    // 2. One-shot publication (`put_object_once` within `MAX_SMALL_BYTES`).
    let oneshot_body = mixed_payload(256 * 1024, 2);
    let oneshot_req = PublicationRequest {
        dataset_id: dataset,
        key: "oneshot-over.txt".into(),
        request_id: ChunkId::from_bytes(b"oneshot-request"),
        signature: ChunkId::from_bytes(b"oneshot-signature"),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    };
    let oneshot_outcome = crate::runtime::shield::with_principal("shield-path:oneshot", || {
        publication.put_object_once(&oneshot_req, &mut oneshot_body.as_slice())
    })?;
    let PutOutcome::Committed {
        info: oneshot_info,
        stored_bytes: oneshot_stored,
    } = &oneshot_outcome
    else {
        panic!("one-shot publication must commit locally");
    };
    let ObjectReference::Blob(oneshot_receipt) = &oneshot_info.reference else {
        panic!("one-shot publication must use Blob");
    };
    let (oneshot_expected, oneshot_extents) = manifest_stored_bytes(oneshot_receipt)?;
    assert!(oneshot_extents > 0);
    assert!(oneshot_expected > 0 && oneshot_expected < oneshot_body.len() as u64);
    assert_eq!(*oneshot_stored, oneshot_expected);
    assert_eq!(
        shield.detector().observed_window_totals(
            "shield-path:oneshot",
            "shield-outcome",
            model::time::now_ms(),
        ),
        Some((1, oneshot_body.len() as u64, oneshot_expected))
    );
    let oneshot_alert =
        RansomwareAlertPayload::from_cloud_event(shield.recent_events().last().unwrap())?;
    assert_eq!(oneshot_alert.principal_id, "shield-path:oneshot");
    assert_eq!(oneshot_alert.burst_ops, 1);
    assert_eq!(oneshot_alert.burst_bytes, oneshot_body.len() as u64);
    assert_eq!(
        oneshot_alert.observed_ratio_pct,
        (oneshot_expected * 100 / oneshot_body.len() as u64) as u32
    );

    // 3. Multi-batch streaming publication exceeding the former extent bound.
    let multibatch_body = mixed_payload(6 * contracts::MAX_BUFFERED_PUT_BYTES + 137, 3);
    let multibatch_outcome =
        crate::runtime::shield::with_principal("shield-path:multibatch", || {
            wrapped.put_object(
                dataset,
                "multibatch-over.txt",
                &mut multibatch_body.as_slice(),
                ObjectCondition::Any,
                &[],
            )
        })?;
    let PutOutcome::Committed {
        info: multibatch_info,
        stored_bytes: multibatch_stored,
    } = &multibatch_outcome
    else {
        panic!("streaming local stack must not forward");
    };
    let ObjectReference::Blob(multibatch_receipt) = &multibatch_info.reference else {
        panic!("bucket stream must use Blob");
    };
    let (multibatch_expected, multibatch_extents) = manifest_stored_bytes(multibatch_receipt)?;
    assert!(
        multibatch_extents > 64,
        "multi-batch stream must exceed former extent bound, got {multibatch_extents}"
    );
    assert!(multibatch_expected > 0 && multibatch_expected < multibatch_body.len() as u64);
    assert_eq!(*multibatch_stored, multibatch_expected);
    assert_eq!(
        shield.detector().observed_window_totals(
            "shield-path:multibatch",
            "shield-outcome",
            model::time::now_ms(),
        ),
        Some((1, multibatch_body.len() as u64, multibatch_expected))
    );
    let multibatch_alert =
        RansomwareAlertPayload::from_cloud_event(shield.recent_events().last().unwrap())?;
    assert_eq!(multibatch_alert.principal_id, "shield-path:multibatch");
    assert_eq!(multibatch_alert.burst_ops, 1);
    assert_eq!(multibatch_alert.burst_bytes, multibatch_body.len() as u64);
    assert_eq!(
        multibatch_alert.observed_ratio_pct,
        (multibatch_expected * 100 / multibatch_body.len() as u64) as u32
    );

    // 4. Resumed multi-batch publication after mid-stream failure.
    let resumed_body = mixed_payload(2 * contracts::MAX_BUFFERED_PUT_BYTES + 137, 4);
    let resumed_req = PublicationRequest {
        dataset_id: dataset,
        key: "resumed-over.txt".into(),
        request_id: ChunkId::from_bytes(b"resumed-request"),
        signature: ChunkId::from_bytes(b"resumed-signature"),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    };
    let gen_before_partial = shard.pool().raw_store().generation()?;
    let mut partial = FailAfterBytes {
        data: resumed_body.clone(),
        fail_at: contracts::MAX_BUFFERED_PUT_BYTES + 256 * 1024,
        pos: 0,
    };
    let partial_err = crate::runtime::shield::with_principal("shield-path:resumed", || {
        publication.put_object_once(&resumed_req, &mut partial)
    });
    assert!(partial_err.is_err());
    assert!(
        shard.pool().raw_store().generation()? > gen_before_partial,
        "partial stream must persist a pending prefix batch before failing"
    );
    assert_eq!(
        shield.detector().observed_window_totals(
            "shield-path:resumed",
            "shield-outcome",
            model::time::now_ms(),
        ),
        None,
        "failed partial publication must not record a Shield observation"
    );
    let resumed_outcome = crate::runtime::shield::with_principal("shield-path:resumed", || {
        publication.put_object_once(&resumed_req, &mut resumed_body.as_slice())
    })?;
    let PutOutcome::Committed {
        info: resumed_info,
        stored_bytes: resumed_stored,
    } = &resumed_outcome
    else {
        panic!("resumed publication must commit locally");
    };
    let ObjectReference::Blob(resumed_receipt) = &resumed_info.reference else {
        panic!("resumed publication must use Blob");
    };
    let (resumed_expected, resumed_extents) = manifest_stored_bytes(resumed_receipt)?;
    assert!(resumed_extents > 16);
    assert!(resumed_expected > 0 && resumed_expected < resumed_body.len() as u64);
    assert_eq!(*resumed_stored, resumed_expected);
    assert_eq!(
        shield.detector().observed_window_totals(
            "shield-path:resumed",
            "shield-outcome",
            model::time::now_ms(),
        ),
        Some((1, resumed_body.len() as u64, resumed_expected))
    );
    let resumed_alert =
        RansomwareAlertPayload::from_cloud_event(shield.recent_events().last().unwrap())?;
    assert_eq!(resumed_alert.principal_id, "shield-path:resumed");
    assert_eq!(resumed_alert.burst_ops, 1);
    assert_eq!(resumed_alert.burst_bytes, resumed_body.len() as u64);
    assert_eq!(
        resumed_alert.observed_ratio_pct,
        (resumed_expected * 100 / resumed_body.len() as u64) as u32
    );

    // The bucket cache was seeded before the PUT. Isolate observation from background
    // checkpoint workers and assert logical KV read telemetry does not move.
    fx.workers.shutdown()?;
    let reads = || {
        fx.owner.raw_store().telemetry().reads
            + fx.router
                .shards()
                .iter()
                .map(|shard| shard.telemetry().reads)
                .sum::<u64>()
    };
    let before = reads();
    shield.observe_put(
        "size-proof",
        dataset,
        "multibatch-over.txt",
        &multibatch_body,
        &multibatch_outcome,
    );
    assert_eq!(reads(), before);
    assert_eq!(
        shield.detector().observed_window_totals(
            "size-proof",
            "shield-outcome",
            model::time::now_ms(),
        ),
        Some((1, multibatch_body.len() as u64, multibatch_expected))
    );
    let events = shield.recent_events();
    let observed = RansomwareAlertPayload::from_cloud_event(events.last().unwrap())?;
    assert_eq!(observed.burst_ops, 1);
    assert_eq!(observed.burst_bytes, multibatch_body.len() as u64);
    assert_eq!(
        observed.observed_ratio_pct,
        (multibatch_expected * 100 / multibatch_body.len() as u64) as u32
    );
    Ok(())
}
