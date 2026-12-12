//! Consolidated `apps/agent` runtime feature tests:
//! zero-knob tuning, telemetry ring, MicroStore, scrubber, parallel RPO=0 promotion,
//! Object/Table/Block CoW branches, Ransomware Shield, and P2 Auto-RAG.

use super::{base_cfg, bind_ephemeral_listeners, j, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, MaintenanceKind},
    auto_rag::{
        CreateAutoRagPolicyReq, DLQ_PAGE_SIZE,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    controller::ClusterMapEpoch,
    events::{CloudEvent, EventSeverity},
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    routing::{OwnerEpoch, ShardId},
    security_shield::{
        QUARANTINED_MSG, QuarantinedPrincipal, RANSOMWARE_EVENT, RansomwareAlertPayload,
    },
    table::{
        AttributeValue, BranchTableRpcReq, BranchTableRpcResp, FusionStrategy, HybridQueryReq,
        KeyScalar, PutItemReq, ReturnValues, ScanReq, TableBranchContext, TableId,
        VectorSearchPort,
    },
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{BlockConfig, MemoryLimits, MicroStoreDiskSettings, resolve_zero_knob_limits_from},
    lifecycle::{AsyncPromotionReporter, promote_groups_parallel},
    runtime::{ShieldEventSink, with_shield_principal},
};
use model::cdc::FastCdcParams;
use model::{DatasetId, Error, ObjectCondition, Result};
use objects::encode_branch_object_key;
use parking_lot::Mutex;
use placement::MediaClass;
use pool::{DiskSpec, Pool, TELEMETRY_RING_CAPACITY_BYTES};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{ClientConfig, DirectPeerPool, ObjectClient, ShieldRpcReq, ShieldRpcResp};
use volume::Limits;

fn open_agent(
    dir: &Path,
    name: &str,
    bucket: Option<&str>,
    block: bool,
) -> Result<(AgentNode, Option<DatasetId>)> {
    let img = dir.join(format!("{name}.img"));
    drop(Pool::create_image(&img, 64 << 20, Limits::default())?);
    let mut cfg = base_cfg(&img, false);
    if bucket.is_some() {
        cfg.datasets.buckets_enabled = true;
    }
    if block {
        cfg.datasets.shares_enabled = true;
        cfg.block = Some(BlockConfig {
            shard: 1,
            local_writer: None,
            admin_identity: None,
            cold: None,
            standalone_attachment_recovery: false,
        });
    }
    let node = AgentNode::start(cfg)?;
    let ds = match bucket {
        Some(b) => {
            let cat = test_pki().catalog(node.rpc_addr())?;
            let c = contracts::containers::Directory::create(
                &cat,
                contracts::containers::Create {
                    kind: contracts::containers::Kind::Bucket,
                    name: b.into(),
                    read_only: false,
                    uid: None,
                    gid: None,
                    mode: None,
                    creation_token: None,
                },
            )?;
            Some(DatasetId(c.dataset))
        }
        None => None,
    };
    Ok((node, ds))
}

fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < dl {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    f()
}

fn prng(len: usize, seed: u64) -> Vec<u8> {
    let (mut out, mut st) = (
        Vec::with_capacity(len),
        seed.wrapping_add(0x9e37_79b9_7f4a_7c15),
    );
    while out.len() < len {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        let h = blake3::hash(&st.to_le_bytes());
        out.extend_from_slice(&h.as_bytes()[..(len - out.len()).min(32)]);
        st = st.wrapping_add(1);
    }
    out
}

fn hyb_q(
    table_id: TableId,
    dense: Option<(&str, Vec<f32>)>,
    sparse: &str,
    txt: &str,
    cr: bool,
) -> HybridQueryReq {
    let nprobe = dense.as_ref().map(|_| 4);
    let (dense_index, dense_vector) = match dense {
        Some((i, v)) => (Some(i.into()), Some(v)),
        None => (None, None),
    };
    HybridQueryReq {
        table_id,
        dense_index,
        dense_vector,
        sparse_index: Some(sparse.into()),
        sparse_vector: None,
        text_query: Some(txt.into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe,
        ef_search: None,
        consistent_read: cr,
        include_item: true,
        explain: false,
    }
}

#[test]
fn agent_zero_knob_telemetry_ring_microstore_and_scrubber() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ops.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, lim.clone())?);

    let mut cfg = base_cfg(&img, false);
    cfg.limits = MemoryLimits {
        memory_bytes: Some(32 << 20),
        ..MemoryLimits::default()
    };
    cfg.datasets.buckets_enabled = true;
    // Exercise the manual pass in isolation: the periodic scrubber can enter
    // maintenance on its jittered schedule during the subsequent status RPC.
    cfg.gc.scrub_interval_secs = 0;
    (cfg.storage.media_class, cfg.storage.nvme_shards_per_disk) = (MediaClass::Nvme, 3);
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "hdd-0".into(),
            control_path: dir.path().join("hdd0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(4),
        },
        MicroStoreDiskSettings {
            disk_id: "nvme-0".into(),
            control_path: dir.path().join("nvme0"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: None,
        },
    ];
    let res = resolve_zero_knob_limits_from(16 << 30, 8, 4, Some(8 << 30), &cfg, &lim);
    assert!(
        res.hardware.effective_ram_bytes == 8 << 30
            && res.max_connections >= 64
            && (res.scrub_iops_cap, res.background_worker_threads) == (2_000, 8)
    );
    let mut ovc = cfg.clone();
    (
        ovc.storage.max_connections,
        ovc.storage.scrub_iops_cap,
        ovc.storage.background_worker_threads,
    ) = (Some(222), Some(444), Some(6));
    let ov = resolve_zero_knob_limits_from(16 << 30, 8, 4, None, &ovc, &lim);
    assert_eq!(
        (
            ov.max_connections,
            ov.scrub_iops_cap,
            ov.background_worker_threads
        ),
        (222, 444, 6)
    );

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);
    assert_eq!(
        node.microstore_shard_for_key(b"k").shard_id,
        router.shard_for_key(b"k").shard_id
    );
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "nvme-1".into(),
        control_path: dir.path().join("nvme1"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: None,
    })?;
    assert_eq!((added.len(), router.shards().len()), (3, 7));

    assert!(
        node.telemetry_ring().unwrap().capacity_bytes() == TELEMETRY_RING_CAPACITY_BYTES
            && node.sample_telemetry_once()?.flushed_1m > 0
    );
    let admin = test_pki().admin(node.rpc_addr())?;
    {
        let _g = node.maintenance_tracker().enter(MaintenanceKind::Scrub);
        assert!(
            admin
                .status()?
                .in_flight_maintenance
                .contains(&MaintenanceKind::Scrub)
        );
    }
    let srep = node.trigger_scrub()?;
    let maintenance = admin.status()?.in_flight_maintenance;
    assert!(
        maintenance.is_empty(),
        "in-flight maintenance: {maintenance:?}"
    );
    assert_eq!(srep.corruptions_detected, 0, "{srep:?}");
    assert!(
        srep.events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed"),
        "{srep:?}"
    );
    node.shutdown()
}

#[test]
fn agent_parallel_rpo_zero_quorum_promotion_with_stale_primary_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (lim, wid) = (
        Limits::for_memory_budget(32 << 20)?,
        test_pki().csi_writer_id(),
    );
    let mk_rep = |i| {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, i);
        ReplicaId(b)
    };
    let grp = {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, 1);
        ReplicaGroupId(b)
    };
    let acc1 = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: wid,
        },
    };

    let listeners = bind_ephemeral_listeners(3);
    let a: Vec<SocketAddr> = listeners
        .iter()
        .map(transport::PreboundListener::addr)
        .collect();
    let mut ns: Vec<(ReplicaId, SocketAddr, AgentNode)> = (1u8..=3).zip(listeners).map(|(i, listener)| {
        let root = dir.path().join(format!("g1-n{i}"));
        fs::create_dir_all(&root).unwrap();
        let img = root.join("pool.img");
        {
            let blk = Pool::create_image(&img, 32 << 20, lim.clone()).unwrap().offline_block_owner(ShardId(1));
            blk.create(VolumeId([1; 16]), OwnerEpoch(1), (16 * SECTOR_BYTES) as u64).unwrap();
            blk.grant(VolumeId([1; 16]), OwnerEpoch(1), Attachment { generation: 1, writer: wid }).unwrap();
        }
        let peers: String = (1u8..=3).filter(|&p| p != i).map(|p| format!("\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"g1-node-{p}\"\nrack=\"rack-{p}\"\naddress=\"{}\"\nquorum=true\n", mk_rep(p).to_hex(), a[(p - 1) as usize])).collect();
        let role = if i == 1 { "primary" } else { "follower" };
        let mut cfg: AgentConfig = toml::from_str(&format!(
            "node_id=\"g1-node-{i}\"\nrack=\"rack-{i}\"\nreplica_id=\"{}\"\ndevices=[{:?}]\nrpc_bind=\"{}\"\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n[limits]\nmemory_bytes={}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n[block]\nshard=1\n[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes={}\nrpc_timeout_ms=1000\n[replication.reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n{peers}",
            mk_rep(i).to_hex(), img.to_str().unwrap(), a[(i - 1) as usize], test_pki().tls_dir_str(), 32u64 << 20, mk_rep(i).to_hex(), grp.to_hex(), root.join("catchup").to_str().unwrap(), 16u64 << 20
        )).unwrap();
        cfg.network.metrics_bind = None;
        let n = AgentNode::start_with_listener(cfg, listener).unwrap();
        (mk_rep(i), n.rpc_addr(), n)
    }).collect();

    let (cli, p) = (test_pki().block(ns[0].1)?, vec![0xA5; SECTOR_BYTES]);
    cli.write(acc1, 0, &p)?;
    cli.write(acc1, SECTOR_BYTES as u64, &p)?;
    cli.flush(acc1)?;
    assert!(wait_for(3, || ns[1..].iter().all(|(_, _, n)| n
        .agent_admin()
        .status()
        .unwrap()
        .applied_order
        >= 2)));

    let old1 = ns.remove(0).2;
    let (r1, a1) = (old1.replica_id(), old1.rpc_addr());
    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 10,
        min_term: 2,
        unavailable_replicas: vec![r1],
        replica_groups: vec![],
        agents: vec![j(&format!(
            r#"{{"replica_id":"{}","pool_id":"{}","node_id":"g1-node-1","rack":"rack-1","rpc_addr":"{a1}","role":"primary","node_state":"fenced","last_heartbeat_ms":1000}}"#,
            r1.to_hex(),
            "01".repeat(16)
        ))],
    };
    assert!(
        old1.replication_cluster()
            .unwrap()
            .promote_from_cluster_epoch(&epoch)?
            .is_none()
    );
    assert!(matches!(
        test_pki()
            .block(a1)?
            .write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x5A; SECTOR_BYTES]),
        Err(Error::Conflict(_))
    ));
    old1.shutdown()?;

    let (ba, bb) = (
        vec![ns[0].2.replication_cluster().unwrap().clone()],
        vec![ns[1].2.replication_cluster().unwrap().clone()],
    );
    let (ra, rb) = thread::scope(|s| {
        (
            s.spawn(|| promote_groups_parallel(&ba, &epoch))
                .join()
                .unwrap(),
            s.spawn(|| promote_groups_parallel(&bb, &epoch))
                .join()
                .unwrap(),
        )
    });
    assert!(ra.failures.is_empty() && rb.failures.is_empty());
    let os: Vec<_> = ra.outcomes.iter().chain(&rb.outcomes).collect();
    assert!(
        os.len() == 2
            && os.iter().filter(|o| o.promoted_locally).count() == 1
            && os
                .iter()
                .all(|o| o.new_term == AuthorityTerm(2) && o.durable_order >= 2)
    );
    let reporter = AsyncPromotionReporter::new();
    reporter.submit_async(ra).join().unwrap();
    assert_eq!(reporter.drain_reports()[0].epoch, 2);

    let np = ns
        .iter()
        .find(|(_, _, n)| n.agent_admin().status().unwrap().role == ReplicaRole::Primary)
        .unwrap()
        .1;
    let ncli = test_pki().block(np)?;
    let mut got = vec![0u8; SECTOR_BYTES];
    ncli.read(acc1, 0, &mut got)?;
    assert_eq!(got, vec![0xA5; SECTOR_BYTES]);
    ncli.write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x7E; SECTOR_BYTES])?;
    ncli.flush(acc1)?;
    for (_, _, n) in ns {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn agent_branch_runtime_objects_tables_and_block_cow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, ds) = open_agent(dir.path(), "branch", Some("demo"), true)?;
    let (ds, tid) = (ds.unwrap(), TableId(55));

    // 1. Object branch isolation.
    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;
    objs.put_object_bytes(ds, "a.txt", b"main-a", ObjectCondition::Any, b"")?;
    objs.put_object_bytes(ds, "b.txt", b"main-b", ObjectCondition::Any, b"")?;
    node.branch_store()?.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("feat-obj")?,
        parent_branch: None,
        scope: BranchScope::Bucket("demo".into()),
        as_of: None,
    })?;
    let sel = BranchSelector {
        branch_name: Some("feat-obj".into()),
        as_of_ms: None,
    };
    let (ea, eb, ec) = (
        encode_branch_object_key(&sel, "a.txt")?,
        encode_branch_object_key(&sel, "b.txt")?,
        encode_branch_object_key(&sel, "c.txt")?,
    );
    objs.put_object_bytes(ds, &ea, b"branch-a-v2", ObjectCondition::Any, b"")?;
    objs.put_object_bytes(ds, &ec, b"branch-c", ObjectCondition::Any, b"")?;
    objs.delete_object(ds, &eb, ObjectCondition::Any)?;
    let read_o = |k: &str| -> Result<Vec<u8>> {
        let (h, mut b) = (objs.head_object(ds, k)?, vec![]);
        objs.get_range(&h, 0, h.size, &mut b)?;
        Ok(b)
    };
    assert!(
        read_o("a.txt")? == b"main-a"
            && read_o(&ea)? == b"branch-a-v2"
            && objs.head_object(ds, "c.txt").is_err()
            && objs.head_object(ds, &eb).is_err()
    );
    assert_eq!(
        objs.list_objects(ds, &encode_branch_object_key(&sel, "")?, None, 16)?
            .objects
            .into_iter()
            .map(|o| o.key)
            .collect::<Vec<_>>(),
        vec![ea, ec]
    );

    // 2. Table branch + remote `__gamja_table_branch` RPC + `as_of` + vector/hybrid branch queries.
    let tr = node.table_runtime().unwrap();
    tr.create_table(&j(r#"{"id":55,"name":"docs","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"vec-idx","vector_attr":"emb","dimension":2,"metric":"Cosine","quantization":"Float32","nlist":2}],"sparse_indexes":[{"name":"bm25-idx","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000}"#))?;
    let mk_put = |sk: i64, body: &str, emb: [f32; 2]| PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S("p1".into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("body".into(), AttributeValue::S(body.into())),
            ("emb".into(), AttributeValue::V(emb.to_vec())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    };
    tr.put_item_branch(&mk_put(1, "main initial", [1.0, 0.0]), None)?;
    tr.record_branch_timestamp(10_000)?;
    tr.put_item_branch(&mk_put(1, "main overwritten", [0.0, 1.0]), None)?;
    tr.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("feat-tbl")?,
        parent_branch: None,
        scope: BranchScope::Table("docs".into()),
        as_of: None,
    })?;

    let peer_pool = test_pki().console_peer_pool();
    let rpc = peer_pool.branch_table_client(node.rpc_addr(), Duration::from_secs(5))?;
    let bctx = TableBranchContext {
        branch_name: Some("feat-tbl".into()),
        as_of_ms: None,
    };
    let BranchTableRpcResp::PutItem(_) = rpc.call(&BranchTableRpcReq::PutItem {
        req: mk_put(2, "branch consensus rust", [1.0, 0.0]),
        ctx: bctx.clone(),
    })?
    else {
        panic!("expected PutItem reply");
    };
    let BranchTableRpcResp::DeleteItem(_) = rpc.call(&BranchTableRpcReq::DeleteItem {
        req: contracts::table::DeleteItemReq {
            table_id: TableId(55),
            key: contracts::table::TableKey {
                pk: KeyScalar::String("p1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            condition: None,
            return_values: ReturnValues::None,
        },
        ctx: bctx.clone(),
    })?
    else {
        panic!("expected DeleteItem reply");
    };
    let BranchTableRpcResp::Scan(scan_resp) = rpc.call(&BranchTableRpcReq::Scan {
        req: ScanReq {
            table_id: TableId(55),
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            segment: 0,
            total_segments: 1,
            limit: 16,
            exclusive_start_key: None,
        },
        ctx: bctx.clone(),
    })?
    else {
        panic!("expected Scan reply");
    };
    assert_eq!(
        (scan_resp.items.len(), scan_resp.items[0].get("body")),
        (1, Some(&AttributeValue::S("branch consensus rust".into())))
    );
    let hist = tr.get_item_branch(&j(r#"{"table_id":55,"key":{"pk":{"String":"p1"},"sk":{"Number":"1"}},"consistent_read":false,"projection_expr":null,"expr_attr_names":{}}"#), Some(&TableBranchContext { branch_name: None, as_of_ms: Some(10_000) }))?;
    assert_eq!(
        hist.item.unwrap().get("body"),
        Some(&AttributeValue::S("main initial".into()))
    );
    assert_eq!(tr.vector_query_branch(&j(r#"{"table_id":55,"index_name":"vec-idx","partition_key":null,"vector":[1.0,0.0],"top_k":4,"nprobe":null,"oversample":null,"filter":null,"consistent_read":false,"include_vector":false,"include_item":true}"#), Some(&bctx))?.hits.len(), 1);
    assert!(
        tr.hybrid_query_branch(
            &hyb_q(
                tid,
                Some(("vec-idx", vec![1.0, 0.0])),
                "bm25-idx",
                "consensus",
                false
            ),
            Some(&bctx)
        )?
        .items
        .len()
            == 1
            && !tr.list_branches(None)?.is_empty()
    );

    // 3. Block CoW volume branch isolation.
    let (adm, own, vol, att) = (
        node.block_admin().unwrap(),
        node.block_owner().unwrap(),
        VolumeId([0x42; 16]),
        Attachment {
            generation: 1,
            writer: [0x11; 16],
        },
    );
    adm.create(vol, OwnerEpoch(1), (SECTOR_BYTES * 16) as u64)?;
    adm.grant(vol, OwnerEpoch(1), att)?;
    let acc = Access {
        volume: vol,
        shard: adm.shard(),
        owner_epoch: OwnerEpoch(1),
        attachment: att,
    };
    own.write(acc, 0, &vec![0xAA; SECTOR_BYTES])?;
    own.flush(acc)?;
    node.clone_volume_cow_branch(vol, BranchId::parse("csi-snap-1")?, None)?
        .write(0, &vec![0xCC; SECTOR_BYTES])?;
    let (mut mr, mut br) = (vec![0u8; SECTOR_BYTES], vec![0u8; SECTOR_BYTES]);
    own.read(acc, 0, &mut mr)?;
    node.open_volume_cow_branch(vol, BranchId::parse("csi-snap-1")?, None)?
        .read(0, &mut br)?;
    assert!(mr == vec![0xAA; SECTOR_BYTES] && br == vec![0xCC; SECTOR_BYTES]);
    node.shutdown()
}

struct RecSink(Mutex<Vec<CloudEvent>>);
impl ShieldEventSink for RecSink {
    fn emit(&self, e: &CloudEvent) -> Result<()> {
        self.0.lock().push(e.clone());
        Ok(())
    }
}

#[test]
fn agent_shield_detector_zero_fp_boundaries_cloudevent_and_quarantine() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, ds) = open_agent(dir.path(), "shield", Some("finance"), false)?;
    let ds = ds.unwrap();
    let sink = Arc::new(RecSink(Mutex::new(Vec::new())));
    node.attach_shield_event_sink(sink.clone());
    let mut rx = node.subscribe_shield_events();
    node.shield_detector().update_policy(j(r#"{"enabled":true,"compression_ratio_floor":0.96,"min_burst_ops":6,"min_burst_bytes":131072,"window_secs":30,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":86400,"exempt_principals":["svc:restic-agent"],"exempt_buckets":[]}"#))?;

    let objs = test_pki().objects(node.rpc_addr(), 1, "user")?;
    let peer_pool = test_pki().console_peer_pool();
    let sh_rpc = peer_pool.shield_client(node.rpc_addr(), Duration::from_secs(5))?;
    let put = |k: &str, d: &[u8], ct: &[u8]| {
        objs.put_object(ds, k, &mut Cursor::new(d), ObjectCondition::Missing, ct)
    };

    for i in 0..8u64 {
        put(
            &format!("lake/p-{i:02}.parquet"),
            &[&b"PAR1"[..], &prng(32 * 1024, 10 + i)].concat(),
            b"application/octet-stream",
        )?;
        put(
            &format!("assets/i-{i:02}.png"),
            &[&b"\x89PNG\r\n\x1a\n"[..], &prng(32 * 1024, 200 + i)].concat(),
            b"image/png",
        )?;
        put(
            &format!("docs/r-{i:02}.csv"),
            format!("row,acct,bal\n{i},core,{}\n", i * 50)
                .repeat(512)
                .as_bytes(),
            b"text/csv",
        )?;
    }
    with_shield_principal("svc:restic-agent", || {
        for i in 0..8u64 {
            assert!(
                node.shield_detector()
                    .record_write(contracts::shield::WriteObservation {
                        principal: "svc:restic-agent",
                        bucket: "finance",
                        key: &format!("docs/e-{i}.csv.locked"),
                        magic: b"\xaa\xbb\xcc\xdd",
                        raw_bytes: 32 * 1024,
                        compressed_bytes: 32 * 1024,
                        is_overwrite_or_delete: true,
                        now_ms: 1_700_000_000 + i
                    })
                    .is_none()
            );
        }
    });
    assert!(node.shield_detector().suspected_alerts_total() == 0 && sink.0.lock().is_empty());

    for i in 0..6u64 {
        objs.delete_object(ds, &format!("docs/r-{i:02}.csv"), ObjectCondition::Any)?;
    }
    for i in 0..6u64 {
        put(
            &format!("docs/r-{i:02}.csv.locked"),
            &prng(32 * 1024, 900 + i),
            b"application/octet-stream",
        )?;
    }
    let em = sink.0.lock().clone();
    let alert = RansomwareAlertPayload::from_cloud_event(&em[0])?;
    assert!(
        em[0].event_type == RANSOMWARE_EVENT
            && em[0].severity == EventSeverity::Critical
            && alert.bucket == "finance"
            && alert.delete_ops == 6
            && alert.extension_mutated_ops == 6
            && alert.has_ransomware_signal()
    );
    let status_reply = match sh_rpc.call(&ShieldRpcReq::Status)? {
        ShieldRpcResp::Status(s) => s,
        other => panic!("unexpected shield reply: {other:?}"),
    };
    assert!(
        rx.try_recv().unwrap().event_type == RANSOMWARE_EVENT
            && status_reply.suspected_alerts_total >= 1
    );

    let qrec = |id: &str| -> QuarantinedPrincipal {
        j(&format!(
            r#"{{"principal_id":"{id}","reason":"burst","incident_id":"inc-1","quarantined_at_ms":1700000500,"quarantined_by":"engine"}}"#
        ))
    };
    sh_rpc.call(&ShieldRpcReq::Quarantine(qrec("user:mallory")))?;
    assert!(node.is_quarantined("user:mallory"));
    assert!(
        matches!(with_shield_principal("user:mallory", || node.shield_runtime().check_write_allowed("user:mallory")), Err(Error::Conflict(ref m)) if m == QUARANTINED_MSG)
    );
    node.shield_runtime().quarantine().set_block_reads(true);
    assert!(
        matches!(node.shield_runtime().check_read_allowed("user:mallory"), Err(Error::Conflict(ref m)) if m == QUARANTINED_MSG)
    );
    node.shield_runtime().quarantine().set_block_reads(false);
    sh_rpc.call(&ShieldRpcReq::Quarantine(qrec("agent:data-plane")))?;
    assert!(
        matches!(objs.put_object(ds, "docs/blk.csv", &mut Cursor::new(b"no"), ObjectCondition::Any, b"text/csv"), Err(Error::Conflict(ref m)) if m == QUARANTINED_MSG)
    );
    sh_rpc.call(&ShieldRpcReq::Unquarantine {
        principal_id: "agent:data-plane".into(),
    })?;
    put("docs/ok.csv", b"ok", b"text/csv")?;
    sh_rpc.call(&ShieldRpcReq::Unquarantine {
        principal_id: "user:mallory".into(),
    })?;
    assert!(!node.is_quarantined("user:mallory"));
    drop((objs, sh_rpc));
    thread::sleep(Duration::from_millis(20));
    node.shutdown()
}

#[test]
fn agent_p2_auto_rag_mode1_bm25_mode2_incremental_and_dlq_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (node, ds) = open_agent(dir.path(), "rag", Some("kbase"), false)?;
    let ds = ds.unwrap();
    let rt = node.table_runtime().unwrap();
    rt.auto_rag()
        .set_fastcdc_params(FastCdcParams::new(2048, 4096, 8192));
    let pki = test_pki();
    let peer_pool = pki.console_peer_pool();
    let (objs, rag_rpc, tbl) = (
        pki.objects(node.rpc_addr(), 1, "user")?,
        peer_pool.autorag_client(node.rpc_addr(), Duration::from_secs(5))?,
        pki.table(node.rpc_addr())?,
    );
    let push_evt = |id: &str, kind: &str, key: &str, etag: Option<&str>| -> Result<()> {
        let mut d = json!({"bucket": "kbase", "key": key, "dataset_id": ds.0});
        if let Some(e) = etag {
            (d["etag"], d["content_type"]) = (json!(e), json!("text/markdown"));
        }
        let event = CloudEvent::new(
            id,
            "gamja/gw-s3",
            kind,
            1_700_000_001_000,
            format!("kbase/{key}"),
            EventSeverity::Info,
            d,
        );
        rag_rpc.call(&AutoRagRpcReq::EnqueueEvent {
            event,
            dataset_hint_id: Some(ds.0),
        })?;
        Ok(())
    };

    // Mode 1: BM25 put, search, and atomic delete.
    let p1 = j::<CreateAutoRagPolicyReq>(r#"{"policy_id":"bm25","source_bucket":"kbase","prefix_filter":"docs/","target_table":"rag_bm25","sparse_index_name":"rag_bm25_idx","chunk_tokens":64,"chunk_overlap":12,"sparse_bm25":true,"max_object_bytes":8388608,"enabled":true}"#).into_policy(1_700_000_000_000)?;
    let s1 = rt.ensure_auto_rag_table(TableId(970), &p1)?;
    rt.upsert_auto_rag_policy(&p1)?;
    objs.put_object_bytes(
        ds,
        "docs/seoul.md",
        "서울역 고속철도 rust nvme storage 엔진".as_bytes(),
        ObjectCondition::Any,
        &[],
    )?
    .into_info();
    push_evt(
        "e1",
        "io.gamja.storage.object.put",
        "docs/seoul.md",
        Some("et1"),
    )?;
    assert!(wait_for(5, || rt
        .auto_rag_status("bm25")
        .is_ok_and(|s| s.stats.indexed_objects >= 1)));
    assert_eq!(
        tbl.hybrid_query(&hyb_q(
            s1.id,
            None,
            "rag_bm25_idx",
            "서울역 rust nvme",
            true
        ))?
        .items[0]
            .key
            .pk,
        KeyScalar::String("rag#kbase#docs/seoul.md".into())
    );
    objs.delete_object(ds, "docs/seoul.md", ObjectCondition::Any)?;
    push_evt(
        "e2",
        "io.gamja.storage.object.delete",
        "docs/seoul.md",
        None,
    )?;
    assert!(wait_for(5, || rt
        .auto_rag_status("bm25")
        .is_ok_and(|s| s.stats.deleted_objects >= 1)));
    assert!(
        tbl.hybrid_query(&hyb_q(
            s1.id,
            None,
            "rag_bm25_idx",
            "서울역 rust nvme",
            true
        ))?
        .items
        .is_empty()
    );

    // Mode 2: Mock `/v1/embeddings` + incremental FastCDC diff + secret masking + DLQ replay.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let (fail, embedded, stop) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let (fc, ec, sc) = (fail.clone(), embedded.clone(), stop.clone());
    let srv = thread::spawn(move || {
        while !sc.load(Ordering::Relaxed) {
            let Ok((mut st, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = (
                st.set_nonblocking(false),
                st.set_read_timeout(Some(Duration::from_secs(2))),
            );
            let (mut raw, mut buf, mut end, mut clen) = (vec![], [0u8; 4096], None, 0usize);
            while let Ok(n) = st.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if end.is_none()
                    && let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    end = Some(p + 4);
                    clen = String::from_utf8_lossy(&raw[..p])
                        .split("\r\n")
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                }
                if end.is_some_and(|e| raw.len() >= e + clen) {
                    break;
                }
            }
            let Some(e) = end else { continue };
            assert!(
                String::from_utf8_lossy(&raw[..e])
                    .to_ascii_lowercase()
                    .contains("authorization: bearer sk-rag-secret-9999")
            );
            if fc.load(Ordering::Relaxed) {
                let _ = write!(
                    st,
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 22\r\nConnection: close\r\n\r\n503 sk-rag-secret-9999"
                );
                continue;
            }
            let req: Value = serde_json::from_slice(&raw[e..e + clen]).unwrap();
            let inputs = req["input"].as_array().unwrap();
            ec.fetch_add(inputs.len(), Ordering::Relaxed);
            let data: Vec<Value> = inputs
                .iter()
                .enumerate()
                .map(|(i, _)| json!({"index": i, "embedding": [0.5, 0.5, 0.5, 0.5]}))
                .collect();
            let body = serde_json::to_vec(&json!({"data": data})).unwrap();
            let _ = write!(
                st,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = st.write_all(&body);
        }
    });

    let p2 = j::<CreateAutoRagPolicyReq>(&format!(r#"{{"policy_id":"hybrid","source_bucket":"kbase","prefix_filter":"guides/","target_table":"rag_hyb","vector_index_name":"rag_dense","sparse_index_name":"rag_bm25","chunk_tokens":512,"chunk_overlap":32,"sparse_bm25":true,"dense_embed":{{"endpoint_url":"http://{addr}/v1/embeddings","model":"nomic","api_key":"sk-rag-secret-9999","dimensions":4,"allow_local_loopback":true}},"max_object_bytes":16777216,"enabled":true}}"#)).into_policy(1_700_000_000_000)?;
    let s2 = rt.ensure_auto_rag_table(TableId(971), &p2)?;
    rt.upsert_auto_rag_policy(&p2)?;
    assert_eq!(
        rt.list_auto_rag_policies()?
            .into_iter()
            .find(|p| p.policy_id == "hybrid")
            .unwrap()
            .dense_embed
            .unwrap()
            .api_key
            .as_ref()
            .map(contracts::SecretString::expose_secret),
        Some("****9999")
    );

    let mut paras: Vec<String> = (0..250).map(|i| format!("## Sec {i:03}\nParagraph {i:03} explains Gamja FastCDC and NVMe placement token_{i:04}.\n\n")).collect();
    objs.put_object_bytes(
        ds,
        "guides/m.md",
        paras.concat().as_bytes(),
        ObjectCondition::Any,
        &[],
    )?
    .into_info();
    push_evt(
        "m1",
        "io.gamja.storage.object.put",
        "guides/m.md",
        Some("v1"),
    )?;
    assert!(wait_for(5, || rt
        .auto_rag_status("hybrid")
        .is_ok_and(|s| s.stats.indexed_objects >= 1)));
    let v1_emb = embedded.load(Ordering::Relaxed);
    assert!(v1_emb >= 4);

    paras[120] = "## Sec 120\nUpdated paragraph adds Korean 감자 자동 색인 support.\n\n".into();
    objs.put_object_bytes(
        ds,
        "guides/m.md",
        paras.concat().as_bytes(),
        ObjectCondition::Any,
        &[],
    )?
    .into_info();
    push_evt(
        "m2",
        "io.gamja.storage.object.put",
        "guides/m.md",
        Some("v2"),
    )?;
    assert!(wait_for(5, || rt
        .auto_rag_status("hybrid")
        .is_ok_and(|s| s.stats.indexed_objects >= 2)));
    let delta = embedded.load(Ordering::Relaxed) - v1_emb;
    assert!(
        delta > 0
            && delta < v1_emb
            && rt.auto_rag_status("hybrid")?.stats.skipped_unchanged_chunks > 0
    );
    assert!(
        !tbl.hybrid_query(&hyb_q(
            s2.id,
            Some(("rag_dense", vec![0.5; 4])),
            "rag_bm25",
            "감자 자동 색인",
            true
        ))?
        .items
        .is_empty()
    );

    fail.store(true, Ordering::Relaxed);
    objs.put_object_bytes(
        ds,
        "guides/fail.md",
        b"dlq test payload",
        ObjectCondition::Any,
        &[],
    )?
    .into_info();
    push_evt(
        "m3",
        "io.gamja.storage.object.put",
        "guides/fail.md",
        Some("vf"),
    )?;
    assert!(wait_for(5, || rt
        .list_auto_rag_dlq(Some("hybrid"), DLQ_PAGE_SIZE, None)
        .is_ok_and(|page| !page.entries.is_empty())));
    let dlq = rt
        .list_auto_rag_dlq(Some("hybrid"), DLQ_PAGE_SIZE, None)?
        .entries;
    assert!(
        dlq.len() == 1
            && dlq[0].object_key == "guides/fail.md"
            && !dlq[0].error.contains("sk-rag-secret-9999")
    );
    fail.store(false, Ordering::Relaxed);
    let rep = rt.replay_auto_rag_dlq(Some("hybrid"), 16)?;
    assert!(
        (rep.attempted, rep.recovered, rep.still_failing) == (1, 1, 0)
            && rt
                .list_auto_rag_dlq(Some("hybrid"), DLQ_PAGE_SIZE, None)?
                .entries
                .is_empty()
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
    node.shutdown()
}

#[test]
fn agent_console_ssot_auto_rag_and_projection_state_handlers_e2e() -> Result<()> {
    use contracts::{
        auto_rag::AutoRagPolicy,
        projection::{
            CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
            ProjectionRbacScope, ProjectionRef, ProjectionSource,
        },
    };

    let dir = tempfile::tempdir()?;
    let (node, ds) = open_agent(dir.path(), "ssot-e2e", Some("kbase"), false)?;
    let ds = ds.unwrap();
    let rt = node.table_runtime().unwrap();
    let pki = test_pki();
    let objs = pki.objects(node.rpc_addr(), 1, "user")?;
    let peer_pool = pki.console_peer_pool();
    let rag_rpc = peer_pool.autorag_client(node.rpc_addr(), Duration::from_secs(5))?;
    let proj_rpc = peer_pool.projection_client(node.rpc_addr(), Duration::from_secs(5))?;

    let raw_secret = "sk-console-e2e-secret-4321";
    let pol_with_secret = j::<CreateAutoRagPolicyReq>(&format!(
        r#"{{"policy_id":"console-rag-1","source_bucket":"kbase","prefix_filter":"docs/","target_table":"rag_console_tbl","chunk_tokens":64,"chunk_overlap":12,"sparse_bm25":true,"dense_embed":{{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"{raw_secret}","dimensions":1536}},"max_object_bytes":8388608,"enabled":true}}"#
    ))
    .into_policy(1_700_000_000_000)?;
    rag_rpc.call(&AutoRagRpcReq::UpsertPolicy(pol_with_secret))?;

    // Live agent runtime has the real unmasked secret; RPC readback MUST mask it.
    let live_pol = rt.auto_rag().get_policy("console-rag-1")?.unwrap();
    assert_eq!(
        live_pol
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_ref())
            .map(|k| k.expose_secret()),
        Some(raw_secret)
    );
    let listed_pols: Vec<AutoRagPolicy> = match rag_rpc.call(&AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(listed_pols.len(), 1);
    assert!(!format!("{listed_pols:?}").contains(raw_secret));
    assert_eq!(
        listed_pols[0]
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_ref())
            .map(|k| k.expose_secret()),
        Some("****4321")
    );
    let AutoRagRpcResp::Statuses(statuses) = rag_rpc.call(&AutoRagRpcReq::GetStatuses {
        policy_ids: vec!["missing-rag".into(), "console-rag-1".into()],
    })?
    else {
        panic!("expected batched Auto-RAG statuses");
    };
    assert_eq!(statuses.len(), 2);
    assert!(statuses[0].is_none());
    assert_eq!(statuses[1].as_ref().unwrap().policy, listed_pols[0]);

    // Updating the policy without `api_key` preserves the unmasked secret in live runtime.
    let pol_update = j::<CreateAutoRagPolicyReq>(
        r#"{"policy_id":"console-rag-1","source_bucket":"kbase","prefix_filter":"docs/","target_table":"rag_console_tbl","chunk_tokens":128,"chunk_overlap":16,"sparse_bm25":true,"dense_embed":{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","dimensions":1536},"max_object_bytes":8388608,"enabled":true}"#,
    )
    .into_policy(1_700_000_005_000)?;
    rag_rpc.call(&AutoRagRpcReq::UpsertPolicy(pol_update))?;
    assert_eq!(
        rt.auto_rag()
            .get_policy("console-rag-1")?
            .unwrap()
            .dense_embed
            .as_ref()
            .and_then(|d| d.api_key.as_ref())
            .map(|k| k.expose_secret()),
        Some(raw_secret)
    );

    // Register a BM25-only policy without creating its target table yet -> event lands in real DLQ!
    let bm25_pol = j::<CreateAutoRagPolicyReq>(
        r#"{"policy_id":"console-dlq-1","source_bucket":"kbase","prefix_filter":"notes/","target_table":"rag_dlq_tbl","sparse_index_name":"rag_bm25_idx","chunk_tokens":64,"chunk_overlap":12,"sparse_bm25":true,"max_object_bytes":8388608,"enabled":true}"#,
    )
    .into_policy(1_700_000_000_000)?;
    rag_rpc.call(&AutoRagRpcReq::UpsertPolicy(bm25_pol.clone()))?;
    objs.put_object_bytes(
        ds,
        "notes/replay.md",
        b"gamja storage-native auto-rag replay document",
        ObjectCondition::Any,
        &[],
    )?
    .into_info();
    let evt = CloudEvent::new(
        "evt-dlq-1",
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        1_700_000_001_000,
        "kbase/notes/replay.md",
        EventSeverity::Info,
        json!({"bucket": "kbase", "key": "notes/replay.md", "dataset_id": ds.0, "etag": "et-dlq"}),
    );
    rag_rpc.call(&AutoRagRpcReq::EnqueueEvent {
        event: evt,
        dataset_hint_id: Some(ds.0),
    })?;
    assert!(wait_for(5, || rt
        .list_auto_rag_dlq(Some("console-dlq-1"), DLQ_PAGE_SIZE, None)
        .is_ok_and(|page| page.entries.len() == 1)));
    let dlq_via_rpc = match rag_rpc.call(&AutoRagRpcReq::ListPolicyDlq {
        policy_id: "console-dlq-1".into(),
        limit: None,
        after: None,
    })? {
        AutoRagRpcResp::PolicyDlq(reply) => reply.page.entries,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(dlq_via_rpc.len(), 1);
    let entry_id = dlq_via_rpc[0].entry_id.clone();

    // Now create the missing target table and replay via `/v1/autorag/admin`!
    let _ = rt.ensure_auto_rag_table(TableId(975), &bm25_pol)?;
    rag_rpc.call(&AutoRagRpcReq::ReplayDlq {
        policy_id: Some("console-dlq-1".into()),
        entry_id: Some(entry_id),
        limit: 64,
    })?;
    let after_status = match rag_rpc.call(&AutoRagRpcReq::GetStatus {
        policy_id: "console-dlq-1".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected autorag status reply: {other:?}"),
    };
    assert!(after_status.dlq_entries.is_empty());
    assert_eq!(after_status.stats.indexed_objects, 1);

    // Delete via `/v1/autorag/admin` removes from live runtime and fails closed with NotFound on retry.
    rag_rpc.call(&AutoRagRpcReq::DeletePolicy {
        policy_id: "console-rag-1".into(),
    })?;
    assert!(matches!(
        rag_rpc.call(&AutoRagRpcReq::GetStatus {
            policy_id: "console-rag-1".into(),
        })?,
        AutoRagRpcResp::Status(None)
    ));
    assert!(matches!(
        rag_rpc.call(&AutoRagRpcReq::DeletePolicy {
            policy_id: "console-rag-1".into(),
        }),
        Err(model::Error::NotFound)
    ));

    // 2. Projection create/list/get/delete via `/v1/projection/*` persists in live ProjectionStore.
    let proj_req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-console-e2e")?,
        export_path: "/s3/kbase".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "kbase".into(),
            prefix: "docs/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    proj_rpc.call(&ProjectionRpcReq::Create(Box::new(proj_req.clone())))?;
    assert!(matches!(
        proj_rpc.call(&ProjectionRpcReq::Create(Box::new(proj_req))),
        Err(model::Error::Conflict(_))
    ));
    let fetched: ProjectionRef = match proj_rpc.call(&ProjectionRpcReq::Get(
        ProjectionId::parse("proj-console-e2e")?,
    ))? {
        ProjectionRpcResp::Get(Some(p)) => p,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert_eq!(fetched.projection_id.as_str(), "proj-console-e2e");
    assert_eq!(fetched.copied_bytes, 0);
    let listed = match proj_rpc.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert_eq!(listed, vec![fetched]);
    proj_rpc.call(&ProjectionRpcReq::Delete(
        contracts::projection::DeleteProjectionReq {
            projection_id: ProjectionId::parse("proj-console-e2e")?,
        },
    ))?;
    assert!(matches!(
        proj_rpc.call(&ProjectionRpcReq::Get(ProjectionId::parse(
            "proj-console-e2e"
        )?))?,
        ProjectionRpcResp::Get(None)
    ));
    let after_del = match proj_rpc.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert!(after_del.is_empty());

    node.shutdown()
}

#[test]
fn agent_controller_console_gateway_3way_ssot_mtls_e2e() -> Result<()> {
    use super::sign_leaf;
    use contracts::{
        auto_rag::AutoRagPolicy,
        branch::{
            BranchDiffEntry, BranchDiffKind, BranchRef, DiffBranchReq, MergeBranchReq, MergeReport,
            MergeStrategy,
        },
        events::{OUTBOX_INGEST_PATH, OutboxEventRecord, data_plane_events},
        projection::{
            CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
            ProjectionMode, ProjectionRbacScope, ProjectionRef, ProjectionSource,
        },
        table::{
            GetItemReq, PartitionDirectorySnapshot, PartitionId, PartitionRange, TableIdCatalog,
            TableKey, TableName, TablePort, TableSpec, allocate_table_incarnation,
        },
    };
    use pki::{CaAuthority, PeerRole, now_secs};
    use std::net::{IpAddr, Ipv4Addr};
    use table::auto_rag::{chunk_sort_key, default_rag_table_schema, object_partition_key};
    use transport::{
        ControllerClient, ControllerHttpResponse, CreateTableReply, CreateTableRequest,
        DescribeTableReply, DescribeTableRequest, MultiplexServices, ServerConfig, TableSplitPort,
        bootstrap::write_pki_files_atomic, start_controller_tls,
    };

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ssot-3way.img");
    drop(Pool::create_image(&img, 48 << 20, Limits::default())?);

    // Bootstrap mTLS PKI with separate Controller, Agent, Console, and GatewayNfs certs.
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("ssot-3way-test", now)?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 10, PeerRole::Controller, "ctrl-1")?;
    let (ag_cert, ag_key) = sign_leaf(&ca, now, 11, PeerRole::Agent, "agent-3way")?;
    let (con_cert, con_key) = sign_leaf(&ca, now, 12, PeerRole::Console, "console-1")?;
    let (nfs_cert, nfs_key) = sign_leaf(&ca, now, 13, PeerRole::GatewayNfs, "gw-nfs-1")?;
    let (s3_cert, s3_key) = sign_leaf(&ca, now, 14, PeerRole::GatewayS3, "gw-s3-1")?;
    let (admin_cert, admin_key) = sign_leaf(&ca, now, 15, PeerRole::CliAdmin, "cli-admin")?;

    let pki_dir = dir.path().join("agent-pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &ag_cert, &ag_key)?;

    let table_catalog = Arc::new(Mutex::new(Vec::<DescribeTableReply>::new()));
    let controller_catalog = Arc::clone(&table_catalog);
    let ingested = Arc::new(Mutex::new(Vec::new()));
    let ingested_by_handler = Arc::clone(&ingested);
    let ctrl_handler = Arc::new(move |req: transport::ControllerHttpRequest| {
        let catalog = Arc::clone(&controller_catalog);
        let ingested = Arc::clone(&ingested_by_handler);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    contracts::controller::binary_codec::encode_heartbeat_batch_reply(
                        &contracts::controller::HeartbeatBatchReply {
                            revision: 1,
                            epoch: 1,
                            server_time_ms: 1_700_000_000_000,
                            domain_revisions:
                                contracts::controller::ControlDomainRevisions::default(),
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, 1, &[], &[])
                        .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/tables/create" => {
                    if req.peer.as_ref().map(|peer| peer.role) != Some(PeerRole::CliAdmin) {
                        return ControllerHttpResponse::json(
                            403,
                            br#"{"error":"forbidden"}"#.to_vec(),
                        );
                    }
                    let mut create: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                    create.validate().unwrap();
                    assert_eq!(create.initial_partitions, 1);
                    let mut catalog = catalog.lock();
                    let max_id = catalog.iter().map(|entry| entry.schema.id.get()).max();
                    let id = TableIdCatalog::next_user_id(0, max_id.unwrap_or_default()).unwrap();
                    create.spec.incarnation = allocate_table_incarnation();
                    let schema = create.spec.into_schema(id);
                    let directory = PartitionDirectorySnapshot {
                        table_id: id,
                        epoch: 1,
                        partitions: vec![PartitionRange {
                            id: PartitionId(id.get()),
                            table_id: id,
                            start_key: Vec::new(),
                            end_key: None,
                            group_id: ReplicaGroupId([1; 16]),
                            epoch: 1,
                        }],
                    };
                    catalog.push(DescribeTableReply {
                        schema: schema.clone(),
                        directory: directory.clone(),
                    });
                    let reply = CreateTableReply { schema, directory };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/tables/describe" => {
                    let selector: DescribeTableRequest = serde_json::from_slice(&req.body).unwrap();
                    selector.validate().unwrap();
                    let catalog = catalog.lock();
                    match catalog.iter().find(|entry| {
                        selector.table_id == Some(entry.schema.id)
                            || selector.table_name.as_deref() == Some(&entry.schema.name)
                    }) {
                        Some(reply) => {
                            ControllerHttpResponse::json(200, serde_json::to_vec(reply).unwrap())
                        }
                        None => ControllerHttpResponse::json(
                            404,
                            br#"{"error":"not found","code":"not_found"}"#.to_vec(),
                        ),
                    }
                }
                "/v1/ctrl/ops/shield/status" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&contracts::security_shield::ShieldStatusReply {
                        policy: Default::default(),
                        active_worm_locks: vec![],
                        quarantined_principals: vec![],
                        suspected_alerts_total: 0,
                    })
                    .unwrap(),
                ),
                OUTBOX_INGEST_PATH => {
                    assert_eq!(
                        req.peer.as_ref().map(|peer| peer.role),
                        Some(PeerRole::Agent)
                    );
                    let event: CloudEvent = serde_json::from_slice(&req.body).unwrap();
                    event.validate().unwrap();
                    let mut ingested = ingested.lock();
                    ingested.push(event.clone());
                    let record = OutboxEventRecord {
                        seq: ingested.len() as u64,
                        event,
                        created_at_ms: model::time::now_ms(),
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&record).unwrap())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ControllerHttpResponse> + Send>>
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-3way\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=200\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=true\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    cfg.storage.media_class = MediaClass::Nvme;
    cfg.storage.nvme_shards_per_disk = 4;
    let node = AgentNode::start(cfg)?;
    assert!(node.microstore_router().shards().len() >= 4);
    let router = node.table_router().unwrap();

    let ctrl_pool = DirectPeerPool::new_mtls(&ca_pem, &ctrl_cert, &ctrl_key)?;
    let con_pool = DirectPeerPool::new_mtls(&ca_pem, &con_cert, &con_key)?;
    let nfs_pool = DirectPeerPool::new_mtls(&ca_pem, &nfs_cert, &nfs_key)?;
    let t = Duration::from_secs(5);
    let admin = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &ca_pem,
        &admin_cert,
        &admin_key,
    )?;
    let ctrl_table = ctrl_pool.table_client(node.rpc_addr(), t)?;
    let create_table = |spec: TableSpec| {
        let reply = admin
            .create_table(&CreateTableRequest {
                spec,
                initial_partitions: 1,
            })
            .expect("CliAdmin creates table through controller");
        ctrl_table
            .sync_table_schema(&reply.schema)
            .expect("controller publishes committed table to enrolled agent");
        reply.schema
    };
    let orders = create_table(j::<TableSpec>(
        r#"{"name":"orders","key_schema":{"partition_key":{"name":"pk","kind":"String"}}}"#,
    ));

    // 1. Real Branch SSOT across Controller mTLS <-> Console mTLS <-> live BranchStore!
    let ctrl_br = ctrl_pool.branch_client(node.rpc_addr(), t)?;
    let con_br = con_pool.branch_client(node.rpc_addr(), t)?;
    let create_req = CreateBranchReq {
        branch_id: BranchId::parse("exp/ctrl-3way")?,
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
    };
    let created: BranchRef = match ctrl_br
        .call(&BranchRpcReq::CreateBranch(create_req))
        .expect("create branch for controller-created orders table")
    {
        BranchRpcResp::CreatedBranch(b) => b,
        other => panic!("unexpected branch reply: {other:?}"),
    };
    let con_fetched: BranchRef =
        match con_br.call(&BranchRpcReq::GetBranch(BranchId::parse("exp/ctrl-3way")?))? {
            BranchRpcResp::Branch(Some(b)) => b,
            other => panic!("unexpected branch reply: {other:?}"),
        };
    assert_eq!(con_fetched, created);

    // Mutate a real key on the branch overlay and verify Controller sees real non-empty diff & merge!
    let orders_shard = node
        .microstore_router()
        .shard_for_key_healthy(&orders.id.get().to_be_bytes())?;
    let raw_store = orders_shard.raw_store();
    let view = orders_shard
        .branch_store()
        .open_view(&created.branch_id, None)?;
    view.put(b"order/100", b"branch-value-100")?;

    let diff_req = DiffBranchReq {
        source_branch: BranchId::parse("exp/ctrl-3way")?,
        target_branch: BranchId::main(),
        prefix_hex: None,
        limit: Some(64),
    };
    let diff: Vec<BranchDiffEntry> = match ctrl_br.call(&BranchRpcReq::DiffBranches(diff_req))? {
        BranchRpcResp::Diff(d) => d,
        other => panic!("unexpected branch diff reply: {other:?}"),
    };
    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].kind, BranchDiffKind::Added);

    let merge_req = MergeBranchReq {
        source_branch: BranchId::parse("exp/ctrl-3way")?,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
    };
    let report: MergeReport = match ctrl_br.call(&BranchRpcReq::MergeBranch(merge_req))? {
        BranchRpcResp::Merge(r) => r,
        other => panic!("unexpected branch merge reply: {other:?}"),
    };
    assert_eq!(report.merged_keys, 1);
    assert_eq!(
        raw_store.snapshot()?.get(b"order/100")?.as_deref(),
        Some(b"branch-value-100".as_slice())
    );
    ctrl_br.call(&BranchRpcReq::DeleteBranch(
        contracts::branch::DeleteBranchReq {
            branch_id: BranchId::parse("exp/ctrl-3way")?,
        },
    ))?;
    let con_list_after = match con_br.call(&BranchRpcReq::ListBranches { scope: None })? {
        BranchRpcResp::Branches(b) => b,
        other => panic!("unexpected branch list reply: {other:?}"),
    };
    assert!(con_list_after.is_empty());

    // 2. Real Auto-RAG SSOT across Controller mTLS <-> Console mTLS <-> live AutoRagRuntime!
    let ctrl_rag = ctrl_pool.autorag_client(node.rpc_addr(), t)?;
    let con_rag = con_pool.autorag_client(node.rpc_addr(), t)?;
    let s3_objs = ObjectClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        1,
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?
    .with_scope("user")?;

    let rag_pol = j::<CreateAutoRagPolicyReq>(
        r#"{"policy_id":"ctrl-rag-3way","source_bucket":"kbase","prefix_filter":"docs/","target_table":"rag_3way_tbl","sparse_index_name":"rag_bm25_idx","chunk_tokens":64,"chunk_overlap":12,"sparse_bm25":true,"max_object_bytes":8388608,"enabled":true}"#,
    )
    .into_policy(1_700_000_000_000)?;
    let unallocated_id = TableId(976);
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::EnsureTableAndUpsertPolicy {
            table_id: unallocated_id,
            policy: rag_pol.clone(),
        }),
        Err(Error::Conflict(msg))
            if msg == "Auto-RAG target must be created with CreateTable on enrolled agents"
    ));
    assert!(matches!(
        router.get_table_schema(unallocated_id),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(rag_pol.clone())),
        Err(Error::NotFound)
    ));
    let mut new_disabled = rag_pol.clone();
    new_disabled.enabled = false;
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(new_disabled)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        ctrl_rag.call(&AutoRagRpcReq::ListPolicies)?,
        AutoRagRpcResp::Policies(Vec::new())
    );

    let target_name = TableName::parse(&rag_pol.target_table)?;
    let target = create_table(default_rag_table_schema(unallocated_id, &rag_pol)?.into());
    ctrl_rag
        .call(&AutoRagRpcReq::UpsertPolicy(rag_pol.clone()))
        .expect("persist policy for controller-created target");
    let con_pols: Vec<AutoRagPolicy> = match con_rag.call(&AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(con_pols.len(), 1);
    assert_eq!(con_pols[0].policy_id, "ctrl-rag-3way");

    let kb_cat = transport::CatalogClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?;
    let kb_ds = DatasetId(
        contracts::containers::Directory::create(
            &kb_cat,
            contracts::containers::Create {
                kind: contracts::containers::Kind::Bucket,
                name: "kbase".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            },
        )?
        .dataset,
    );
    node.s3_event_dispatcher().unwrap().registry().refresh()?;
    s3_objs.put_object_bytes(
        kb_ds,
        "docs/hello.md",
        b"gamja controller console agent unified auto-rag indexing",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_for(5, || {
        ingested.lock().iter().any(|event| {
            event.event_type == data_plane_events::OBJECT_CREATED
                && event.subject == "kbase/docs/hello.md"
                && event.data["dataset_id"].as_u64() == Some(kb_ds.0)
        })
    }));
    assert!(wait_for(5, || {
        con_rag
            .call(&AutoRagRpcReq::GetStatus {
                policy_id: "ctrl-rag-3way".into(),
            })
            .ok()
            .and_then(|r| match r {
                AutoRagRpcResp::Status(s) => s,
                _ => None,
            })
            .is_some_and(|st| st.stats.indexed_objects == 1)
    }));
    let ctrl_status = match ctrl_rag.call(&AutoRagRpcReq::GetStatus {
        policy_id: "ctrl-rag-3way".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected autorag status: {other:?}"),
    };
    assert_eq!(ctrl_status.stats.indexed_objects, 1);
    let resolved = router.get_table_schema_by_name(&target_name)?;
    assert_eq!(resolved, target);
    let chunk = router
        .get_item(&GetItemReq {
            table_id: resolved.id,
            key: TableKey {
                pk: KeyScalar::String(object_partition_key("kbase", "docs/hello.md")),
                sk: Some(KeyScalar::String(chunk_sort_key(0))),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .expect("indexed document chunk");
    assert_eq!(
        chunk.get("body"),
        Some(&AttributeValue::S(
            "gamja controller console agent unified auto-rag indexing".into()
        ))
    );

    // Model a newer catalog incarnation that has not reached this agent.
    let new_incarnation = allocate_table_incarnation();
    assert_ne!(new_incarnation, target.incarnation);
    table_catalog
        .lock()
        .iter_mut()
        .find(|entry| entry.schema.id == target.id)
        .unwrap()
        .schema
        .incarnation = new_incarnation;
    assert_eq!(
        router.get_table_schema(target.id)?.incarnation,
        target.incarnation
    );
    assert!(matches!(
        router.get_table_schema_by_name(&target_name),
        Err(Error::NotFound)
    ));
    let mut stale_enabled_update = rag_pol.clone();
    stale_enabled_update.chunk_overlap = 16;
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(stale_enabled_update)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        ctrl_rag.call(&AutoRagRpcReq::ListPolicies)?,
        AutoRagRpcResp::Policies(con_pols)
    );

    let mut disable_update = rag_pol;
    disable_update.enabled = false;
    ctrl_rag
        .call(&AutoRagRpcReq::UpsertPolicy(disable_update))
        .expect("disabling existing policy must succeed even when target is unavailable");
    let listed_after_disable = match ctrl_rag.call(&AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(listed_after_disable.len(), 1);
    assert!(!listed_after_disable[0].enabled);

    let queue_before = match ctrl_rag.call(&AutoRagRpcReq::QueueStats)? {
        AutoRagRpcResp::QueueStats(s) => s,
        other => panic!("unexpected autorag queue stats: {other:?}"),
    };
    s3_objs.put_object_bytes(
        kb_ds,
        "docs/after-disable.md",
        b"should not be indexed while policy is disabled",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_for(5, || {
        ingested.lock().iter().any(|event| {
            event.event_type == data_plane_events::OBJECT_CREATED
                && event.subject == "kbase/docs/after-disable.md"
                && event.data["dataset_id"].as_u64() == Some(kb_ds.0)
        })
    }));
    let drained = match ctrl_rag.call(&AutoRagRpcReq::DrainNow)? {
        AutoRagRpcResp::Drained(n) => n,
        other => panic!("unexpected autorag drain reply: {other:?}"),
    };
    assert_eq!(drained, 0);
    let queue_after = match ctrl_rag.call(&AutoRagRpcReq::QueueStats)? {
        AutoRagRpcResp::QueueStats(s) => s,
        other => panic!("unexpected autorag queue stats: {other:?}"),
    };
    assert_eq!(queue_after.enqueued_total, queue_before.enqueued_total);
    let status_after_disable = match ctrl_rag.call(&AutoRagRpcReq::GetStatus {
        policy_id: "ctrl-rag-3way".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected autorag status: {other:?}"),
    };
    assert_eq!(status_after_disable.stats.indexed_objects, 1);
    assert_eq!(
        router
            .get_item(&GetItemReq {
                table_id: resolved.id,
                key: TableKey {
                    pk: KeyScalar::String(object_partition_key("kbase", "docs/after-disable.md")),
                    sk: Some(KeyScalar::String(chunk_sort_key(0))),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item,
        None
    );

    // 3. Real Projection SSOT across Controller mTLS <-> Console mTLS <-> GatewayNfs mTLS!
    let ctrl_proj = ctrl_pool.projection_client(node.rpc_addr(), t)?;
    let con_proj = con_pool.projection_client(node.rpc_addr(), t)?;
    let nfs_proj = nfs_pool.projection_client(node.rpc_addr(), t)?;
    let proj_req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-3way")?,
        export_path: "/s3/kbase-3way".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "kbase".into(),
            prefix: "docs/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    ctrl_proj.call(&ProjectionRpcReq::Create(Box::new(proj_req)))?;
    let con_projs: Vec<ProjectionRef> = match con_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    let nfs_projs: Vec<ProjectionRef> = match nfs_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert_eq!(con_projs.len(), 1);
    assert_eq!(con_projs, nfs_projs);
    assert!(matches!(
        nfs_proj.call(&ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: ProjectionId::parse("proj-3way")?,
        })),
        Err(Error::Unauthorized)
    ));
    ctrl_proj.call(&ProjectionRpcReq::Delete(DeleteProjectionReq {
        projection_id: ProjectionId::parse("proj-3way")?,
    }))?;
    let nfs_after = match nfs_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert!(nfs_after.is_empty());

    node.shutdown()?;
    ctrl_srv.shutdown()
}

#[test]
fn self_contained_multidisk_7000_routing_and_per_disk_fencing_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("primary.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_self_contained_image(&img, 32 << 20, lim)?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        },
        MicroStoreDiskSettings {
            disk_id: "disk-1".into(),
            control_path: dir.path().join("disk-1.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        },
    ];

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 2);

    // Zero sidecars (.slab / .overlay.wal / .store-approval) anywhere in dir.
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".slab")
                && !name.ends_with(".overlay.wal")
                && !name.ends_with(".store-approval"),
            "unexpected legacy sidecar {name}"
        );
    }

    // Both MicroStoreShards share the node-wide SlabFabric and have mandatory BlockContainers.
    for shard in router.shards().iter() {
        assert!(shard.block_container().superblock().capacity > 0);
        assert!(node.local_backend().owns_replica(shard.replica_id));
    }

    // :7000 ObjectClient routes writes & reads across mounted shards.
    let cat = test_pki().catalog(node.rpc_addr())?;
    let mut bucket_ids = Vec::with_capacity(8);
    for i in 1u64..=8 {
        let c = contracts::containers::Directory::create(
            &cat,
            contracts::containers::Create {
                kind: contracts::containers::Kind::Bucket,
                name: format!("bkt-{i}"),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            },
        )?;
        bucket_ids.push(DatasetId(c.dataset));
    }
    let obj_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for &ds in &bucket_ids {
        let payload = format!("self-contained-payload-{}", ds.0);
        obj_client.put_object_bytes(ds, "k1", payload.as_bytes(), ObjectCondition::Missing, &[])?;
        let info = obj_client.head_object(ds, "k1")?;
        let mut out = Vec::new();
        obj_client.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, payload.as_bytes());
    }

    // Live add_microstore_disk registers disk-2 into both MicroStoreRouter & BlockTransport.
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "disk-2".into(),
        control_path: dir.path().join("disk-2.img"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    })?;
    assert_eq!(added.len(), 1);
    let r2 = router.shards()[2].replica_id;
    assert!(node.local_backend().owns_replica(r2));

    // Per-disk fencing isolates disk-0 while disk-1/disk-2 stay healthy and serve :7000.
    let r0 = router.shards()[0].replica_id;
    let r1 = router.shards()[1].replica_id;
    let fenced = node.fence_microstore_disk("disk-0", "simulated EIO")?;
    assert_eq!(fenced, vec![r0]);
    assert!(node.local_backend().is_disk_fenced(r0));
    assert!(!node.local_backend().is_disk_fenced(r1));
    assert!(!node.local_backend().is_disk_fenced(r2));
    assert_eq!(router.healthy_shards().len(), 2);

    obj_client.put_object_bytes(
        bucket_ids[0],
        "after-fence",
        b"healthy-disks-serving",
        ObjectCondition::Missing,
        &[],
    )?;
    let info = obj_client.head_object(bucket_ids[0], "after-fence")?;
    let mut after = Vec::new();
    obj_client.get_range(&info, 0, info.size, &mut after)?;
    assert_eq!(after, b"healthy-disks-serving");

    // First write to a brand-new UNPINNED bucket created after fencing disk-0 must succeed
    // on a healthy sibling shard (per-disk failure isolation without Shard-0 SPOF).
    let unpinned_bucket = contracts::containers::Directory::create(
        &cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "bkt-unpinned-after-fence".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        },
    )?;
    let unpinned_ds = DatasetId(unpinned_bucket.dataset);
    obj_client.put_object_bytes(
        unpinned_ds,
        "fresh-key",
        b"unpinned-route-healthy",
        ObjectCondition::Missing,
        &[],
    )?;
    let unpinned_info = obj_client.head_object(unpinned_ds, "fresh-key")?;
    let mut unpinned_out = Vec::new();
    obj_client.get_range(&unpinned_info, 0, unpinned_info.size, &mut unpinned_out)?;
    assert_eq!(unpinned_out, b"unpinned-route-healthy");

    // Existing buckets pinned to fenced disk-0 must fail closed instead of redirecting.
    if let Some(&fenced_ds) = bucket_ids
        .iter()
        .find(|&&ds| router.shard_for_dataset(ds).shard_id == 0)
    {
        assert!(
            obj_client
                .put_object_bytes(
                    fenced_ds,
                    "must-not-redirect",
                    b"blocked",
                    ObjectCondition::Missing,
                    &[],
                )
                .is_err(),
            "existing dataset pinned to fenced shard 0 must not redirect"
        );
    }

    node.shutdown()
}

#[test]
fn single_disk_boot_binds_unconditional_microstore_shard_0_without_double_open() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("single.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    assert!(cfg.storage.microstore_disks.is_empty());

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 1);
    let shard0 = &router.shards()[0];
    let snap = node
        .read_snapshot()
        .expect("primary read snapshot must be open");
    assert_eq!(
        shard0.store_id(),
        snap.store_id(),
        "single-disk shard 0 must bind directly to the primary Owner's Store without double-opening"
    );
    assert_eq!(
        shard0.shard_id, 0,
        "single-disk shard 0 must own the primary Owner approval handle"
    );
    assert!(
        !dir.path().join(".shards").exists(),
        "must not fabricate legacy .shards/hdd-000.img suffix files"
    );

    let cat = test_pki().catalog(node.rpc_addr())?;
    let created = contracts::containers::Directory::create(
        &cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "single-disk-bkt".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        },
    )?;
    let ds = DatasetId(created.dataset);
    let obj_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
    obj_client.put_object_bytes(ds, "k", b"v", ObjectCondition::Missing, &[])?;
    let info = obj_client.head_object(ds, "k")?;
    let mut out = Vec::new();
    obj_client.get_range(&info, 0, info.size, &mut out)?;
    assert_eq!(out, b"v");

    node.shutdown()
}

#[test]
fn multi_shard_node_applies_unified_qos_runtime_profile_across_all_shards() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("qos-k4.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, lim.clone())?);

    let mut cfg = base_cfg(&img, false);
    cfg.limits = MemoryLimits {
        memory_bytes: Some(32 << 20),
        ..MemoryLimits::default()
    };
    cfg.datasets.buckets_enabled = true;
    cfg.storage.journal_wait_ms = 250;
    cfg.storage.media_class = MediaClass::Nvme;
    cfg.storage.nvme_shards_per_disk = 4;
    cfg.storage.memtable_budget_bytes = Some(4 << 20);
    cfg.storage.wal_group_commit_max = Some(96);

    let expected_per_shard_memtable = ((4usize << 20) / 4).clamp(64 * 1024, lim.memory_bytes);
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);

    let assert_all_shards = |expected_count: usize| -> Result<()> {
        let shards = router.shards();
        assert_eq!(shards.len(), expected_count);
        let shard0_store = shards[0].raw_store();
        let shared_admission = shard0_store
            .node_journal_admission()
            .expect("shard 0 must have shared NodeJournalAdmission attached");
        for (idx, shard) in shards.iter().enumerate() {
            assert_eq!(shard.shard_id as usize, idx);
            let s_store = shard.raw_store();
            let dev_stats = s_store.device_io_stats()?;
            assert!(
                !dev_stats.is_empty(),
                "shard {idx} must have DeviceQueue unconditionally active"
            );
            assert_eq!(dev_stats[0].max_inflight, lim.max_read_views);
            assert_eq!(dev_stats[0].max_transfer_bytes, lim.max_transfer_bytes);
            assert!(
                s_store.commit_queue_stats().enabled,
                "shard {idx} must have CommitQueue unconditionally active"
            );
            let shard_adm = s_store
                .node_journal_admission()
                .expect("every shard must share NodeJournalAdmission");
            assert!(
                Arc::ptr_eq(shared_admission, shard_adm),
                "shard {idx} must share the exact same NodeJournalAdmission instance as shard 0"
            );
            assert!(
                s_store.journal_queue_stats().enabled,
                "shard {idx} journal queue must be enabled when journal_wait_ms > 0"
            );
            assert_eq!(
                s_store.overlay_flush_threshold_bytes(),
                expected_per_shard_memtable,
                "shard {idx} must use per-shard Zero-Knob memtable budget"
            );
            assert_eq!(
                s_store.wal_group_commit_max(),
                96,
                "shard {idx} must use Zero-Knob wal_group_commit_max"
            );
        }
        Ok(())
    };

    assert_all_shards(4)?;

    // Dynamically add a 2-shard NVMe disk and verify hot-added shards receive identical QoS parity.
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "nvme-extra".into(),
        control_path: dir.path().join("nvme-extra"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(2),
    })?;
    assert_eq!(added.len(), 2);
    assert_all_shards(6)?;

    // Write & read through all shards via the live RPC surface to prove coordinated I/O operates cleanly.
    let cat = test_pki().catalog(node.rpc_addr())?;
    let created = contracts::containers::Directory::create(
        &cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "qos-parity-bkt".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        },
    )?;
    let ds = DatasetId(created.dataset);
    let obj_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for i in 0..16 {
        let key = format!("obj-{i:02}");
        let body = format!("payload-{i:02}");
        obj_client.put_object_bytes(ds, &key, body.as_bytes(), ObjectCondition::Missing, &[])?;
        let info = obj_client.head_object(ds, &key)?;
        let mut out = Vec::new();
        obj_client.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, body.as_bytes());
    }

    node.shutdown()
}
