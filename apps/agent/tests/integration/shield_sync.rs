//! End-to-end tests for Controller → Agent Ransomware Shield quarantine & policy sync:
//! - `AgentShieldRuntime::apply_status_reply` updates quarantine set & detector policy atomically
//!   and preserves last-known-good state on invalid snapshots.
//! - Live mTLS `gamja-controller` heartbeat loop syncs initial shield status, propagates updates
//!   to `__gamja_shield/quarantine_list` and `ShieldDetector`, survives transient 503 outages
//!   without clearing quarantine records, and applies unquarantine cleanly.

use super::{base_cfg, sign_leaf};
use contracts::{
    controller::ControlDomainRevisions,
    security_shield::{QuarantineTarget, QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply},
};
use gamja_agent::AgentNode;
use model::Result;
use parking_lot::Mutex;
use pki::{CaAuthority, PeerRole, now_secs};
use pool::Pool;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, DirectPeerPool, MultiplexServices, ServerConfig,
    ShieldRpcReq, ShieldRpcResp, bootstrap::write_pki_files_atomic, start_controller_tls,
};
use volume::Limits;

fn quarantined(principal_id: &str, incident_id: &str) -> QuarantinedPrincipal {
    QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: principal_id.into(),
            reason: "ransomware burst".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: incident_id.into(),
        quarantined_at_ms: 1_700_000_000_000,
        quarantined_by: "controller-shield".into(),
    }
}

fn wait_until(timeout_secs: u64, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
fn agent_shield_apply_status_reply_updates_and_preserves_last_known_on_invalid_input() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("shield-apply.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let cfg = base_cfg(&img, false);
    let node = AgentNode::start(cfg)?;

    let policy = ShieldPolicy {
        min_burst_ops: 7,
        exempt_principals: vec!["svc:backup".into()],
        ..ShieldPolicy::default()
    };

    node.shield_runtime()
        .apply_status_reply(ShieldStatusReply {
            policy: policy.clone(),
            active_worm_locks: vec![],
            quarantined_principals: vec![quarantined("user:mallory", "inc-1")],
            suspected_alerts_total: 1,
        })?;

    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);
    assert_eq!(
        node.shield_detector().policy().exempt_principals,
        vec!["svc:backup"]
    );

    // Invalid policy must fail closed without clearing quarantine or mutating policy.
    let bad_policy = ShieldPolicy {
        compression_ratio_floor: 0.0,
        ..ShieldPolicy::default()
    };
    assert!(
        node.shield_runtime()
            .apply_status_reply(ShieldStatusReply {
                policy: bad_policy,
                active_worm_locks: vec![],
                quarantined_principals: vec![],
                suspected_alerts_total: 0,
            })
            .is_err()
    );
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);

    // Invalid quarantine entry must fail closed without clearing quarantine or mutating policy.
    let mut bad_rec = quarantined("user:bad", "inc-bad");
    bad_rec.target.principal_id.clear();
    let other_policy = ShieldPolicy {
        min_burst_ops: 99,
        ..ShieldPolicy::default()
    };
    assert!(
        node.shield_runtime()
            .apply_status_reply(ShieldStatusReply {
                policy: other_policy,
                active_worm_locks: vec![],
                quarantined_principals: vec![bad_rec],
                suspected_alerts_total: 0,
            })
            .is_err()
    );
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 7);

    node.shutdown()
}

#[test]
fn agent_controller_shield_sync_propagates_quarantine_policy_and_survives_outage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("shield-ctrl-sync.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("shield-sync-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 2, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(&ca, now, 3, PeerRole::Agent, "agent-shield-1")?;
    let (gw_cert, gw_key) = sign_leaf(&ca, now, 4, PeerRole::GatewayS3, "gw-1")?;

    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &agent_cert, &agent_key)?;

    let initial_policy = ShieldPolicy {
        min_burst_ops: 9,
        window_secs: 30,
        ..ShieldPolicy::default()
    };

    let revision = Arc::new(AtomicU64::new(1));
    let outage = Arc::new(AtomicBool::new(false));
    let shield_state = Arc::new(Mutex::new(ShieldStatusReply {
        policy: initial_policy,
        active_worm_locks: vec![],
        quarantined_principals: vec![quarantined("user:mallory", "inc-1")],
        suspected_alerts_total: 2,
    }));

    let rev_h = revision.clone();
    let out_h = outage.clone();
    let shield_h = shield_state.clone();
    let ctrl_handler = Arc::new(move |req: ControllerHttpRequest| {
        let rev_h = rev_h.clone();
        let out_h = out_h.clone();
        let shield_h = shield_h.clone();
        Box::pin(async move {
            let rev = rev_h.load(Ordering::Acquire);
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, rev, &[], &[])
                        .unwrap(),
                ),
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    contracts::controller::binary_codec::encode_heartbeat_batch_reply(
                        &contracts::controller::HeartbeatBatchReply {
                            revision: rev,
                            epoch: 1,
                            server_time_ms: 1_700_000_000_000,
                            domain_revisions: ControlDomainRevisions {
                                shield: rev,
                                ..Default::default()
                            },
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/ops/shield/status" => {
                    if out_h.load(Ordering::Acquire) {
                        return ControllerHttpResponse::json(
                            503,
                            br#"{"error":"transient controller outage"}"#.to_vec(),
                        );
                    }
                    let snap = shield_h.lock().clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&snap).unwrap())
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

    let mut cfg: gamja_agent::AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-shield-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=100\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=false\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    let node = AgentNode::start(cfg)?;

    // 1. Initial sync on startup applies both quarantine list and detector policy.
    assert!(
        wait_until(5, || {
            node.is_quarantined("user:mallory")
                && node.shield_detector().policy().min_burst_ops == 9
        }),
        "initial shield quarantine and policy must sync from controller on startup"
    );

    // Also verify remote gateways reading `/v1/shield/read` see the synced principal.
    let peer_pool = DirectPeerPool::new_mtls(&ca_pem, &gw_cert, &gw_key)?;
    let shield_client = peer_pool.shield_client(node.rpc_addr(), Duration::from_secs(5))?;
    let published = match shield_client.call(&ShieldRpcReq::ListQuarantine)? {
        ShieldRpcResp::QuarantineList(list) => list,
        other => panic!("unexpected shield reply: {other:?}"),
    };
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].target.principal_id, "user:mallory");

    // 2. Transient controller outage + revision bump must preserve last-known-good quarantine & policy.
    outage.store(true, Ordering::Release);
    revision.fetch_add(1, Ordering::AcqRel);
    thread::sleep(Duration::from_millis(250));
    assert!(node.is_quarantined("user:mallory"));
    assert_eq!(node.shield_detector().policy().min_burst_ops, 9);

    // 3. Controller recovers with a second quarantined principal and updated policy -> auto-retries.
    {
        let mut s = shield_state.lock();
        s.policy.min_burst_ops = 14;
        s.quarantined_principals
            .push(quarantined("user:eve", "inc-2"));
    }
    outage.store(false, Ordering::Release);
    assert!(
        wait_until(5, || {
            node.is_quarantined("user:mallory")
                && node.is_quarantined("user:eve")
                && node.shield_detector().policy().min_burst_ops == 14
        }),
        "updated shield quarantine and policy must sync after transient outage clears"
    );

    // 4. Clearing quarantine on controller + revision bump propagates cleanly to agent.
    shield_state.lock().quarantined_principals.clear();
    revision.fetch_add(1, Ordering::AcqRel);
    assert!(
        wait_until(5, || {
            !node.is_quarantined("user:mallory") && !node.is_quarantined("user:eve")
        }),
        "unquarantine must propagate from controller to agent"
    );

    node.shutdown()?;
    ctrl_srv.shutdown()
}

#[test]
fn agent_single_shield_detector_propagates_mtls_principal_and_forwards_alert_to_controller()
-> Result<()> {
    use contracts::{
        ObjectService,
        containers::{Create, Directory, Kind as ContainerKind},
        events::{CloudEvent, OutboxEventRecord},
        security_shield::{RANSOMWARE_EVENT, RansomwareAlertPayload},
    };
    use model::{DatasetId, ObjectCondition};
    use transport::{ClientConfig, ObjectClient};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("shield-e2e-principal.img");
    drop(Pool::create_image(&img, 64 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("shield-principal-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 2, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(&ca, now, 3, PeerRole::Agent, "agent-shield-2")?;
    let (gw_cert, gw_key) = sign_leaf(&ca, now, 4, PeerRole::GatewayS3, "gw-s3-1")?;

    let pki_dir = dir.path().join("pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &agent_cert, &agent_key)?;

    let policy = ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 4,
        min_burst_bytes: 64 << 10,
        window_secs: 30,
        auto_worm_freeze: false,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: vec![],
        exempt_buckets: vec![],
    };
    let shield_state = Arc::new(Mutex::new(ShieldStatusReply {
        policy,
        active_worm_locks: vec![],
        quarantined_principals: vec![],
        suspected_alerts_total: 0,
    }));
    let ingested_events: Arc<Mutex<Vec<CloudEvent>>> = Arc::new(Mutex::new(Vec::new()));

    let shield_h = shield_state.clone();
    let ingested_h = ingested_events.clone();
    let ctrl_handler = Arc::new(move |req: ControllerHttpRequest| {
        let shield_h = shield_h.clone();
        let ingested_h = ingested_h.clone();
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, 1, &[], &[])
                        .unwrap(),
                ),
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    contracts::controller::binary_codec::encode_heartbeat_batch_reply(
                        &contracts::controller::HeartbeatBatchReply {
                            revision: 1,
                            epoch: 1,
                            server_time_ms: 1_700_000_000_000,
                            domain_revisions: ControlDomainRevisions {
                                shield: 1,
                                ..Default::default()
                            },
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/ops/shield/status" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*shield_h.lock()).unwrap(),
                ),
                contracts::events::OUTBOX_INGEST_PATH => {
                    let evt: CloudEvent = serde_json::from_slice(&req.body).unwrap();
                    let rec = OutboxEventRecord {
                        seq: 1,
                        event: evt.clone(),
                        created_at_ms: 1_700_000_000_000,
                    };
                    ingested_h.lock().push(evt);
                    ControllerHttpResponse::json(200, serde_json::to_vec(&rec).unwrap())
                }
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                _ => ControllerHttpResponse::json(
                    404,
                    serde_json::to_vec(&json!({"error": req.path})).unwrap(),
                ),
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

    let mut cfg: gamja_agent::AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-shield-2\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=100\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=true\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[lifecycle]\nilm_interval_secs=0\nsnapshot_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    cfg.storage.media_class = placement::MediaClass::Nvme;
    cfg.storage.nvme_shards_per_disk = 4;
    let node = AgentNode::start(cfg)?;
    assert_eq!(node.microstore_router().shards().len(), 4);

    assert!(
        wait_until(5, || node.shield_detector().policy().min_burst_ops == 4),
        "agent must sync shield policy from controller"
    );

    let cat = transport::CatalogClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        &ca_pem,
        &gw_cert,
        &gw_key,
    )?;
    let bucket = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: "finance".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);

    let obj_client = ObjectClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        1,
        &ca_pem,
        &gw_cert,
        &gw_key,
    )?
    .with_scope("user")?;

    // The newly created bucket has no function or Auto-RAG rules. Its first object still
    // enters the same durable dispatcher for the configured Controller webhook/SSE outbox.
    let s3_key = "controller-outbox-probe";
    obj_client.put_object_bytes(ds, s3_key, b"controller event", ObjectCondition::Any, &[])?;
    assert!(
        wait_until(5, || {
            ingested_events.lock().iter().any(|event| {
                event.event_type == contracts::events::data_plane_events::OBJECT_CREATED
                    && event.source == "gamja/gw-s3"
                    && event.data["bucket"] == "finance"
                    && event.data["key"] == s3_key
                    && event.data["dataset_id"] == ds.0
            })
        }),
        "the configured Controller did not receive the S3 publication"
    );

    let attacker = "static:AKIAATTACKER00000001";
    let benign_csv = b"id,dept,amt\n1,fin,100\n".repeat(1024);
    for i in 0..5u64 {
        let key = format!("docs/ledger-{i:02}.csv");
        contracts::shield::with_caller_principal("static:AKIABENIGN0000000001", || {
            obj_client.put_object_bytes(ds, &key, &benign_csv, ObjectCondition::Any, b"")
        })?;
    }

    // Now overwrite with high-entropy ransomware bytes carrying verified attacker principal over mTLS :7000.
    let mut seed: u64 = 0x1234_5678_9abc_def0;
    let mut rand_bytes = |len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = (seed ^ (seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            out.extend_from_slice(&z.to_le_bytes()[..(len - out.len()).min(8)]);
        }
        out
    };
    for i in 0..5u64 {
        let key = format!("docs/ledger-{i:02}.csv");
        let payload = rand_bytes(32 << 10);
        let res = contracts::shield::with_caller_principal(attacker, || {
            obj_client.put_object_bytes(ds, &key, &payload, ObjectCondition::Any, b"")
        });
        if i == 4 {
            // Either the 4th write triggered local auto-quarantine (blocking the 5th) or the 5th triggers it.
            let _ = res;
        } else {
            res?;
        }
    }

    assert!(
        wait_until(5, || {
            ingested_events
                .lock()
                .iter()
                .any(|e| e.event_type == RANSOMWARE_EVENT)
        }),
        "agent shield alert must be forwarded to controller /v1/ctrl/events/ingest"
    );

    let alert_evt = ingested_events
        .lock()
        .iter()
        .find(|e| e.event_type == RANSOMWARE_EVENT)
        .cloned()
        .unwrap();
    let payload = RansomwareAlertPayload::from_cloud_event(&alert_evt)?;
    assert_eq!(payload.principal_id, attacker);
    assert_eq!(payload.bucket, "finance");
    assert!(node.is_quarantined(attacker));

    node.shutdown()?;
    ctrl_srv.shutdown()
}
