#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/asymmetric_replication.rs"]
mod asymmetric_replication;
#[path = "integration/auto_rag_multishard.rs"]
mod auto_rag_multishard;
#[path = "integration/device_evacuation.rs"]
mod device_evacuation;
#[path = "integration/k4_harness.rs"]
mod k4_harness;
#[path = "integration/legacy_lambda_guard.rs"]
mod legacy_lambda_guard;
#[path = "integration/lifecycle_workers.rs"]
mod lifecycle_workers;
#[path = "integration/platform_tables.rs"]
mod platform_tables;
#[path = "integration/quota_copy_tree.rs"]
mod quota_copy_tree;
#[path = "integration/quota_enforcement.rs"]
mod quota_enforcement;
#[path = "integration/rdb_rpc.rs"]
mod rdb_rpc;
#[path = "integration/runtime_features.rs"]
mod runtime_features;
#[path = "integration/s3_event_outbox.rs"]
mod s3_event_outbox;
#[path = "integration/shared_approval.rs"]
mod shared_approval;
#[path = "integration/shield_sync.rs"]
mod shield_sync;
#[path = "integration/sqs_rpc.rs"]
mod sqs_rpc;
#[path = "integration/table_vector_runtime.rs"]
mod table_vector_runtime;
#[path = "integration/wave16a_multishard.rs"]
mod wave16a_multishard;
#[path = "integration/wave17c_branch_replication.rs"]
mod wave17c_branch_replication;

use contracts::{
    ObjectService,
    agent::{AgentAdmin, DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcRequest},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{FileKind, FileSetAttributes, FilesIoPort, FilesMetaPort},
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, platform_specs::s3_buckets_spec,
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, TableClient,
    bootstrap::write_pki_files_atomic,
};

pub(crate) fn j<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
pub(crate) fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
pub(crate) fn rid(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
pub(crate) fn gid(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub(crate) struct TestAgentPki {
    _dir: tempfile::TempDir,
    tls_dir: std::path::PathBuf,
    ca_pem: Vec<u8>,
    ctrl_cert: Vec<u8>,
    ctrl_key: Vec<u8>,
    console_cert: Vec<u8>,
    console_key: Vec<u8>,
    s3_cert: Vec<u8>,
    s3_key: Vec<u8>,
    nfs_cert: Vec<u8>,
    nfs_key: Vec<u8>,
    edge_cert: Vec<u8>,
    edge_key: Vec<u8>,
    csi_cert: Vec<u8>,
    csi_key: Vec<u8>,
}

impl TestAgentPki {
    pub(crate) fn tls_dir(&self) -> &Path {
        &self.tls_dir
    }

    pub(crate) fn tls_dir_str(&self) -> &str {
        self.tls_dir.to_str().unwrap()
    }

    pub(crate) fn admin(&self, addr: SocketAddr) -> Result<AgentClient> {
        AgentClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.ctrl_cert,
            &self.ctrl_key,
        )
    }

    pub(crate) fn catalog(&self, addr: SocketAddr) -> Result<CatalogClient> {
        CatalogClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.console_cert,
            &self.console_key,
        )
    }

    pub(crate) fn objects(
        &self,
        addr: SocketAddr,
        epoch: u64,
        scope: &str,
    ) -> Result<ObjectClient> {
        ObjectClient::with_tls(
            ClientConfig::mtls(addr),
            epoch,
            &self.ca_pem,
            &self.console_cert,
            &self.console_key,
        )?
        .with_scope(scope)
    }

    pub(crate) fn s3_objects(&self, addr: SocketAddr, scope: &str) -> Result<ObjectClient> {
        ObjectClient::with_tls(
            ClientConfig::mtls(addr),
            1,
            &self.ca_pem,
            &self.s3_cert,
            &self.s3_key,
        )?
        .with_scope(scope)
    }

    pub(crate) fn files(&self, addr: SocketAddr, ds: Option<DatasetId>) -> Result<FilesClient> {
        FilesClient::with_tls(
            ClientConfig::mtls(addr),
            ds,
            &self.ca_pem,
            &self.nfs_cert,
            &self.nfs_key,
        )
    }

    pub(crate) fn table(&self, addr: SocketAddr) -> Result<TableClient> {
        transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)?
            .table_client(addr, Duration::from_secs(30))
    }

    pub(crate) fn platform_table(&self, addr: SocketAddr) -> Result<TableClient> {
        Ok(
            transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)?
                .table_client(addr, Duration::from_secs(30))?
                .with_platform(),
        )
    }

    pub(crate) fn block(&self, addr: SocketAddr) -> Result<transport::BlockClient> {
        transport::BlockClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.csi_cert,
            &self.csi_key,
        )
    }

    pub(crate) fn console_peer_pool(&self) -> transport::DirectPeerPool {
        transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.console_cert, &self.console_key)
            .unwrap()
    }

    pub(crate) fn csi_writer_id(&self) -> [u8; 16] {
        pki::peer_writer_identity(&self.csi_cert).unwrap()
    }

    pub(crate) fn ctrl_tls(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)
    }
}

pub(crate) fn test_pki() -> &'static TestAgentPki {
    static PKI: std::sync::OnceLock<TestAgentPki> = std::sync::OnceLock::new();
    PKI.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let now = now_secs();
        let (_, ca) = CaAuthority::generate("agent-integration-shared-ca", now).unwrap();
        let ca_pem = ca.cert_pem().as_bytes().to_vec();
        let (ag_c, ag_k) = sign_leaf(&ca, now, 2, PeerRole::Agent, "test-agent-1").unwrap();
        let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 3, PeerRole::Controller, "ctrl-1").unwrap();
        let (console_cert, console_key) =
            sign_leaf(&ca, now, 4, PeerRole::Console, "console-1").unwrap();
        let (nfs_cert, nfs_key) = sign_leaf(&ca, now, 5, PeerRole::GatewayNfs, "gw-nfs-1").unwrap();
        let (s3_cert, s3_key) = sign_leaf(&ca, now, 6, PeerRole::GatewayS3, "gw-s3-1").unwrap();
        let (csi_cert, csi_key) = sign_leaf(&ca, now, 7, PeerRole::CsiNode, "csi-node-1").unwrap();
        let (edge_cert, edge_key) = sign_leaf(&ca, now, 8, PeerRole::Edge, "edge-1").unwrap();
        let tls_dir = dir.path().join("pki");
        write_pki_files_atomic(&tls_dir, &ca_pem, &ag_c, &ag_k).unwrap();
        TestAgentPki {
            _dir: dir,
            tls_dir,
            ca_pem,
            ctrl_cert,
            ctrl_key,
            console_cert,
            console_key,
            s3_cert,
            s3_key,
            nfs_cert,
            nfs_key,
            edge_cert,
            edge_key,
            csi_cert,
            csi_key,
        }
    })
}

pub(crate) fn base_cfg(image: &Path, metrics: bool) -> AgentConfig {
    let mut c: AgentConfig = toml::from_str(&format!(
        "node_id=\"test-agent-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=1000\nmax_blocking_workers=2\ndrain_timeout_seconds=15\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        image.to_str().unwrap(),
        test_pki().tls_dir_str(),
    ))
    .unwrap();
    c.network.metrics_bind = metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    c
}

pub(crate) fn env_cfg(pairs: &[(&str, &str)]) -> Result<AgentConfig> {
    AgentConfig::from_env_with(|k| {
        pairs
            .iter()
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| (*v).into())
    })
}

pub(crate) fn make_target(i: u8, rmod: u8) -> ReplicaTarget {
    let rk = format!("rack-{}", if rmod == 0 { i } else { (i - 1) % rmod });
    ReplicaTarget {
        replica: rid(i),
        pool: format!("{i:032x}"),
        node: format!("node-{i:02}"),
        zone: None,
        rack: Some(rk),
        backing_devices: vec![format!("nvme-{i:02}")],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

pub(crate) fn http_get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map(|(_, b)| b.into())
            .unwrap_or_default(),
    ))
}

pub(crate) fn bind_ephemeral_listeners(n: usize) -> Vec<transport::PreboundListener> {
    (0..n)
        .map(|_| transport::PreboundListener::bind_loopback_ephemeral(true).unwrap())
        .collect()
}

pub(crate) fn sign_leaf(
    ca: &CaAuthority,
    now: u64,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    Ok((leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
}

fn parse_ready_rpc_addr(stderr: &str) -> Option<SocketAddr> {
    stderr.lines().find_map(|line| {
        if !line.contains(" gamja-agent ready ") {
            return None;
        }
        line.split_whitespace().find_map(|tok| {
            tok.strip_prefix("rpc=")
                .map(|v| v.trim_matches('"'))
                .and_then(|v| v.parse::<SocketAddr>().ok())
        })
    })
}

pub(crate) struct ProcessGuard {
    child: Child,
    stderr_path: PathBuf,
}
impl ProcessGuard {
    pub(crate) fn spawn(cfg: &Path) -> Self {
        let stderr_path = cfg.with_extension("stderr.log");
        let stderr_file = File::create(&stderr_path).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_gamja-agent"))
            .args(["serve"])
            .arg(cfg)
            .env("GAMJA_METRICS_BIND", "off")
            .env("GAMJA_LOG_FORMAT", "text")
            .env("GAMJA_LOG_LEVEL", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap();
        Self { child, stderr_path }
    }
    pub(crate) fn kill_and_wait(&mut self) {
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
    pub(crate) fn terminate_and_wait(&mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.child.id().to_string()])
                .output()
                .unwrap()
                .status
                .success()
        );
        let st = self.child.wait().unwrap();
        assert!(st.success(), "SIGTERM ({st}): {}", self.drain_stderr());
    }
    pub(crate) fn drain_stderr(&mut self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
    pub(crate) fn wait_ready_ephemeral(&mut self, tls: (&[u8], &[u8], &[u8])) -> SocketAddr {
        let dl = Instant::now() + Duration::from_secs(20);
        let (ca, c, k) = tls;
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                panic!("agent exited ({st}):\n{}", self.drain_stderr());
            }
            if let Some(addr) = parse_ready_rpc_addr(&self.drain_stderr()) {
                let cli = AgentClient::with_tls(ClientConfig::mtls(addr), ca, c, k);
                if cli.is_ok_and(|c| c.status().is_ok()) {
                    return addr;
                }
            }
            assert!(
                Instant::now() < dl,
                "agent not ready (ephemeral):\n{}",
                self.drain_stderr()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = (self.child.kill(), self.child.wait());
        if thread::panicking() {
            let s = self.drain_stderr();
            if !s.is_empty() {
                eprintln!("agent stderr:\n{s}");
            }
        }
    }
}

#[test]
fn standalone_agent_multiplexes_owner_services_admin_and_prometheus_metrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("agent.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let pki = test_pki();
    let cfg: AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-standalone-1\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nmetrics_bind=\"127.0.0.1:0\"\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=true\n[nfs_root]\ndataset=20\ncreate=true\nroot_mode=493\nroot_uid=0\nroot_gid=0\n[block]\nshard=1\nlocal_writer=\"{}\"\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(), pki.tls_dir_str(), "11".repeat(16)
    )).unwrap();
    let node = AgentNode::start(cfg)?;
    let (rpc, metrics) = (node.rpc_addr(), node.metrics_addr().unwrap());

    let cat = pki.catalog(rpc)?;
    let photos = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: "photos".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    assert!(
        cat.containers(ContainerKind::Bucket)?[0].name == "photos"
            && !cat.has_pending(DatasetId(photos.dataset))?
    );
    let b = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: "logs".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let objs = pki.objects(rpc, 1, "user")?;
    let put = objs
        .put_object_bytes(
            DatasetId(b.dataset),
            "hello.txt",
            b"gamja-agent-payload",
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();
    let mut got = Vec::new();
    objs.get_range(&put, 0, put.size, &mut got)?;
    assert_eq!(got, b"gamja-agent-payload");

    let pt = PlatformTableClient::from_unified(std::sync::Arc::new(pki.platform_table(rpc)?));
    let tid = pt.ensure_table(&s3_buckets_spec())?;
    pt.tables().put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("bucket".into(), AttributeValue::S("identity-test".into())),
            ("record_key".into(), AttributeValue::S("k1".into())),
            ("val".into(), AttributeValue::B(b"v1".to_vec())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let got_item = pt
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("identity-test".into()),
                sk: Some(KeyScalar::String("k1".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .unwrap();
    assert_eq!(
        got_item.get("val"),
        Some(&AttributeValue::B(b"v1".to_vec()))
    );

    let files = pki.files(rpc, Some(DatasetId(20)))?;
    let attr = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };
    let ino = files
        .create(
            files.export_info().unwrap().root,
            "note.txt",
            FileKind::File,
            &attr,
            None,
        )
        .unwrap();
    let mut buf = [0u8; 9];
    assert!(
        files.write(ino, 0, b"hello-nfs").unwrap() == 9
            && files.read(ino, 0, &mut buf).unwrap() == 9
            && &buf == b"hello-nfs"
    );

    let adm = pki.admin(rpc)?;
    assert!(
        adm.status()?.node_id == "agent-standalone-1"
            && adm.status()?.node_state == NodeState::Active
    );
    assert!(
        adm.telemetry()?.devices.len() == 1
            && adm
                .trigger_online_gc(OnlineGcRequest::default())?
                .generation
                > 0
            && adm.analyze_capacity()?.generation > 0
    );
    assert!(
        adm.device_op(DeviceOpRequest::Drain {
            device: None,
            timeout_ms: None,
        })?
        .submitted
            && adm.status()?.node_state == NodeState::Draining
    );
    assert_eq!(
        (
            http_get(metrics, "/livez")?.0,
            http_get(metrics, "/readyz")?.0
        ),
        (200, 200)
    );
    let (code, prom) = http_get(metrics, "/metrics")?;
    assert!(
        code == 200
            && prom.contains("gamja_agent_info")
            && prom.contains("gamja_rpc_requests_total")
    );
    assert_eq!(
        adm.set_node_state(NodeStateRequest {
            state: NodeState::Maintenance,
            reason: "planned".into()
        })?,
        NodeState::Maintenance
    );
    assert_eq!(http_get(metrics, "/readyz")?.0, 503);
    node.shutdown()
}

#[test]
fn static_mtls_agent_enforces_spiffe_role_rbac_and_config_guards() -> Result<()> {
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", "/tmp/x.img"),
            ("GAMJA_AGENT_BIND", "0.0.0.0:7000"),
        ])
        .is_err()
    );
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", "/tmp/x.img"),
            ("GAMJA_AGENT_BIND", "127.0.0.1:7000"),
        ])
        .is_err()
    );
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("mtls.img");
    drop(pool::Pool::create_image(
        &img,
        32 << 20,
        volume::Limits::default(),
    )?);
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("agent-test-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ac, ak) = sign_leaf(&ca, now, 2, PeerRole::Agent, "agent-mtls-1")?;
    let (sc, sk) = sign_leaf(&ca, now, 3, PeerRole::GatewayS3, "gw-s3-1")?;
    let (mc, mk) = sign_leaf(&ca, now, 4, PeerRole::CliAdmin, "cli-1")?;
    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &ac, &ak)?;

    let node = AgentNode::start(env_cfg(&[
        ("GAMJA_NODE_ID", "agent-mtls-1"),
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "off"),
        ("GAMJA_TLS_DIR", tls_dir.to_str().unwrap()),
    ])?)?;
    let addr = node.rpc_addr();
    let cat = CatalogClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &sc, &sk)?;
    let archive_ds = DatasetId(
        cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "archive".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?
        .dataset,
    );
    let s3c = ObjectClient::with_tls(ClientConfig::mtls(addr), 1, &ca_pem, &sc, &sk)?;
    s3c.clone().with_scope("user")?.put_object_bytes(
        archive_ds,
        "obj",
        b"ok",
        ObjectCondition::Missing,
        b"",
    )?;
    assert!(matches!(
        s3c.with_scope("protocol:registry")?
            .head_object(archive_ds, "obj"),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &sc, &sk)?
            .trigger_online_gc(OnlineGcRequest::default()),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &mc, &mk)?
            .status()?
            .node_id,
        "agent-mtls-1"
    );
    node.shutdown()
}

#[test]
fn online_gc_rpc_prometheus_metrics_and_env_overrides() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("online-gc.img");
    drop(pool::Pool::create_image(
        &img,
        768 << 20,
        volume::Limits::default(),
    )?);
    let (pki, is) = (test_pki(), img.to_str().unwrap());
    let cfg = env_cfg(&[
        ("GAMJA_NODE_ID", "agent-gc-1"),
        ("GAMJA_DEVICES", is),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "127.0.0.1:0"),
        ("GAMJA_TLS_DIR", pki.tls_dir_str()),
        ("GAMJA_AGENT_ALLOW_CONSOLE_ADMIN", "true"),
        ("GAMJA_GC_INTERVAL_SECS", "300"),
        ("GAMJA_GC_BANDWIDTH_MIB_S", "32"),
        ("GAMJA_GC_SNAPSHOT_PIN_TTL_SECS", "900"),
        ("GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS", "120"),
    ])?;
    assert_eq!(
        (
            cfg.gc.interval_secs,
            cfg.gc.bandwidth_mib_s,
            cfg.gc.snapshot_pin_ttl_secs,
            cfg.gc.high_pressure_pin_ttl_secs
        ),
        (300, 32, 900, 120)
    );
    assert!(env_cfg(&[("GAMJA_DEVICE", is), ("GAMJA_TLS_DIR", pki.tls_dir_str())]).is_err());
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", is),
            ("GAMJA_TLS_DIR", pki.tls_dir_str()),
            ("GAMJA_GC_SNAPSHOT_PIN_TTL_SECS", "60"),
            ("GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS", "120")
        ])
        .is_err()
    );

    let node = AgentNode::start(cfg)?;
    let (rpc, metrics, store) = (
        node.rpc_addr(),
        node.metrics_addr().unwrap(),
        node.microstore_router().primary_shard().raw_store(),
    );
    let data_ds = DatasetId(
        pki.catalog(rpc)?
            .create(Create {
                kind: ContainerKind::Bucket,
                name: "data".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?
            .dataset,
    );
    let objs = pki.objects(rpc, 1, "user")?;
    let adm = pki.admin(rpc)?;

    let (mut dead, mut s) = (vec![0u8; 1_500_000], 0x1234_5678_9abc_def0u64);
    for b in &mut dead {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = s as u8;
    }
    let live = vec![0x42u8; 256 * 1024];
    let dead_row_keys: Vec<Vec<u8>> = (0..dead.chunks(64 * 1024).count())
        .map(|i| format!("test/gc-dead-seg/{i:02}").into_bytes())
        .collect();
    store.transaction(|tx| {
        for (k, chunk) in dead_row_keys.iter().zip(dead.chunks(64 * 1024)) {
            tx.put(k, chunk)?;
        }
        tx.append_bytes(&dead).map(|_| ())
    })?;
    objs.put_object(
        data_ds,
        "dead",
        &mut std::io::Cursor::new(&dead),
        ObjectCondition::Missing,
        &[],
    )?
    .into_info();
    let linfo = objs
        .put_object_bytes(data_ds, "live", &live, ObjectCondition::Missing, &[])?
        .into_info();
    let pinned = store.snapshot()?;
    objs.delete_object(data_ds, "dead", ObjectCondition::Any)?;
    store.transaction(|tx| {
        for k in &dead_row_keys {
            tx.delete(k)?;
        }
        Ok(())
    })?;
    let prt = node.pool_runtime().unwrap();
    while prt.checkpoint(prt.checkpoint_batch_limit())? != 0 {}
    drop(prt);
    store.seal_active_data_segments()?;
    let dry = adm.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 10_000,
        dry_run: true,
    })?;
    assert!(!dry.ran && dry.detail.contains("dry_run"));
    let r1 = adm.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 30_000,
        dry_run: false,
    })?;
    assert!(
        r1.ran
            && r1.detail.contains("reclaimed_segments=0")
            && store.queued_pending_free_segments() >= 1,
        "{r1:?}"
    );
    let (c1, p1) = http_get(metrics, "/metrics")?;
    assert!(
        c1 == 200
            && [
                "gamja_gc_runs_total 1",
                "gamja_gc_pending_free_segments ",
                "gamja_gc_oldest_pinned_snapshot_age_seconds ",
                "gamja_gc_adaptive_threshold_percent 50"
            ]
            .iter()
            .all(|k| p1.contains(k))
    );

    drop(pinned);
    let r2 = adm.trigger_online_gc(OnlineGcRequest {
        mark_timeout_ms: 30_000,
        dry_run: false,
    })?;
    let st = adm.status()?;
    assert!(
        r2.ran
            && r2.reclaimed_bytes >= volume::SEGMENT_BYTES
            && st.disk.gc_runs_total == 2
            && st.disk.gc_reclaimed_bytes_total >= volume::SEGMENT_BYTES
            && st.disk.gc_adaptive_threshold_percent == 50
    );
    let (c2, p2) = http_get(metrics, "/metrics")?;
    assert!(
        c2 == 200
            && p2.contains("gamja_gc_runs_total 2")
            && p2.contains(&format!(
                "gamja_gc_reclaimed_bytes_total {}",
                st.disk.gc_reclaimed_bytes_total
            ))
            && p2.contains("gamja_gc_oldest_pinned_snapshot_age_seconds 0")
    );

    let mut got = Vec::new();
    objs.get_range(&linfo, 0, linfo.size, &mut got)?;
    assert_eq!(got, live);
    drop(store);
    node.shutdown()
}
