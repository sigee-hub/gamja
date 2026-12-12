use bytes::Bytes;
use contracts::{
    ObjectCloning, ObjectService,
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, KeyScalar, MAX_QUERY_LIMIT,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, PlatformTableClient,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, ScanReq, TableId, TableKey, TableMetricsSnapshot,
        TableName, TablePort, TableScanPort, TableSchema, TransactWriteReq, TransactWriteResp,
        UpdateItemReq, UpdateItemResp,
        platform_specs::{
            registry_gc_spec, registry_manifests_spec, registry_repos_spec, registry_tags_spec,
            registry_uploads_spec,
        },
    },
    test_support::MemTable,
};
use http_body_util::{BodyExt, Full, Limited};
use model::*;
use registry::{Action, Authorizer, Config, Gateway, PersistentState};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};

pub const DATASET: DatasetId = DatasetId(7);
pub const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

pub struct TestAuth;

#[async_trait::async_trait]
impl Authorizer for TestAuth {
    async fn authorize(
        &self,
        _: &registry::ClientPeer,
        h: &http::HeaderMap,
        repo: Option<&str>,
        act: Action,
    ) -> Result<Option<String>> {
        let tok = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        match tok {
            None => Ok(None),
            Some("writer" | "other") => Ok(tok.map(str::to_owned)),
            Some("reader") if matches!(act, Action::Discover | Action::Pull) => {
                Ok(Some("reader".into()))
            }
            Some("destination") if act == Action::Discover || repo == Some("destination") => {
                Ok(Some("destination".into()))
            }
            _ => Err(Error::Unauthorized),
        }
    }
    fn challenge(&self, _: Option<&str>, _: Action) -> String {
        "Basic realm=\"registry-test\", charset=\"UTF-8\"".into()
    }
}

type RangeHook = Box<dyn Fn(&ObjectInfo, u64) -> Result<()> + Send + Sync>;
type KeyHook = Box<dyn Fn(&str, u64) + Send + Sync>;
type DelHook = Box<dyn Fn(&str) -> Result<bool> + Send + Sync>;
type CloneHook = Box<dyn Fn() -> Result<()> + Send + Sync>;

pub struct HookObjects {
    pub inner: Arc<dyn ObjectService>,
    pub allow_clone: bool,
    pub on_put: Option<KeyHook>,
    pub on_read_before: Option<RangeHook>,
    pub on_read_after: Option<RangeHook>,
    pub on_delete: Option<DelHook>,
    pub on_clone_after: Option<CloneHook>,
}

impl HookObjects {
    pub fn new(inner: Arc<dyn ObjectService>) -> Self {
        Self {
            inner,
            allow_clone: true,
            on_put: None,
            on_read_before: None,
            on_read_after: None,
            on_delete: None,
            on_clone_after: None,
        }
    }
}

impl ObjectCloning for HookObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.inner.cloning().unwrap().domain_id()
    }
    fn max_bytes(&self) -> u64 {
        self.inner.cloning().unwrap().max_bytes()
    }
    fn clone_object(
        &self,
        d: [u8; 16],
        s: &ObjectInfo,
        t: &str,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let obj = self.inner.cloning().unwrap().clone_object(d, s, t, c, m)?;
        if let Some(h) = &self.on_clone_after {
            h()?;
        }
        Ok(obj)
    }
    fn compose_objects(
        &self,
        d: [u8; 16],
        s: &[ObjectInfo],
        t: &str,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let obj = self
            .inner
            .cloning()
            .unwrap()
            .compose_objects(d, s, t, c, m)?;
        if let Some(h) = &self.on_clone_after {
            h()?;
        }
        Ok(obj)
    }
}

impl ObjectService for HookObjects {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        if self.on_clone_after.is_some() {
            Some(self)
        } else if self.allow_clone {
            self.inner.cloning()
        } else {
            None
        }
    }
    fn publication(&self) -> Option<&dyn contracts::ObjectPublication> {
        self.inner.publication()
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.inner.head_object(d, k)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        let info = self.inner.put_object(d, k, r, c, m)?;
        if let Some(h) = &self.on_put {
            h(k, info.info().size);
        }
        Ok(info)
    }
    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        b: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        if let Some(h) = &self.on_put {
            h(k, b.len() as u64);
        }
        self.inner.put_object_bytes(d, k, b, c, m)
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        if let Some(h) = &self.on_read_before {
            h(o, n)?;
        }
        self.inner.get_range(o, p, n, w)?;
        if let Some(h) = &self.on_read_after {
            h(o, n)?;
        }
        Ok(())
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        if let Some(h) = &self.on_delete
            && h(k)?
        {
            return Ok(());
        }
        self.inner.delete_object(d, k, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, l: usize) -> Result<ObjectPage> {
        self.inner.list_objects(d, p, a, l)
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.inner.rename_object(d, s, t)
    }
}

pub struct Response {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn hdr(&self, k: &str) -> &str {
        self.headers[k].to_str().unwrap()
    }
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("status {} bad JSON: {e}", self.status))
    }
    pub fn location(&self) -> String {
        self.hdr("location").to_owned()
    }
    pub fn error_code(&self) -> String {
        self.json()["errors"][0]["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

pub fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

struct PoolTables {
    inner: MemTable,
    objects: Arc<dyn ObjectService>,
    flush_lock: parking_lot::Mutex<()>,
}

impl PoolTables {
    fn open(p: &pool::Pool) -> Arc<Self> {
        let objects = p.tenant_protocol_objects("registry-test-tables").unwrap();
        let inner = MemTable::new();
        let specs = [
            registry_manifests_spec(),
            registry_tags_spec(),
            registry_uploads_spec(),
            registry_repos_spec(),
            registry_gc_spec(),
        ];
        inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: specs.to_vec(),
            })
            .unwrap();
        let page = objects
            .list_objects(DATASET, "snapshot.json", None, 1)
            .unwrap();
        if let Some(info) = page.objects.into_iter().find(|o| o.key == "snapshot.json") {
            let mut raw = Vec::new();
            objects.get_range(&info, 0, info.size, &mut raw).unwrap();
            let dump: Vec<(String, Vec<contracts::table::Item>)> =
                serde_json::from_slice(&raw).unwrap();
            for (name, items) in dump {
                let tid = inner
                    .get_table_schema_by_name(&TableName::parse(&name).unwrap())
                    .unwrap()
                    .id;
                for item in items {
                    inner
                        .put_item(&PutItemReq {
                            table_id: tid,
                            item,
                            condition: None,
                            return_values: ReturnValues::None,
                        })
                        .unwrap();
                }
            }
        }
        Arc::new(Self {
            inner,
            objects,
            flush_lock: parking_lot::Mutex::new(()),
        })
    }

    fn flush(&self) {
        let mut dump = Vec::new();
        for spec in [
            registry_manifests_spec(),
            registry_tags_spec(),
            registry_uploads_spec(),
            registry_repos_spec(),
            registry_gc_spec(),
        ] {
            let Ok(schema) = self
                .inner
                .get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
            else {
                continue;
            };
            let mut items = Vec::new();
            let mut start = None;
            loop {
                let page = self
                    .inner
                    .scan(&ScanReq {
                        table_id: schema.id,
                        index_name: None,
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: true,
                        segment: 0,
                        total_segments: 1,
                        limit: MAX_QUERY_LIMIT,
                        exclusive_start_key: start,
                    })
                    .unwrap();
                items.extend(page.items);
                if page.last_evaluated_key.is_none() {
                    break;
                }
                start = page.last_evaluated_key;
            }
            dump.push((spec.name.clone(), items));
        }
        let bytes = serde_json::to_vec(&dump).unwrap();
        self.objects
            .put_object_bytes(DATASET, "snapshot.json", &bytes, ObjectCondition::Any, &[])
            .unwrap();
    }
}

impl TablePort for PoolTables {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.put_item(req)?;
        self.flush();
        Ok(res)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.update_item(req)?;
        self.flush();
        Ok(res)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.delete_item(req)?;
        self.flush();
        Ok(res)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.batch_write(req)?;
        self.flush();
        Ok(res)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let _g = self.flush_lock.lock();
        let res = self.inner.transact_write(req)?;
        self.flush();
        Ok(res)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for PoolTables {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}

impl PlatformTableEnsurePort for PoolTables {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

pub fn pool_tables(p: &pool::Pool) -> PlatformTableClient {
    PlatformTableClient::from_unified(PoolTables::open(p))
}

pub fn ctl(t: &PlatformTableClient) -> (u64, u64) {
    let tid = t.ensure_table(&registry_uploads_spec()).unwrap();
    let keys: Vec<TableKey> = (0..64)
        .map(|s| TableKey {
            pk: KeyScalar::String(format!("quota#{s:02}")),
            sk: Some(KeyScalar::String("counters".to_owned())),
        })
        .collect();
    let resp = t
        .tables()
        .batch_get(&contracts::table::BatchGetReq {
            page_bytes: None,
            tables: vec![contracts::table::BatchGetTableKeys {
                table_id: tid,
                keys,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
            }],
        })
        .unwrap();
    let (mut uploads, mut bytes) = (0u64, 0u64);
    for entry in resp.tables {
        for item in entry.items {
            if let Some(AttributeValue::N(n)) = item.get("uploads") {
                uploads += n.parse::<u64>().unwrap();
            }
            if let Some(AttributeValue::N(n)) = item.get("bytes") {
                bytes += n.parse::<u64>().unwrap();
            }
        }
    }
    (uploads, bytes)
}

pub fn load_upload_val(t: &PlatformTableClient, key: &str) -> Option<Vec<u8>> {
    let tid = t.ensure_table(&registry_uploads_spec()).unwrap();
    let (kind, item_key) = key.split_once('/').unwrap_or((key, ""));
    t.tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(kind.to_owned()),
                sk: Some(KeyScalar::String(item_key.to_owned())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .and_then(|it| match it.get("val") {
            Some(AttributeValue::B(b)) => Some(b.clone()),
            _ => None,
        })
}

pub fn save_upload_val(t: &PlatformTableClient, key: &str, bytes: &[u8]) {
    let tid = t.ensure_table(&registry_uploads_spec()).unwrap();
    let (kind, item_key) = key.split_once('/').unwrap_or((key, ""));
    let rev = ChunkId::from_bytes(bytes);
    let item = BTreeMap::from([
        ("record_kind".to_owned(), AttributeValue::S(kind.to_owned())),
        (
            "item_key".to_owned(),
            AttributeValue::S(item_key.to_owned()),
        ),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]);
    t.tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

pub fn list_upload_keys(t: &PlatformTableClient, prefix: &str) -> Vec<String> {
    let tid = t.ensure_table(&registry_uploads_spec()).unwrap();
    let (kind, sk_prefix) = prefix.split_once('/').unwrap_or((prefix, ""));
    let mut vals = BTreeMap::from([(":k".to_owned(), AttributeValue::S(kind.to_owned()))]);
    let expression = if sk_prefix.is_empty() {
        "record_kind = :k".to_owned()
    } else {
        vals.insert(":p".to_owned(), AttributeValue::S(sk_prefix.to_owned()));
        "record_kind = :k AND begins_with(item_key, :p)".to_owned()
    };
    let resp = t
        .tables()
        .query(&QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: contracts::table::KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: None,
        })
        .unwrap();
    resp.items
        .into_iter()
        .filter_map(|it| match it.get("item_key") {
            Some(AttributeValue::S(sk)) => Some(format!("{kind}/{sk}")),
            _ => None,
        })
        .collect()
}

pub fn path(loc: &str) -> String {
    loc.parse::<http::Uri>()
        .unwrap()
        .path_and_query()
        .unwrap()
        .as_str()
        .to_owned()
}

pub fn param(loc: &str, name: &str, val: &str) -> String {
    let p = path(loc);
    format!("{p}{}{name}={val}", if p.contains('?') { '&' } else { '?' })
}

pub fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        model::hex::encode(&sha2::Sha256::digest(bytes))
    )
}

pub fn pattern(len: usize, mut s: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

pub fn pool(p: &Path) -> pool::Pool {
    pool::Pool::create_image(p, 32 << 20, volume::Limits::default()).unwrap()
}

pub async fn call(
    addr: SocketAddr,
    m: &str,
    tgt: &str,
    body: &[u8],
    hdrs: &[(&str, &str)],
    who: Option<&str>,
) -> Response {
    let io = hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(addr).await.unwrap());
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move { _ = conn.await });
    let mut req = http::Request::builder()
        .method(m)
        .uri(tgt)
        .header("host", addr.to_string())
        .header("connection", "close")
        .header("content-length", body.len());
    if let Some(p) = who {
        req = req.header("authorization", format!("Bearer {p}"));
    }
    for (k, v) in hdrs {
        req = req.header(*k, *v);
    }
    let res = sender
        .send_request(req.body(Full::new(Bytes::copy_from_slice(body))).unwrap())
        .await
        .unwrap();
    let (status, headers) = (res.status().as_u16(), res.headers().clone());
    let body = Limited::new(res.into_body(), 8 << 20)
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Response {
        status,
        headers,
        body,
    }
}

pub struct Running {
    pub gateway: Gateway,
    pub tables: PlatformTableClient,
    pub address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Running {
    pub async fn start(p: &pool::Pool) -> Self {
        Self::configured(p, |_| {}).await
    }
    pub async fn configured(p: &pool::Pool, adjust: impl FnOnce(&mut Config)) -> Self {
        let o = p.tenant_protocol_objects("registry-blobs").unwrap();
        let t = pool_tables(p);
        Self::with_stores(o, t, adjust).await
    }
    pub async fn with_stores(
        objects: Arc<dyn ObjectService>,
        tables: PlatformTableClient,
        adjust: impl FnOnce(&mut Config),
    ) -> Self {
        let mut cfg = Config::stateless(DATASET);
        adjust(&mut cfg);
        let gateway = Gateway::with_persistent_state(
            PersistentState::new(objects, tables.clone()),
            cfg,
            Arc::new(TestAuth),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let srv = gateway.clone();
        let task =
            tokio::spawn(async move { srv.serve(listener, None, async { _ = rx.await }).await });
        Self {
            gateway,
            tables,
            address,
            stop,
            task,
        }
    }
    pub async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.gateway.quiesce(Duration::from_secs(5)).await.unwrap();
    }
    pub async fn req(
        &self,
        m: &str,
        tgt: &str,
        b: &[u8],
        h: &[(&str, &str)],
        who: Option<&str>,
    ) -> Response {
        call(self.address, m, tgt, b, h, who).await
    }
    pub async fn get(&self, tgt: &str) -> Response {
        self.req("GET", tgt, &[], &[], Some("reader")).await
    }
    pub async fn head(&self, tgt: &str) -> Response {
        self.req("HEAD", tgt, &[], &[], Some("reader")).await
    }
    pub async fn del(&self, tgt: &str) -> Response {
        self.req("DELETE", tgt, &[], &[], Some("writer")).await
    }
    pub async fn put(&self, tgt: &str, b: &[u8]) -> Response {
        self.req("PUT", tgt, b, &[], Some("writer")).await
    }
    pub async fn patch(&self, loc: &str, b: &[u8], rng: Option<&str>) -> Response {
        let mut h = vec![("content-type", "application/octet-stream")];
        if let Some(r) = rng {
            h.push(("content-range", r));
        }
        self.req("PATCH", &path(loc), b, &h, Some("writer")).await
    }
    pub async fn begin(&self, repo: &str) -> String {
        let r = self
            .req(
                "POST",
                &format!("/v2/{repo}/blobs/uploads/"),
                &[],
                &[],
                Some("writer"),
            )
            .await;
        assert_eq!(r.status, 202);
        r.location()
    }
    pub async fn blob(&self, repo: &str, b: &[u8]) -> String {
        let loc = self.begin(repo).await;
        let d = digest(b);
        let h = [("content-type", "application/octet-stream")];
        let r = self
            .req("PUT", &param(&loc, "digest", &d), b, &h, Some("writer"))
            .await;
        assert_eq!(r.status, 201);
        assert!(r.location().contains(&d));
        d
    }
    pub async fn put_manifest(&self, repo: &str, r: &str, b: &[u8]) -> Response {
        self.req(
            "PUT",
            &format!("/v2/{repo}/manifests/{r}"),
            b,
            &[("content-type", IMAGE)],
            Some("writer"),
        )
        .await
    }
}

pub fn manifest(
    cfg: &str,
    cfg_len: usize,
    layer: &str,
    layer_len: usize,
    subject: Option<&str>,
) -> Vec<u8> {
    let mut v = serde_json::json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {"mediaType": "application/vnd.oci.empty.v1+json", "digest": cfg, "size": cfg_len},
        "layers": [{"mediaType": "application/octet-stream", "digest": layer, "size": layer_len}]
    });
    if let Some(s) = subject {
        v["artifactType"] = "application/vnd.gamja.test".into();
        v["subject"] = serde_json::json!({"mediaType": IMAGE, "digest": s, "size": 123});
        v["annotations"] = serde_json::json!({"org.opencontainers.image.description": "test"});
    }
    let mut out = b" \n".to_vec();
    out.extend(serde_json::to_vec_pretty(&v).unwrap());
    out.push(b'\n');
    out
}
