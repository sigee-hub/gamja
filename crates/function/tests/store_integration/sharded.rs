#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    io::Read,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

use contracts::slab::{CompactReport, ExtentPtr, SlabPort};
use contracts::table::*;
use model::{Error, Result, cdc::Sketch};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

use super::*;

const SHARD_COUNT: usize = 4;
const FUNCTIONS_TABLE: TableId = TableId(1);
const VERSIONS_TABLE: TableId = TableId(2);
const ALIASES_TABLE: TableId = TableId(3);

// These small metadata records fit inline. Fail if the fixture ever needs a slab.
struct InlineOnly;

impl SlabPort for InlineOnly {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        unreachable!("metadata must fit inline")
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        unreachable!("metadata must fit inline")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        unreachable!("metadata must fit inline")
    }
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        unreachable!("metadata must fit inline")
    }
    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        unreachable!("metadata must fit inline")
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        unreachable!("metadata must fit inline")
    }
    fn compact(&self) -> Result<CompactReport> {
        unreachable!("metadata must fit inline")
    }
}

/// Routes requests to four independent volume images, with Lambda tables on
/// distinct shards. The table engines perform all actual writes and locking.
pub(super) struct ShardedTables {
    shards: [TableEngine; SHARD_COUNT],
    /// Rows returned by queries on the alias table, to prove indexed reads stay bounded.
    alias_rows_read: AtomicUsize,
    next_transaction_gate: parking_lot::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
}

impl ShardedTables {
    pub(super) fn open(dir: &Path) -> Arc<Self> {
        let shards = std::array::from_fn(|shard| {
            let path = dir.join(format!("shard-{shard}.img"));
            let group = if path.exists() {
                Group::open(&[path]).unwrap()
            } else {
                Group::create_image(path, 32 << 20).unwrap()
            };
            TableEngine::new(
                Arc::new(Store::new(group, Limits::default()).unwrap()),
                Arc::new(InlineOnly),
            )
        });
        let tables = Arc::new(Self {
            shards,
            alias_rows_read: AtomicUsize::new(0),
            next_transaction_gate: parking_lot::Mutex::new(None),
        });

        for (index, spec) in function_platform_table_specs().iter().enumerate() {
            let id = TableId(index as u64 + 1);
            let engine = tables.engine(id);
            let schema = spec.to_table_schema(id, model::time::now_ms()).unwrap();
            match engine.get_table_schema(id) {
                Err(Error::NotFound) => engine.create_table(&schema).unwrap(),
                result => assert!(spec.matches_existing(&result.unwrap())),
            }
        }
        tables
    }

    pub(super) fn block_next_transaction(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, wait_entered) = tokio::sync::oneshot::channel();
        let (release, wait_release) = std::sync::mpsc::channel();
        *self.next_transaction_gate.lock() = Some((entered, wait_release));
        (wait_entered, release)
    }

    pub(super) fn engine(&self, table: TableId) -> &TableEngine {
        &self.shards[(table.get() as usize - 1) % SHARD_COUNT]
    }
}

impl PlatformTableEnsurePort for ShardedTables {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let specs = function_platform_table_specs();
        let mut tables = Vec::new();
        for spec in &req.tables {
            let index = specs
                .iter()
                .position(|entry| entry.name == spec.name)
                .unwrap();
            tables.extend(
                self.shards[index % SHARD_COUNT]
                    .ensure_platform_tables(&EnsurePlatformTablesRequest {
                        tables: vec![spec.clone()],
                    })?
                    .tables,
            );
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

impl TablePort for ShardedTables {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.engine(req.table_id).put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.engine(req.table_id).get_item(req)
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        unreachable!()
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.engine(req.table_id).delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let resp = self.engine(req.table_id).query(req)?;
        if req.table_id == ALIASES_TABLE {
            self.alias_rows_read
                .fetch_add(resp.items.len(), Ordering::SeqCst);
        }
        Ok(resp)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let mut tables = Vec::new();
        for entry in &req.tables {
            tables.extend(
                self.engine(entry.table_id)
                    .batch_get(&BatchGetReq {
                        page_bytes: None,
                        tables: vec![entry.clone()],
                    })?
                    .tables,
            );
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        unreachable!()
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let gate = self.next_transaction_gate.lock().take();
        if let Some((entered, release)) = gate {
            entered.send(()).unwrap();
            release.recv().unwrap();
        }
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let first = req.items[0].table_id();
        if req.items.iter().all(|action| action.table_id() == first) {
            return self.engine(first).transact_write(req);
        }
        if req.items.iter().any(|a| a.table_id() == FUNCTIONS_TABLE) {
            assert_eq!(req.items.last().unwrap().table_id(), FUNCTIONS_TABLE);
        }

        // Exercise the agent router's protocol: prepare each action, abort the
        // prepared prefix on rejection, and commit in original request order.
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let tx_id = TransactId(id);
        let mut prepared = Vec::new();
        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let engine = self.engine(table_id);
            let partition_id = PartitionId(index as u64 + 1);
            if let Err(error) = engine.prepare_transact_item(&PrepareTransactReq {
                tx_id,
                partition_id,
                action: action.clone(),
            }) {
                for (table_id, partition_id) in prepared {
                    self.engine(table_id).abort_transact(&AbortTransactReq {
                        tx_id,
                        table_id,
                        partition_id,
                    })?;
                }
                return Err(error);
            }
            prepared.push((table_id, partition_id));
        }
        for (table_id, partition_id) in prepared {
            self.engine(table_id).commit_transact(&CommitTransactReq {
                tx_id,
                table_id,
                partition_id,
            })?;
        }
        Ok(TransactWriteResp {
            committed_at_ms: model::time::now_ms(),
        })
    }

    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        unreachable!()
    }

    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        unreachable!()
    }

    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        unreachable!()
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.engine(table_id).table_metrics(table_id)
    }
}

fn service(
    tables: Arc<ShardedTables>,
    objects: Arc<MemObjects>,
) -> (Arc<TestService>, PlatformFunctionMetadataStore) {
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
            .unwrap();
    let service = FunctionService::new(
        "us-east-1",
        RuntimePolicyConfig::default(),
        store.clone(),
        ObjectCodeBundleStore::new(objects, DATASET, 1024),
        StubRuntime,
        Arc::new(NoopAsyncQueue),
    )
    .unwrap();
    (Arc::new(service), store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_update_tag_delete_leave_no_versions_or_blobs_on_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let tables = ShardedTables::open(dir.path());
    assert!(!std::ptr::eq(
        tables.engine(FUNCTIONS_TABLE),
        tables.engine(VERSIONS_TABLE)
    ));
    let objects = Arc::new(MemObjects::new());
    let (api, store) = service(tables.clone(), objects.clone());
    let create = json!({
        "FunctionName": "race", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04initial") },
    });
    let function = format!("{FUNCTIONS}/race");
    let versions = format!("{function}/versions");
    let code = format!("{function}/code");
    let aliases = format!("{function}/aliases");
    let tags = format!("/2017-03-31/tags/arn:aws:lambda:us-east-1:{NS}:function:race");
    let update = json!({"ZipFile": STANDARD.encode(b"PK\x03\x04replacement")});

    // Hold a real prepared lock to force both a cross-shard prepare rejection
    // and a single-row write rejection after the service has uploaded code.
    let created = request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
    let revision = &created["RevisionId"];
    assert!(revision.is_string());
    let engine = tables.engine(FUNCTIONS_TABLE);
    let tx_id = TransactId([1; 16]);
    let partition_id = PartitionId(1);
    engine
        .prepare_transact_item(&PrepareTransactReq {
            tx_id,
            partition_id,
            action: TransactWriteAction::ConditionCheck {
                table_id: FUNCTIONS_TABLE,
                key: TableKey {
                    pk: KeyScalar::String(NS.into()),
                    sk: Some(KeyScalar::String("race".into())),
                },
                condition: ConditionExpr {
                    expression: "attribute_exists(#pk)".into(),
                    expr_attr_names: [("#pk".into(), "namespace".into())].into(),
                    expr_attr_values: Default::default(),
                },
            },
        })
        .unwrap();
    request(
        &api,
        Method::POST,
        &versions,
        json!({"RevisionId": revision}),
        412,
    )
    .await;
    let mut locked_update = update.clone();
    locked_update["RevisionId"] = revision.clone();
    request(&api, Method::PUT, &code, locked_update, 412).await;
    assert_eq!(objects.len(), 1);
    engine
        .abort_transact(&AbortTransactReq {
            tx_id,
            table_id: FUNCTIONS_TABLE,
            partition_id,
        })
        .unwrap();
    assert!(store.get_version(NS, "race", 1).await.unwrap().is_none());

    for round in 0..16 {
        if round % 2 == 0 {
            request(&api, Method::POST, &versions, json!({}), 201).await;
            request(
                &api,
                Method::POST,
                &aliases,
                json!({"Name": "live", "FunctionVersion": "1"}),
                201,
            )
            .await;
            request(&api, Method::PUT, &code, update.clone(), 200).await;
        }
        let (published, updated, tagged, deleted) = tokio::join!(
            dispatch_request(&api, Method::POST, &versions, json!({})),
            dispatch_request(&api, Method::PUT, &code, update.clone()),
            dispatch_request(&api, Method::POST, &tags, json!({"Tags": {"run": "race"}})),
            dispatch_request(&api, Method::DELETE, &function, Value::Null),
        );
        for (operation, response, allowed) in [
            ("publish", published, &[201, 404, 409, 412][..]),
            ("update", updated, &[200, 404, 409, 412]),
            ("tag", tagged, &[204, 404, 412]),
            ("delete", deleted, &[204, 412]),
        ] {
            assert!(
                allowed.contains(&response.status.as_u16()),
                "round {round} {operation}: {} {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            );
        }
        if store.get_function(NS, "race").await.unwrap().is_some() {
            request(&api, Method::DELETE, &function, Value::Null, 204).await;
        }
        assert_eq!(objects.len(), 0, "round {round}: leaked code bundles");
        for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
            assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
        }
        request(&api, Method::POST, FUNCTIONS, create.clone(), 201).await;
        assert_no_versions(&store).await;
    }

    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert_eq!(objects.len(), 0);
    drop((api, store, tables));

    let (api, reopened) = service(ShardedTables::open(dir.path()), objects.clone());
    request(&api, Method::POST, FUNCTIONS, create, 201).await;
    assert_no_versions(&reopened).await;
    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert!(objects.is_empty());
}

async fn assert_no_versions(store: &PlatformFunctionMetadataStore) {
    let versions = store.list_versions(NS, "race", None, 10).await.unwrap();
    assert!(versions.items.is_empty());
    assert!(!versions.has_more);
    for version in 1..=2 {
        assert!(
            store
                .get_version(NS, "race", version)
                .await
                .unwrap()
                .is_none()
        );
    }
}

struct DeleteOutage(ObjectCodeBundleStore);

#[async_trait]
impl CodeBundleStore for DeleteOutage {
    async fn put_bundle(
        &self,
        key: &str,
        bytes: Bytes,
    ) -> FunctionResult<function::ports::StoredBundleMeta> {
        self.0.put_bundle(key, bytes).await
    }

    async fn get_bundle(&self, key: &str) -> FunctionResult<Bytes> {
        self.0.get_bundle(key).await
    }

    async fn delete_bundles(&self, _: &[String]) -> FunctionResult<()> {
        Err(FunctionError::Service("object storage unavailable".into()))
    }
}

#[tokio::test]
async fn cleanup_survives_outage_and_gateway_restart_on_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let objects = Arc::new(MemObjects::new());
    let tables = ShardedTables::open(dir.path());
    let store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::new(tables.clone(), tables))
            .unwrap();
    let api = Arc::new(
        FunctionService::new(
            "us-east-1",
            RuntimePolicyConfig::default(),
            store.clone(),
            DeleteOutage(ObjectCodeBundleStore::new(objects.clone(), DATASET, 1024)),
            StubRuntime,
            Arc::new(NoopAsyncQueue),
        )
        .unwrap(),
    );
    let function = format!("{FUNCTIONS}/recover");
    request(&api, Method::POST, FUNCTIONS, json!({
        "FunctionName": "recover", "Runtime": "nodejs22.x", "Role": ROLE, "Handler": "index.handler",
        "Code": {"ZipFile": STANDARD.encode(b"PK\x03\x04initial")}, "Publish": true,
    }), 201).await;
    request(
        &api,
        Method::PUT,
        &format!("{function}/code"),
        json!({
            "ZipFile": STANDARD.encode(b"PK\x03\x04replacement"),
        }),
        200,
    )
    .await;
    request(&api, Method::DELETE, &function, Value::Null, 204).await;
    assert!(store.get_function(NS, "recover").await.unwrap().is_none());
    assert!(store.get_version(NS, "recover", 1).await.unwrap().is_none());
    assert_eq!(
        store
            .list_pending_cleanups(None, 16)
            .await
            .unwrap()
            .items
            .len(),
        2
    );
    assert_eq!(objects.len(), 3);
    drop((api, store));

    let tables = ShardedTables::open(dir.path());
    let (api, store) = service(tables.clone(), objects.clone());
    api.reconcile_pending_cleanups().await.unwrap();
    assert!(objects.is_empty());
    assert!(
        store
            .list_pending_cleanups(None, 16)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    for table in [FUNCTIONS_TABLE, VERSIONS_TABLE, ALIASES_TABLE] {
        assert_eq!(tables.table_metrics(table).unwrap().item_count, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_filtered_aliases_read_only_the_target_range_on_four_shards() {
    let dir = tempfile::tempdir().unwrap();
    let tables = ShardedTables::open(dir.path());
    let (_, store) = service(tables.clone(), Arc::new(MemObjects::new()));
    store.create_function(record(NS, "big")).await.unwrap();
    let mut revision = "initial".to_owned();
    for version in 1..=3 {
        store
            .publish_version(NS, "big", publish(version), &revision)
            .await
            .unwrap();
        revision = format!("latest-{version}");
    }
    let alias = |name: &str, target| AliasRecord {
        namespace: NS.into(),
        function_name: "big".into(),
        name: name.into(),
        target,
        description: String::new(),
        revision_id: format!("rev-{name}"),
    };
    // A large alias set where only the last alias name points at version 2.
    for i in 0..60 {
        store
            .create_alias(alias(&format!("a{i:02}"), VersionRef::Latest))
            .await
            .unwrap();
    }
    store
        .create_alias(alias("zz-late", VersionRef::Published(2)))
        .await
        .unwrap();
    let reads = || tables.alias_rows_read.swap(0, Ordering::SeqCst);
    reads();

    // No-match target: nothing is read.
    let none = store
        .list_aliases(NS, "big", Some(VersionRef::Published(1)), None, 10)
        .await
        .unwrap();
    assert!(none.items.is_empty() && !none.has_more);
    assert_eq!(reads(), 0);

    // Late-match target: only the matching row is read.
    let late = store
        .list_aliases(NS, "big", Some(VersionRef::Published(2)), None, 10)
        .await
        .unwrap();
    assert_eq!(late.items, vec![alias("zz-late", VersionRef::Published(2))]);
    assert!(!late.has_more);
    assert_eq!(reads(), 1);

    // Marker pagination inside one target reads the marker row plus the page.
    let page = store
        .list_aliases(NS, "big", Some(VersionRef::Latest), Some("a56"), 2)
        .await
        .unwrap();
    let names: Vec<_> = page.items.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["a57", "a58"]);
    assert!(page.has_more);
    assert!(reads() <= 4);

    // The version-delete reference check is bounded by the index range.
    assert!(matches!(
        store.delete_function(NS, "big", Some(2)).await,
        Err(FunctionError::ResourceConflict(_))
    ));
    assert_eq!(reads(), 1);
    let deleted = store.delete_function(NS, "big", Some(3)).await.unwrap();
    assert_eq!(deleted.deleted_blob_keys, ["bundle-3"]);
    assert_eq!(reads(), 0);

    // Retargeting moves the index entry in the same write: version 2 becomes deletable.
    store
        .update_alias(alias("zz-late", VersionRef::Published(1)), "rev-zz-late")
        .await
        .unwrap();
    let retargeted = store
        .list_aliases(NS, "big", Some(VersionRef::Published(1)), None, 10)
        .await
        .unwrap();
    assert_eq!(retargeted.items.len(), 1);
    store.delete_function(NS, "big", Some(2)).await.unwrap();
    store.delete_alias(NS, "big", "zz-late").await.unwrap();
    reads();
    store.delete_function(NS, "big", Some(1)).await.unwrap();
    assert_eq!(reads(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invocation_writer_releases_four_shard_locks_on_shutdown_and_drop() {
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let objects = Arc::new(MemObjects::new());
    let tables = ShardedTables::open(dir.path());
    let (api, store) = service(tables.clone(), objects.clone());

    let create = |name: &str| {
        json!({
            "FunctionName": name,
            "Runtime": "nodejs22.x",
            "Role": ROLE,
            "Handler": "index.handler",
            "Code": { "ZipFile": STANDARD.encode(b"PK\x03\x04bundle") },
        })
    };
    request(&api, Method::POST, FUNCTIONS, create("restart-fn"), 201).await;
    for i in 0..3 {
        let req = LambdaHttpRequest {
            request_id: format!("req-{i}"),
            method: Method::POST,
            path: "/2015-03-31/functions/restart-fn/invocations".into(),
            query: String::new(),
            headers: Default::default(),
            body: Bytes::from(json!({"n": i}).to_string()),
        };
        let resp = dispatch(&api, &req, NS, None, |_| async { Ok(()) }).await;
        assert_eq!(resp.status.as_u16(), 200);
    }

    // Graceful shutdown flushes bounded invocation records and releases the store handle.
    api.shutdown_invocation_writer(Duration::from_secs(5)).await;
    assert_eq!(
        api.list_invocations(NS, "restart-fn".into())
            .await
            .unwrap()
            .invocations
            .len(),
        3
    );
    drop((api, store, tables));

    // Reopen immediately on the same 4-shard devices without sleeps or retries.
    let tables = ShardedTables::open(dir.path());
    let (api, store) = service(tables.clone(), objects.clone());
    assert_eq!(
        api.list_invocations(NS, "restart-fn".into())
            .await
            .unwrap()
            .invocations
            .len(),
        3
    );

    // Deleting the function removes its invocation rows in the same multi-shard transaction.
    request(
        &api,
        Method::DELETE,
        &format!("{FUNCTIONS}/restart-fn"),
        Value::Null,
        204,
    )
    .await;
    let specs = function_platform_table_specs();
    for (index, spec) in specs.iter().enumerate() {
        let id = TableId(index as u64 + 1);
        assert_eq!(
            tables.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual on 4 shards in {}",
            spec.name
        );
    }

    // Invoking and dropping the service directly (without explicit shutdown) must still release
    // all 4-shard device locks synchronously before drop returns.
    request(&api, Method::POST, FUNCTIONS, create("drop-fn"), 201).await;
    request(
        &api,
        Method::POST,
        "/2015-03-31/functions/drop-fn/invocations",
        json!({"drop": true}),
        200,
    )
    .await;
    drop((api, store, tables));

    let tables = ShardedTables::open(dir.path());
    let (api, _store) = service(tables.clone(), objects.clone());
    request(
        &api,
        Method::DELETE,
        &format!("{FUNCTIONS}/drop-fn"),
        Value::Null,
        204,
    )
    .await;
    for (index, spec) in specs.iter().enumerate() {
        let id = TableId(index as u64 + 1);
        assert_eq!(
            tables.table_metrics(id).unwrap().item_count,
            0,
            "non-zero residual after restart delete in {}",
            spec.name
        );
    }
    assert!(objects.is_empty());
}
