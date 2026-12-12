//! Agent-hosted Table & Vector runtime atop `volume::Store`, Tier 1 `pool::approval::Runtime`,
//! and Phase 7C `TaskSupervisor` background workers.

mod auto_rag;
mod branch_ops;
mod bridge;
mod embedder;
mod gsi_router;
mod metrics;
mod platform;
mod split_ops;
mod workers;

pub(crate) use auto_rag::BranchGeneration;
use auto_rag::UpsertPrecondition;
pub use auto_rag::{
    AgentAutoRagRpc, AutoRagBranchReader, AutoRagCatalogPort, AutoRagEmbedderFactory,
    AutoRagListedObject, AutoRagObjectReader, AutoRagQueueStats, AutoRagRuntime,
    CatalogAutoRagObjectReader, DEFAULT_AUTO_RAG_BATCH_LIMIT, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
    DEFAULT_BACKFILL_PAGE_LIMIT, PolicyKeyFilter,
};
pub use bridge::PoolDurabilityBridge;
pub use embedder::HttpChunkEmbedder;
pub use gsi_router::{
    ClusterGsiPartitionRouter, DynamicGsiPartitionRouter, GsiPartitionRouter, GsiPartitionTarget,
    LocalPartitionRouter, RoutedGsiRecordSink,
};
pub use metrics::{TableRuntimeMetrics, TableRuntimeMetricsSnapshot};
pub use workers::GsiRecordSink;
#[cfg(test)]
pub use workers::NoopGsiRecordSink;

use crate::catalog::Catalog;
use crate::runtime::ActiveMaintenanceTracker;
use contracts::{
    ObjectService,
    auto_rag::{AutoRagDlqPage, AutoRagPolicy, AutoRagStatusReply},
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
        DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PollCdcReq, PollCdcResp,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, StreamConsumerPort, TableId, TableMetricsSnapshot, TableName, TablePort,
        TableScanPort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    },
};
use model::Result;
use pool::approval::{Runtime, TableKvProjectObserver};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use table::engine::{TableEngine, codec::SplitFenceState};
use transport::TableTelemetryMetrics;
use volume::Store;

/// Scheduling and batching parameters for agent-hosted table background workers.
#[derive(Clone, Debug)]
pub struct TableRuntimeConfig {
    pub partition_id: PartitionId,
    pub group_id: ReplicaGroupId,
    pub ttl_reap_interval: Duration,
    pub ttl_batch_limit: usize,
    pub vector_compact_interval: Duration,
    pub gsi_apply_interval: Duration,
    pub gsi_batch_limit: usize,
    pub cdc_retention_ms: u64,
    pub auto_rag_poll_interval: Duration,
    pub auto_rag_queue_capacity: usize,
    pub auto_rag_batch_limit: usize,
    pub enrolled: bool,
    pub auto_rag_providers:
        Arc<std::collections::BTreeMap<String, contracts::auto_rag::EmbedEndpointConfig>>,
}

impl Default for TableRuntimeConfig {
    fn default() -> Self {
        Self {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([1; 16]),
            ttl_reap_interval: Duration::from_secs(5),
            ttl_batch_limit: 64,
            vector_compact_interval: Duration::from_secs(10),
            gsi_apply_interval: Duration::from_secs(1),
            gsi_batch_limit: 64,
            cdc_retention_ms: table::engine::cdc_gate::CDC_STREAM_RETENTION_MS,
            auto_rag_poll_interval: Duration::from_millis(50),
            auto_rag_queue_capacity: DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
            auto_rag_batch_limit: DEFAULT_AUTO_RAG_BATCH_LIMIT,
            enrolled: false,
            auto_rag_providers: Arc::default(),
        }
    }
}

/// Hosts `TableEngine` with Tier 1 `Runtime` durability bridging and Prometheus telemetry.
pub struct TableRuntime {
    pub(crate) store: Arc<Store>,
    pub(crate) engine: TableEngine,
    pub(crate) runtime: Arc<Runtime>,
    pub(crate) bridge: Arc<PoolDurabilityBridge>,
    pub(crate) metrics: Arc<TableRuntimeMetrics>,
    pub(crate) config: TableRuntimeConfig,
    pub(crate) gsi_sink: Arc<dyn GsiRecordSink>,
    pub(crate) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(crate) auto_rag: Arc<AutoRagRuntime>,
    pub(crate) ensure_lock: parking_lot::Mutex<()>,
    vector_format_term: parking_lot::Mutex<Option<u64>>,
}

impl TableRuntime {
    /// Opens a `TableRuntime` backed by `store` and Tier 1 `runtime`, wired with a
    /// partition-aware [`RoutedGsiRecordSink`] for async GSI materialization.
    pub fn open(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
    ) -> Result<Arc<Self>> {
        let pid = config.partition_id;
        let gid = config.group_id;
        Self::open_with_maintenance(
            store,
            runtime,
            config,
            move |engine| Arc::new(RoutedGsiRecordSink::local(engine, pid, gid)),
            None,
        )
    }

    /// Opens a `TableRuntime` with a custom [`GsiRecordSink`] for async GSI materialization.
    pub fn open_with_gsi_sink(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        gsi_sink: Arc<dyn GsiRecordSink>,
    ) -> Result<Arc<Self>> {
        Self::open_with_maintenance(store, runtime, config, |_| gsi_sink, None)
    }

    pub fn open_with_maintenance<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        let slab_port: Arc<dyn contracts::slab::SlabPort> =
            Arc::clone(runtime.pool().blob().slab());
        Self::open_with_slab_and_maintenance(
            store,
            runtime,
            config,
            slab_port,
            make_gsi_sink,
            maintenance,
        )
    }

    pub fn open_with_slab_and_maintenance<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        slab_port: Arc<dyn contracts::slab::SlabPort>,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        let table_runtime = Self::prepare(
            store,
            runtime,
            config,
            slab_port,
            make_gsi_sink,
            maintenance,
        )?;
        table_runtime.activate_owner_vector_format()?;
        Ok(table_runtime)
    }

    /// Compose the runtime for startup checks before activating the owner's vector format.
    pub(crate) fn prepare<F>(
        store: Arc<Store>,
        runtime: Arc<Runtime>,
        config: TableRuntimeConfig,
        slab_port: Arc<dyn contracts::slab::SlabPort>,
        make_gsi_sink: F,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Result<Arc<Self>>
    where
        F: FnOnce(TableEngine) -> Arc<dyn GsiRecordSink>,
    {
        config.partition_id.validate()?;
        config.group_id.validate()?;
        let bridge = Arc::new(PoolDurabilityBridge::new(runtime.clone()));
        let engine = TableEngine::with_bridge(Arc::clone(&store), bridge.clone(), slab_port)
            .with_partition_id(config.partition_id)?
            .with_cdc_retention_ms(config.cdc_retention_ms);
        let gsi_sink = make_gsi_sink(engine.clone());
        let auto_rag = Arc::new(
            AutoRagRuntime::new(engine.clone(), config.auto_rag_queue_capacity)
                .with_bucket_providers(Arc::clone(&config.auto_rag_providers))
                .with_enrollment(config.enrolled),
        );
        let view = Arc::new(Self {
            store,
            engine,
            runtime,
            bridge,
            metrics: Arc::new(TableRuntimeMetrics::default()),
            config,
            gsi_sink,
            maintenance,
            auto_rag,
            ensure_lock: parking_lot::Mutex::new(()),
            vector_format_term: parking_lot::Mutex::new(None),
        });
        let view_ref = Arc::downgrade(&view);
        let observer: TableKvProjectObserver = Arc::new(move |ops| {
            if let Some(view) = view_ref.upgrade()
                && let Err(err) = view.engine.refresh_projected_cold_index_bytes(ops)
            {
                model::log::warn(
                    "table",
                    "could not refresh replicated cold index accounting",
                    &[model::log::Field::display("error", &err)],
                );
            }
        });
        view.runtime
            .install_table_kv_project_observer(observer, || view.engine.reload_cold_index_bytes());
        view.metrics.refresh_inventory(&view.engine);
        Ok(view)
    }

    pub(crate) fn activate_owner_vector_format(&self) -> Result<()> {
        if self.runtime.is_follower() {
            return Ok(());
        }
        let term = self.runtime.last_term();
        let mut activated = self.vector_format_term.lock();
        if *activated != Some(term) {
            self.engine.activate_vector_directory_format()?;
            *activated = Some(term);
        }
        Ok(())
    }

    pub fn auto_rag(&self) -> &Arc<AutoRagRuntime> {
        &self.auto_rag
    }

    pub fn attach_auto_rag_objects(&self, catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) {
        self.auto_rag
            .attach_object_reader(Arc::new(CatalogAutoRagObjectReader::new(catalog, objects)));
    }

    pub fn attach_auto_rag_runtime(&self, handle: tokio::runtime::Handle) {
        self.auto_rag.attach_tokio_handle(handle);
    }

    pub fn upsert_auto_rag_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        self.auto_rag.upsert_policy(policy, UpsertPrecondition::Any)
    }

    pub fn ensure_auto_rag_table(
        &self,
        table_id: TableId,
        policy: &AutoRagPolicy,
    ) -> Result<TableSchema> {
        let schema = self.auto_rag.ensure_table(table_id, policy)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(schema)
    }

    pub fn list_auto_rag_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        self.auto_rag.list_policies_masked()
    }

    pub fn list_auto_rag_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagDlqPage> {
        self.auto_rag.list_dlq(policy_id, limit, after)
    }

    pub fn auto_rag_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.auto_rag.status(policy_id)
    }

    pub fn replay_auto_rag_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
    ) -> Result<table::auto_rag::ReplayDlqReport> {
        let report = self.auto_rag.replay_dlq(policy_id, limit)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(report)
    }

    pub fn engine(&self) -> &TableEngine {
        &self.engine
    }

    pub fn pool_runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn bridge(&self) -> &Arc<PoolDurabilityBridge> {
        &self.bridge
    }

    pub fn metrics(&self) -> &Arc<TableRuntimeMetrics> {
        &self.metrics
    }

    pub fn metrics_snapshot(&self) -> TableRuntimeMetricsSnapshot {
        self.metrics.sync_vector_perf(&self.engine);
        self.metrics.snapshot()
    }

    /// Builds a `:9090` [`TableTelemetryMetrics`] snapshot combining `:7000` RPC counters,
    /// background worker counters, and lock-free MVCC snapshot inventory.
    pub fn telemetry_snapshot(&self, rpc_table: TableTelemetryMetrics) -> TableTelemetryMetrics {
        self.metrics.build_telemetry(&self.engine, rpc_table)
    }

    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        let started = Instant::now();
        let res = self.engine.create_table(schema);
        self.metrics
            .record_write(started.elapsed().as_nanos() as u64, res.is_ok());
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn update_table_schema(
        &self,
        id: TableId,
        expected: u64,
        update: &contracts::table::TableSchemaUpdate,
    ) -> Result<TableSchema> {
        self.timed_write(|| self.engine.update_table_schema(id, expected, update))
    }

    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        let res = self.timed_write(|| self.engine.delete_table(table_id));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.engine.list_tables()
    }

    /// Durable `TableId` watermark of this shard's engine (#889).
    pub fn table_id_watermark(&self) -> Result<u64> {
        self.engine.table_id_watermark()
    }

    pub fn split_state(&self, table_id: TableId) -> Result<SplitFenceState> {
        self.engine.split_state(table_id)
    }

    pub(super) fn timed_read<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f();
        self.metrics
            .record_read(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }

    pub(super) fn timed_write<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let res = f();
        self.metrics
            .record_write(started.elapsed().as_nanos() as u64, res.is_ok());
        res
    }
}

impl TablePort for TableRuntime {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.timed_write(|| self.engine.put_item(req))
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.timed_read(|| self.engine.get_item(req))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.timed_write(|| self.engine.update_item(req))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.timed_write(|| self.engine.delete_item(req))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.timed_read(|| self.engine.query(req))
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.timed_read(|| self.engine.batch_get(req))
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.timed_write(|| self.engine.batch_write(req))
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.timed_write(|| self.engine.transact_write(req))
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.timed_write(|| self.engine.prepare_transact_item(req))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.timed_write(|| self.engine.commit_transact(req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.timed_write(|| self.engine.abort_transact(req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.timed_read(|| self.engine.table_metrics(table_id))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.engine.with_schema_fences(fences)))
    }
}

impl TableScanPort for TableRuntime {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.timed_read(|| self.engine.scan(req))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(self.engine.with_schema_fences(fences)))
    }
}

impl VectorSearchPort for TableRuntime {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        let started = Instant::now();
        let res = self.engine.vector_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            req.oversample,
            req.nprobe,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        let started = Instant::now();
        let res = self.engine.compact_vectors(req);
        let compacted = res.as_ref().map_or(0, |r| r.compacted_vectors);
        self.metrics.record_vector_compaction(
            compacted,
            started.elapsed().as_nanos() as u64,
            res.is_ok(),
            false,
        );
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        let started = Instant::now();
        let res = self.engine.hybrid_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            None,
            req.nprobe,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let started = Instant::now();
        let res = self.engine.multi_vector_query(req);
        self.metrics.record_vector_query(
            started.elapsed().as_nanos() as u64,
            None,
            None,
            res.is_ok(),
        );
        self.metrics.sync_vector_perf(&self.engine);
        res
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.engine.with_schema_fences(fences)))
    }
}

impl StreamConsumerPort for TableRuntime {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        self.timed_read(|| self.engine.poll_cdc(req))
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        self.timed_write(|| self.engine.apply_gsi_batch(req))
    }
}

impl PartitionDirectoryPort for TableRuntime {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.timed_read(|| self.engine.get_table_schema(table_id).map(|s| (*s).clone()))
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.timed_read(|| {
            self.engine
                .get_table_schema_by_name(name)
                .map(|s| (*s).clone())
        })
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.timed_read(|| {
            let _schema = self.engine.get_table_schema(table_id)?;
            let fence = self.engine.split_state(table_id)?;
            let snap = PartitionDirectorySnapshot {
                table_id,
                epoch: fence.epoch.max(1),
                partitions: vec![PartitionRange {
                    id: self.config.partition_id,
                    table_id,
                    start_key: fence.start_pk,
                    end_key: fence.end_pk,
                    group_id: self.config.group_id,
                    epoch: fence.epoch.max(1),
                }],
            };
            snap.validate()?;
            Ok(snap)
        })
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.get_directory(table_id)?;
        dir.locate(pk_bytes).cloned()
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.engine
            .get_table_schema(table_id)
            .ok()
            .map(|s| s.is_platform_managed())
    }
}
