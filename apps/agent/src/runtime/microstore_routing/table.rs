//! Multi-disk table router implementing `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, `TableSplitPort`, `PlatformTableEnsurePort`, and cross-shard DDL.
#![forbid(unsafe_code)]

use crate::{
    runtime::ActiveMaintenanceTracker,
    table_runtime::{
        AutoRagObjectReader, DynamicGsiPartitionRouter, GsiPartitionRouter, RoutedGsiRecordSink,
        TableRuntime, TableRuntimeConfig,
    },
};
use arc_swap::ArcSwapOption;
use contracts::{slab::SlabPort, table::*};
use gateway_kit::ShutdownSignal;
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const TABLE_NAME_CACHE_CAP: usize = 4096;

/// Routes `:7000` table data, vector, CDC, directory, split, and platform-table DDL calls
/// deterministically across healthy [`MicroStoreShard`]s by [`TableId`] with zero primary fallback.
#[derive(Clone)]
pub struct MicroStoreTableRouter {
    pub(super) router: Arc<MicroStoreRouter>,
    pub(super) config: TableRuntimeConfig,
    pub(super) slab: Arc<dyn SlabPort>,
    pub(super) maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    pub(super) engines: Arc<Mutex<HashMap<u32, Arc<TableRuntime>>>>,
    pub(super) ddl_lock: Arc<Mutex<()>>,
    pub(super) name_index: Arc<ShardedCache<String, TableId>>,
    pub(super) gsi_router: Arc<ArcSwapOption<Arc<dyn GsiPartitionRouter>>>,
    pub(super) auto_rag_reader: Arc<ArcSwapOption<Arc<dyn AutoRagObjectReader>>>,
    pub(super) auto_rag_tokio: Arc<ArcSwapOption<tokio::runtime::Handle>>,
    pub(super) auto_rag_wake: ShutdownSignal,
    pub(super) schema_fences: Arc<[(TableId, u64)]>,
    checking_startup_guards: bool,
    /// The only source of table ids this router installs (#889).
    pub(super) table_ids: Arc<dyn TableIdAuthorityPort>,
    pub(super) schema_authority: Arc<dyn TableSchemaAuthority>,
    pub(super) s3_notifications_hook: Arc<ArcSwapOption<Arc<dyn Fn() + Send + Sync>>>,
    pub(super) s3_notifications_table_id: Arc<AtomicU64>,
}

impl MicroStoreTableRouter {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        config: TableRuntimeConfig,
        slab: Arc<dyn SlabPort>,
        maintenance: Option<Arc<ActiveMaintenanceTracker>>,
    ) -> Self {
        Self {
            router,
            config,
            slab,
            maintenance,
            engines: Arc::new(Mutex::new(HashMap::new())),
            ddl_lock: Arc::new(Mutex::new(())),
            name_index: Arc::new(ShardedCache::new(TABLE_NAME_CACHE_CAP)),
            gsi_router: Arc::new(ArcSwapOption::empty()),
            auto_rag_reader: Arc::new(ArcSwapOption::empty()),
            auto_rag_tokio: Arc::new(ArcSwapOption::empty()),
            auto_rag_wake: ShutdownSignal::new(),
            schema_fences: Arc::from([]),
            checking_startup_guards: false,
            table_ids: Arc::new(EmbeddedTableIdCatalog),
            schema_authority: Arc::new(EmbeddedTableIdCatalog),
            s3_notifications_hook: Arc::new(ArcSwapOption::empty()),
            s3_notifications_table_id: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Attach a callback invoked immediately whenever `_gamja.s3.notifications` is mutated.
    pub fn attach_s3_notifications_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.s3_notifications_hook.store(Some(Arc::new(hook)));
    }

    fn maybe_notify_s3_notifications(&self, table_id: TableId) {
        let Some(hook) = self.s3_notifications_hook.load_full() else {
            return;
        };
        let cached = self.s3_notifications_table_id.load(Ordering::Acquire);
        if cached == table_id.get() {
            hook();
            return;
        }
        if let Some(id) = self
            .name_index
            .get(contracts::table::platform_specs::S3_NOTIFICATIONS_TABLE)
        {
            self.s3_notifications_table_id
                .store(id.get(), Ordering::Release);
            if id == table_id {
                hook();
            }
            return;
        }
        if let Ok(schema) = self.get_table_schema(table_id)
            && schema.name == contracts::table::platform_specs::S3_NOTIFICATIONS_TABLE
        {
            self.s3_notifications_table_id
                .store(table_id.get(), Ordering::Release);
            self.name_index.insert(schema.name, table_id);
            hook();
        }
    }

    /// Check startup guards through the same shard engines before owner activation.
    pub(crate) fn open_after_startup_guards(
        self,
        check: impl FnOnce(Arc<Self>) -> Result<()>,
    ) -> Result<Arc<Self>> {
        let mut preflight = self.clone();
        preflight.checking_startup_guards = true;
        check(Arc::new(preflight))?;
        self.all_shard_engines()?;
        Ok(Arc::new(self))
    }

    /// Attaches a partition-aware [`GsiPartitionRouter`] to all current and future shard
    /// [`TableRuntime`]s for hash-partitioned cross-node GSI projection routing.
    pub fn attach_gsi_router(&self, router: Arc<dyn GsiPartitionRouter>) {
        self.gsi_router.store(Some(Arc::new(router)));
    }

    pub(super) fn resolve_shard_engine(
        &self,
        shard: &MicroStoreShard,
    ) -> Result<Arc<TableRuntime>> {
        let runtime = self.prepare_shard_engine(shard)?;
        if !self.checking_startup_guards {
            runtime.activate_owner_vector_format()?;
        }
        Ok(runtime)
    }

    fn prepare_shard_engine(&self, shard: &MicroStoreShard) -> Result<Arc<TableRuntime>> {
        let mut guard = self.engines.lock();
        if let Some(existing) = guard.get(&shard.shard_id) {
            return Ok(Arc::clone(existing));
        }
        let dyn_gsi_router: Arc<dyn GsiPartitionRouter> = Arc::new(DynamicGsiPartitionRouter::new(
            Arc::clone(&self.gsi_router),
            self.config.partition_id,
            self.config.group_id,
        ));
        let runtime = TableRuntime::prepare(
            shard.engine_composition_store().0,
            Arc::clone(shard.runtime()),
            self.config.clone(),
            Arc::clone(&self.slab),
            move |e| Arc::new(RoutedGsiRecordSink::new(e, dyn_gsi_router)),
            self.maintenance.clone(),
        )?;
        if let Some(reader) = self.auto_rag_reader.load_full() {
            runtime
                .auto_rag()
                .attach_object_reader(Arc::clone(reader.as_ref()));
        }
        if let Some(handle) = self.auto_rag_tokio.load_full() {
            runtime.attach_auto_rag_runtime((*handle).clone());
        }
        guard.insert(shard.shard_id, Arc::clone(&runtime));
        Ok(runtime)
    }

    pub(super) fn shard_for_table(&self, table_id: TableId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(&table_id.0.to_be_bytes())
    }

    pub fn engine_for_table(&self, table_id: TableId) -> Result<Arc<TableRuntime>> {
        let shard = self.shard_for_table(table_id)?;
        self.resolve_shard_engine(&shard)
    }

    /// Replaces the embedded (direct-mode) id catalog with the cluster's controller catalog.
    #[must_use]
    pub fn with_table_id_authority(mut self, table_ids: Arc<dyn TableIdAuthorityPort>) -> Self {
        // Enrolled agents require a controller for user schema lifecycle decisions.
        if !table_ids.owns_local_ddl() {
            self.schema_authority = Arc::new(UnreachableTableIdAuthority);
        }
        self.table_ids = table_ids;
        self
    }

    #[must_use]
    pub fn with_schema_authority(mut self, authority: Arc<dyn TableSchemaAuthority>) -> Self {
        self.schema_authority = authority;
        self
    }

    pub(crate) fn owns_local_ddl(&self) -> bool {
        self.table_ids.owns_local_ddl()
    }

    /// Creates a user table from an id-less `spec`; the id comes from the router's
    /// [`TableIdAuthorityPort`] (#889). Enrolled agents fail closed: user DDL goes to the controller.
    pub fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        spec.validate()?;
        let _ddl = self.ddl_lock.lock();
        let mut schema = spec
            .clone()
            .into_schema(self.table_ids.user_table_id(self)?);
        if schema.incarnation == 0 {
            schema.incarnation = allocate_table_incarnation();
        }
        self.install_table(&schema)?;
        Ok(schema)
    }

    /// Installs `schema` at a fixed id, for fixtures that need a table on a specific shard.
    #[cfg(test)]
    pub(crate) fn create_table_with_id(&self, schema: &TableSchema) -> Result<()> {
        let _ddl = self.ddl_lock.lock();
        self.install_table(schema)
    }

    pub(super) fn install_table(&self, schema: &TableSchema) -> Result<()> {
        self.install_table_with_generation(schema, None)
    }

    pub(super) fn install_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
    ) -> Result<()> {
        schema.validate()?;
        let name = TableName::parse(&schema.name)?;
        match self.lookup_local_schema_by_name(&name) {
            Ok(existing) => {
                if existing.id == schema.id {
                    return Err(Error::Conflict(
                        format!("table id {} already exists", schema.id.get()).into(),
                    ));
                }
                return Err(Error::Conflict(
                    format!("table '{}' already exists", schema.name).into(),
                ));
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        self.install_table_on_shard_with_generation(schema, generation)
    }

    pub(super) fn install_table_on_shard(&self, schema: &TableSchema) -> Result<()> {
        self.install_table_on_shard_with_generation(schema, None)
    }

    fn install_table_on_shard_with_generation(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
    ) -> Result<()> {
        let shard = self.router.pin_key_healthy(&schema.id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        if generation.is_some() {
            eng.engine()
                .create_table_with_generation(schema, generation)?;
        } else {
            eng.create_table(schema)?;
        }
        self.cache_local_name(schema);
        Ok(())
    }

    /// Delete `table_id` on its owning shard.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(table_id)?;
        match eng.get_table_schema(table_id) {
            Ok(schema) => self.delete_table_on_shard(&eng, &schema),
            Err(Error::NotFound) => {
                self.router.unpin_key(&table_id.0.to_be_bytes())?;
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }

    fn delete_table_on_shard(&self, eng: &TableRuntime, schema: &TableSchema) -> Result<()> {
        eng.delete_table(schema.id)?;
        if self.name_index.get(&schema.name) == Some(schema.id) {
            self.name_index.remove(&schema.name);
        }
        self.router.unpin_key(&schema.id.0.to_be_bytes())
    }

    /// Fan out `list_tables` across all healthy [`MicroStoreShard`]s in deterministic `TableId` order.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let mut all = Vec::new();
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            all.extend(eng.list_tables()?);
        }
        all.sort_unstable_by_key(|s| s.id);
        Ok(all)
    }

    pub(in crate::runtime) fn writable_pinned_table_ids(&self) -> Vec<TableId> {
        // A delete revision must see any install already authorized before the delete.
        // The installer holds this lock from authorization through pin and descriptor writes.
        let _ddl = self.ddl_lock.lock();
        self.router.writable_pinned_table_ids()
    }

    pub(in crate::runtime) fn drop_deleted_user_table(&self, id: TableId) -> Result<()> {
        // IDs are never reused. Check under the DDL lock in case a platform table
        // finished installing after reconciliation observed a pin without a descriptor.
        let _ddl = self.ddl_lock.lock();
        if !self.router.is_key_pinned(&id.0.to_be_bytes()) {
            return Ok(());
        }
        let eng = self.engine_for_table(id)?;
        match eng.get_table_schema(id) {
            Ok(schema) if schema.is_platform_managed() => Ok(()),
            Ok(schema) => self.delete_table_on_shard(&eng, &schema),
            Err(Error::NotFound) => self.router.unpin_key(&id.0.to_be_bytes()),
            Err(err) => Err(err),
        }
    }

    pub fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine_for_table(table_id)?.get_table_schema(table_id)
    }

    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if self.uses_local_name_catalog(name.as_str()) {
            return self.lookup_local_schema_by_name(name);
        }
        let live = self.schema_authority.resolve_user_schema_by_name(name)?;
        let local = self.get_table_schema(live.id)?;
        if local.name != name.as_str() || local.incarnation != live.incarnation {
            return Err(Error::NotFound);
        }
        Ok(local)
    }

    fn uses_local_name_catalog(&self, name: &str) -> bool {
        self.table_ids.owns_local_ddl() || is_platform_table_name(name)
    }

    pub(super) fn cache_local_name(&self, schema: &TableSchema) {
        if self.uses_local_name_catalog(&schema.name) {
            self.name_index.insert(schema.name.clone(), schema.id);
        }
    }

    pub(super) fn lookup_local_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if let Some(cached_id) = self.name_index.get(name.as_str()) {
            match self
                .engine_for_table(cached_id)
                .and_then(|eng| eng.get_table_schema(cached_id))
            {
                Ok(schema) if schema.name == name.as_str() => return Ok(schema),
                Ok(_) | Err(Error::NotFound) => {
                    self.name_index.remove(name.as_str());
                }
                Err(err) => return Err(err),
            }
        }
        let mut best: Option<(u64, TableSchema)> = None;
        for shard in self.router.healthy_shards() {
            let eng = self.resolve_shard_engine(&shard)?;
            match eng.get_table_schema_by_name(name) {
                Ok(schema) => {
                    let gen_n = eng
                        .engine()
                        .get_table_generation(schema.id)
                        .ok()
                        .flatten()
                        .map_or(0, |g| g.n);
                    let replace = match &best {
                        None => true,
                        Some((best_gen, best_schema)) => {
                            (gen_n, schema.id.get()) > (*best_gen, best_schema.id.get())
                        }
                    };
                    if replace {
                        best = Some((gen_n, schema));
                    }
                }
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        if let Some((_, schema)) = best {
            self.name_index.insert(schema.name.clone(), schema.id);
            return Ok(schema);
        }
        Err(Error::NotFound)
    }
}

macro_rules! delegate_table_tid {
    ($($method:ident($req:ty) -> $resp:ty);* $(;)?) => {
        $(fn $method(&self, req: &$req) -> Result<$resp> {
            self.engine_for_table(req.table_id)?.$method(req)
        })*
    };
}

impl TablePort for MicroStoreTableRouter {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let resp = self.table_port_for_table(req.table_id)?.put_item(req)?;
        self.maybe_notify_s3_notifications(req.table_id);
        Ok(resp)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.table_port_for_table(req.table_id)?.get_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let resp = self.table_port_for_table(req.table_id)?.update_item(req)?;
        self.maybe_notify_s3_notifications(req.table_id);
        Ok(resp)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let resp = self.table_port_for_table(req.table_id)?.delete_item(req)?;
        self.maybe_notify_s3_notifications(req.table_id);
        Ok(resp)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.table_port_for_table(req.table_id)?.query(req)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_sharded(req)
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.batch_write_sharded(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_write_sharded(req)
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.prepare_transact_sharded(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.commit_transact_sharded(req)
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.abort_transact_sharded(req)
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.table_port_for_table(table_id)?.table_metrics(table_id)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl StreamConsumerPort for MicroStoreTableRouter {
    delegate_table_tid!(
        poll_cdc(PollCdcReq) -> PollCdcResp;

        apply_gsi_batch(ApplyGsiBatchReq) -> ();
    );
}

impl PartitionDirectoryPort for MicroStoreTableRouter {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine_for_table(table_id)?.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        MicroStoreTableRouter::get_table_schema_by_name(self, name)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.engine_for_table(table_id)?.get_directory(table_id)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.engine_for_table(table_id)?
            .route_key(table_id, pk_bytes)
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.engine_for_table(table_id)
            .ok()
            .and_then(|eng| eng.is_platform_managed_table(table_id))
    }
}
