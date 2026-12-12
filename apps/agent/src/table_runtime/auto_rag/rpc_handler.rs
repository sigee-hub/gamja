use super::{PolicyKeyFilter, UpsertPrecondition, catalog_port::AutoRagCatalogPort};
use crate::{runtime::microstore_routing::MicroStoreTableRouter, table_runtime::TableRuntime};
use arc_swap::ArcSwapOption;
use contracts::{
    auto_rag::{
        AutoRagPolicy, AutoRagStatusReply, DLQ_PAGE_SIZE,
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats as WireQueueStats, AutoRagRpcReq,
            AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH,
        },
        validate_free_form_policy_id, validate_policy_id,
    },
    events::CloudEvent,
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableGeneration, TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema,
        TableSpec, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result};
use std::{
    collections::HashMap,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use table::auto_rag::AutoRagTableTarget;
use transport::AutoRagRpcHandler;

struct PolicyMatcherSnapshot {
    authority_ptr: usize,
    policy_epoch: u64,
    /// Enabled policy key matchers keyed by `source_bucket` for `O(1)` event filtering.
    by_bucket: HashMap<String, Vec<PolicyKeyFilter>>,
}

impl PolicyMatcherSnapshot {
    fn from_policies(authority_ptr: usize, policy_epoch: u64, policies: &[AutoRagPolicy]) -> Self {
        let mut by_bucket: HashMap<String, Vec<PolicyKeyFilter>> = HashMap::new();
        for p in policies {
            if p.enabled {
                by_bucket
                    .entry(p.source_bucket.clone())
                    .or_default()
                    .push(PolicyKeyFilter::from_policy(p));
            }
        }
        Self {
            authority_ptr,
            policy_epoch,
            by_bucket,
        }
    }

    #[inline]
    fn matches(&self, bucket: &str, object_key: &str) -> bool {
        self.by_bucket
            .get(bucket)
            .is_some_and(|filters| filters.iter().any(|f| f.matches(object_key)))
    }
}

/// Non-owning [`AutoRagTableTarget`] adapter over [`MicroStoreTableRouter`].
///
/// Uses a [`Weak`] reference so attaching it to the canonical authority shard's
/// `AutoRagRuntime` never forms an `Arc` cycle (`MicroStoreTableRouter -> TableRuntime -> AutoRagRuntime`).
struct WeakRouterTableTarget(Weak<MicroStoreTableRouter>);

impl WeakRouterTableTarget {
    fn router(&self) -> Result<Arc<MicroStoreTableRouter>> {
        self.0
            .upgrade()
            .ok_or_else(|| Error::Conflict("table router is shutting down".into()))
    }
}

macro_rules! delegate_weak_table_port {
    ($($method:ident($req:ty) -> $resp:ty);* $(;)?) => {
        $(fn $method(&self, req: &$req) -> Result<$resp> {
            self.router()?.$method(req)
        })*
    };
}

impl TablePort for WeakRouterTableTarget {
    delegate_weak_table_port!(
        put_item(PutItemReq) -> PutItemResp;
        get_item(GetItemReq) -> GetItemResp;
        update_item(UpdateItemReq) -> UpdateItemResp;
        delete_item(DeleteItemReq) -> DeleteItemResp;
        query(QueryReq) -> QueryResp;
        batch_get(BatchGetReq) -> BatchGetResp;
        batch_write(BatchWriteReq) -> BatchWriteResp;
        transact_write(TransactWriteReq) -> TransactWriteResp;
        prepare_transact_item(PrepareTransactReq) -> PrepareTransactResp;
        commit_transact(CommitTransactReq) -> ();
        abort_transact(AbortTransactReq) -> ();
    );

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.router()?.table_metrics(table_id)
    }
}

impl AutoRagTableTarget for WeakRouterTableTarget {
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.router()?.get_table_schema_by_name(name)
    }

    fn get_table_schema_by_id(&self, table_id: TableId) -> Result<TableSchema> {
        self.router()?.get_table_schema(table_id)
    }
}

impl AutoRagCatalogPort for WeakRouterTableTarget {
    fn get_table_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.router()?.get_table_schema_by_name(name)
    }

    fn get_table_by_id(&self, id: TableId) -> Result<TableSchema> {
        self.router()?.get_table_schema(id)
    }

    fn get_table_generation(&self, id: TableId) -> Result<Option<TableGeneration>> {
        self.router()?.get_table_generation(id)
    }

    fn create_bound_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema> {
        self.router()?
            .create_table_with_generation(spec, generation)
    }

    fn create_hidden_generation_table(
        &self,
        spec: &TableSpec,
        generation: &TableGeneration,
    ) -> Result<TableSchema> {
        self.router()?
            .create_hidden_generation_table(spec, generation)
    }

    fn swap_table_generation(
        &self,
        name: &TableName,
        expected_old_id: TableId,
        new_id: TableId,
        activated_at_ms: u64,
    ) -> Result<TableSchema> {
        self.router()?
            .swap_table_name_binding(name, expected_old_id, new_id, activated_at_ms)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        self.router()?.delete_table(table_id)
    }

    fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        self.router()?.delete_hidden_generation_table(table_id)
    }
}

#[cfg(test)]
type AfterPolicyRead = Box<dyn FnOnce(&AgentAutoRagRpc) -> Result<()> + Send>;

/// Typed `:7000` `AutoRagRpcHandler` anchoring all `AutoRagPolicy` metadata in one canonical
/// replicated authority shard (`MicroStoreTableRouter::metadata_authority_engine`) while routing
/// chunk indexing through `MicroStoreTableRouter` to `policy.target_table`'s owning shard.
///
/// Maintains an epoch-coherent in-memory `source_bucket -> prefix_filter` matcher so
/// non-matching S3 `CloudEvent`s short-circuit in `O(1)` with zero shard scans or eager
/// shard engine spawns.
pub struct AgentAutoRagRpc {
    table_router: Arc<MicroStoreTableRouter>,
    table_target: Arc<dyn AutoRagTableTarget>,
    catalog_port: Arc<dyn AutoRagCatalogPort>,
    matcher: ArcSwapOption<PolicyMatcherSnapshot>,
    matcher_refreshes: AtomicU64,
    short_circuits: AtomicU64,
    on_policy_change: ArcSwapOption<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    after_policy_read: parking_lot::Mutex<Option<AfterPolicyRead>>,
}

impl AgentAutoRagRpc {
    pub fn new(table_router: Arc<MicroStoreTableRouter>) -> Self {
        let weak = Arc::new(WeakRouterTableTarget(Arc::downgrade(&table_router)));
        let table_target: Arc<dyn AutoRagTableTarget> = weak.clone();
        let catalog_port: Arc<dyn AutoRagCatalogPort> = weak;
        Self {
            table_router,
            table_target,
            catalog_port,
            matcher: ArcSwapOption::empty(),
            matcher_refreshes: AtomicU64::new(0),
            short_circuits: AtomicU64::new(0),
            on_policy_change: ArcSwapOption::empty(),
            #[cfg(test)]
            after_policy_read: parking_lot::Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(super) fn set_after_policy_read_hook(&self, hook: AfterPolicyRead) {
        *self.after_policy_read.lock() = Some(hook);
    }

    /// Attach a callback fired whenever an Auto-RAG policy is upserted or deleted.
    pub fn attach_policy_change_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.on_policy_change.store(Some(Arc::new(hook)));
    }

    /// Number of times the in-memory bucket-prefix matcher was refreshed from the authority shard.
    pub fn matcher_refresh_count(&self) -> u64 {
        self.matcher_refreshes.load(Ordering::Relaxed)
    }

    /// Number of S3 `CloudEvent`s short-circuited in `O(1)` without shard scans or queueing.
    pub fn event_short_circuit_count(&self) -> u64 {
        self.short_circuits.load(Ordering::Relaxed)
    }

    /// Resolves the single canonical replicated shard owning all Auto-RAG policy/stats/idx/DLQ
    /// metadata and ensures cross-shard `MicroStoreTableRouter` chunk routing is attached.
    pub(crate) fn authority_engine(&self) -> Result<Arc<TableRuntime>> {
        let rt = self.table_router.metadata_authority_engine()?;
        if !rt.auto_rag().has_table_target() {
            rt.auto_rag()
                .attach_table_target(Arc::clone(&self.table_target));
        }
        if !rt.auto_rag().has_catalog_port() {
            rt.auto_rag()
                .attach_catalog_port(Arc::clone(&self.catalog_port));
        }
        Ok(rt)
    }

    fn validate_policy_target(&self, policy: &AutoRagPolicy) -> Result<()> {
        let name = TableName::parse(&policy.target_table)?;
        self.table_target.get_table_schema_by_name(&name)?;
        Ok(())
    }

    fn refresh_matcher(&self, authority: &Arc<TableRuntime>) -> Result<Arc<PolicyMatcherSnapshot>> {
        let epoch = authority.auto_rag().policy_epoch();
        let policies = authority.auto_rag().list_policies_masked()?;
        let snap = Arc::new(PolicyMatcherSnapshot::from_policies(
            Arc::as_ptr(authority) as usize,
            epoch,
            &policies,
        ));
        self.matcher.store(Some(Arc::clone(&snap)));
        self.matcher_refreshes.fetch_add(1, Ordering::Relaxed);
        Ok(snap)
    }

    fn load_or_refresh_matcher(
        &self,
        authority: &Arc<TableRuntime>,
    ) -> Result<Arc<PolicyMatcherSnapshot>> {
        let authority_ptr = Arc::as_ptr(authority) as usize;
        let epoch = authority.auto_rag().policy_epoch();
        if let Some(cached) = self.matcher.load_full()
            && cached.authority_ptr == authority_ptr
            && cached.policy_epoch == epoch
        {
            return Ok(cached);
        }
        self.refresh_matcher(authority)
    }

    fn notify_policy_change(&self) {
        if let Some(hook) = self.on_policy_change.load_full() {
            hook();
        }
    }

    /// Return a snapshot of enabled Auto-RAG key filters grouped by `source_bucket`.
    pub fn enabled_policy_filters(&self) -> Result<HashMap<String, Vec<PolicyKeyFilter>>> {
        let authority = self.authority_engine()?;
        let matcher = self.load_or_refresh_matcher(&authority)?;
        Ok(matcher.by_bucket.clone())
    }

    /// Process a durable outbox event using the Auto-RAG authority's normal processing path.
    pub fn process_outbox_event(&self, event: CloudEvent) -> Result<()> {
        self.authority_engine()?
            .auto_rag()
            .process_outbox_event(event)
    }

    fn enqueue_event(&self, event: CloudEvent) -> Result<bool> {
        let authority = self.authority_engine()?;
        let matcher = self.load_or_refresh_matcher(&authority)?;
        if matcher.by_bucket.is_empty() {
            self.short_circuits.fetch_add(1, Ordering::Relaxed);
            return Ok(true);
        }
        let Some((bucket, object_key)) = extract_event_bucket_key(&event) else {
            return Err(Error::InvalidArgument(
                "CloudEvent missing bucket or object_key".into(),
            ));
        };
        if !matcher.matches(bucket, object_key) {
            self.short_circuits.fetch_add(1, Ordering::Relaxed);
            return Ok(true);
        }
        if authority.auto_rag().enqueue_cloud_event(event, None)? {
            self.table_router.wake_auto_rag();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn handle_event(&self, event: CloudEvent) -> Result<()> {
        let _ = self.enqueue_event(event)?;
        Ok(())
    }
}

fn extract_event_bucket_key(event: &CloudEvent) -> Option<(&str, &str)> {
    let subject_parts = event.subject.split_once('/');
    let bucket = event
        .data
        .get("bucket")
        .and_then(|v| v.as_str())
        .or_else(|| subject_parts.map(|(b, _)| b))?;
    let object_key = event
        .data
        .get("key")
        .or_else(|| event.data.get("object_key"))
        .and_then(|v| v.as_str())
        .or_else(|| subject_parts.map(|(_, k)| k))?;
    Some((bucket, object_key))
}

/// Reserve room for the batch envelope and the sealed RPC frame.
const STATUS_BATCH_PAYLOAD_BYTES: usize = MAX_EXT_RPC_WIRE_BYTES - 128;

fn read_status_batch(
    policy_ids: &[String],
    payload_budget: usize,
    read: impl Fn(&str) -> Result<AutoRagStatusReply>,
) -> Result<AutoRagRpcResp> {
    if policy_ids.is_empty() || policy_ids.len() > MAX_AUTORAG_STATUS_BATCH {
        return Err(Error::InvalidArgument(
            "invalid Auto-RAG status batch size".into(),
        ));
    }
    for id in policy_ids {
        validate_policy_id(id)?;
    }

    let mut statuses = Vec::with_capacity(policy_ids.len());
    let mut reply_bytes = 0;
    for id in policy_ids {
        let status = match read(id) {
            Ok(status) => Some(Box::new(status)),
            Err(Error::NotFound) => None,
            Err(err) => return Err(err),
        };
        let item_bytes = serde_json::to_vec(&status).map_err(Error::backend)?.len() + 1;
        if reply_bytes + item_bytes > payload_budget {
            if statuses.is_empty() {
                // Preserve the existing point reply's full frame budget.
                return Ok(AutoRagRpcResp::Status(status));
            }
            break;
        }
        reply_bytes += item_bytes;
        statuses.push(status);
    }
    Ok(AutoRagRpcResp::Statuses(statuses))
}

impl AutoRagRpcHandler for AgentAutoRagRpc {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::ListPolicies => {
                let authority = self.authority_engine()?;
                let mut policies = authority.auto_rag().list_policies_masked()?;
                policies.sort_unstable_by(|a, b| a.policy_id.cmp(&b.policy_id));
                Ok(AutoRagRpcResp::Policies(policies))
            }
            AutoRagRpcReq::GetStatus { policy_id } => {
                validate_policy_id(&policy_id)?;
                let authority = self.authority_engine()?;
                match authority.auto_rag().status(&policy_id) {
                    Ok(status) => Ok(AutoRagRpcResp::Status(Some(Box::new(status)))),
                    Err(Error::NotFound) => Ok(AutoRagRpcResp::Status(None)),
                    Err(err) => Err(err),
                }
            }
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                let authority = self.authority_engine()?;
                read_status_batch(&policy_ids, STATUS_BATCH_PAYLOAD_BYTES, |id| {
                    authority.auto_rag().status(id)
                })
            }
            AutoRagRpcReq::ListAllDlq { limit, after } => {
                let authority = self.authority_engine()?;
                let page = authority.auto_rag().list_dlq(
                    None,
                    limit.unwrap_or(DLQ_PAGE_SIZE),
                    after.as_deref(),
                )?;
                Ok(AutoRagRpcResp::Dlq(page))
            }
            AutoRagRpcReq::ListPolicyDlq {
                policy_id,
                limit,
                after,
            } => {
                validate_policy_id(&policy_id)?;
                let authority = self.authority_engine()?;
                let reply = authority.auto_rag().list_policy_dlq(
                    &policy_id,
                    limit.unwrap_or(DLQ_PAGE_SIZE),
                    after.as_deref(),
                )?;
                Ok(AutoRagRpcResp::PolicyDlq(reply))
            }
            AutoRagRpcReq::QueueStats => {
                let authority = self.authority_engine()?;
                let s = authority.auto_rag().queue_stats();
                Ok(AutoRagRpcResp::QueueStats(WireQueueStats {
                    enqueued_total: s.enqueued_total,
                    dropped_full_total: s.dropped_full_total,
                    processed_events_total: s.processed_events_total,
                    failed_events_total: s.failed_events_total,
                    queue_len: s.queue_len,
                }))
            }
            AutoRagRpcReq::UpsertPolicy(policy) => {
                validate_free_form_policy_id(&policy.policy_id)?;
                let authority = self.authority_engine()?;
                let precondition = if self.table_router.owns_local_ddl() {
                    UpsertPrecondition::Any
                } else {
                    let is_existing = authority
                        .auto_rag()
                        .get_policy(&policy.policy_id)?
                        .is_some();
                    if !policy.enabled && is_existing {
                        UpsertPrecondition::MustExist
                    } else {
                        self.validate_policy_target(&policy)?;
                        UpsertPrecondition::Any
                    }
                };
                #[cfg(test)]
                {
                    let hook = self.after_policy_read.lock().take();
                    if let Some(hook) = hook {
                        hook(self)?;
                    }
                }
                authority.auto_rag().upsert_policy(&policy, precondition)?;
                self.refresh_matcher(&authority)?;
                self.notify_policy_change();
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::EnsureTableAndUpsertPolicy { table_id, policy } => {
                if !self.table_router.owns_local_ddl() {
                    return Err(Error::Conflict(
                        "Auto-RAG target must be created with CreateTable on enrolled agents"
                            .into(),
                    ));
                }
                validate_free_form_policy_id(&policy.policy_id)?;
                let authority = self.authority_engine()?;
                let target_rt = self.table_router.engine_for_table(table_id)?;
                target_rt.ensure_auto_rag_table(table_id, &policy)?;
                self.validate_policy_target(&policy)?;
                authority
                    .auto_rag()
                    .upsert_policy(&policy, UpsertPrecondition::Any)?;
                self.refresh_matcher(&authority)?;
                self.notify_policy_change();
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::DeletePolicy { policy_id } => {
                validate_free_form_policy_id(&policy_id)?;
                let authority = self.authority_engine()?;
                if authority.auto_rag().get_policy(&policy_id)?.is_none() {
                    return Err(Error::NotFound);
                }
                authority.auto_rag().delete_policy(&policy_id)?;
                self.refresh_matcher(&authority)?;
                self.notify_policy_change();
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::EnqueueEvent {
                event,
                dataset_hint_id: _,
            } => {
                self.handle_event(event)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id,
                entry_id,
                limit,
            } => {
                if let Some(pid) = policy_id.as_deref() {
                    validate_policy_id(pid)?;
                }
                if let Some(eid) = entry_id.as_deref() {
                    validate_policy_id(eid)?;
                }
                let authority = self.authority_engine()?;
                let part = match policy_id.as_deref() {
                    Some(pid) => {
                        authority
                            .auto_rag()
                            .replay_dlq_entry(pid, entry_id.as_deref(), limit)?
                    }
                    None => authority.auto_rag().replay_dlq(None, limit)?,
                };
                Ok(AutoRagRpcResp::ReplayReport(AutoRagDlqReplayReport {
                    attempted: part.attempted,
                    recovered: part.recovered,
                    still_failing: part.still_failing,
                    replayed_ids: Vec::new(),
                }))
            }
            AutoRagRpcReq::DrainNow => {
                let authority = self.authority_engine()?;
                let drained = authority.auto_rag().drain_pending()?;
                Ok(AutoRagRpcResp::Drained(drained))
            }
            AutoRagRpcReq::PutBucketAutoIndex(req) => {
                let authority = self.authority_engine()?;
                let status = authority.auto_rag().put_bucket_auto_index(&req)?;
                self.refresh_matcher(&authority)?;
                self.table_router.wake_auto_rag();
                Ok(AutoRagRpcResp::BucketAutoIndexStatus(Box::new(status)))
            }
            AutoRagRpcReq::GetBucketAutoIndex { bucket } => {
                let authority = self.authority_engine()?;
                let status = authority.auto_rag().get_bucket_auto_index(&bucket)?;
                Ok(AutoRagRpcResp::BucketAutoIndexStatus(Box::new(status)))
            }
            AutoRagRpcReq::ReconcileBucketAutoIndex { bucket } => {
                let authority = self.authority_engine()?;
                let report = authority.auto_rag().reconcile_bucket_auto_index(&bucket)?;
                Ok(AutoRagRpcResp::ReconcileBucketAutoIndex(report))
            }
            AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => {
                let authority = self.authority_engine()?;
                authority.auto_rag().delete_bucket_auto_index(&bucket)?;
                self.refresh_matcher(&authority)?;
                Ok(AutoRagRpcResp::Unit)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::CreateAutoRagPolicyReq;

    #[test]
    fn autorag_status_batch_respects_count_and_reply_budget() -> Result<()> {
        let too_many = vec!["rag-1".to_owned(); MAX_AUTORAG_STATUS_BATCH + 1];
        assert!(matches!(
            read_status_batch(&too_many, STATUS_BATCH_PAYLOAD_BYTES, |_| {
                panic!("invalid request must read no policies")
            }),
            Err(Error::InvalidArgument(_))
        ));

        let req: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"rag-1","source_bucket":"docs","target_table":"chunks"}"#,
        )
        .unwrap();
        let status = AutoRagStatusReply {
            policy: req.into_policy(1)?,
            stats: Default::default(),
            dlq_entries: Vec::new(),
            dlq_next_cursor: None,
        };
        let ids = ["gone".to_owned(), status.policy.policy_id.clone()];
        let read = |id: &str| {
            if id == status.policy.policy_id {
                Ok(status.clone())
            } else {
                Err(Error::NotFound)
            }
        };

        let budget = serde_json::to_vec(&Some(&status)).unwrap().len();
        assert_eq!(
            read_status_batch(&ids, budget, read)?,
            AutoRagRpcResp::Statuses(vec![None]),
        );
        assert_eq!(
            read_status_batch(&ids[1..], budget, read)?,
            AutoRagRpcResp::Status(Some(Box::new(status))),
        );
        Ok(())
    }
}
