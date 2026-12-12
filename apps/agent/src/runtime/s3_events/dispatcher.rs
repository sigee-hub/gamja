//! Per-shard durable S3 object-event outbox dispatcher runtime.
//!
//! Each healthy Primary [`pool::MicroStoreShard`] runs one supervised worker thread scanning
//! `\x82s3evt/<seq:020>` in strict ascending sequence order (preserving per-bucket event order),
//! dispatching to `function-trigger` and `auto-rag` subscribers independently, committing durable
//! cursor updates and bounded pruning deletes through [`contracts::storage::KvDurabilityPort`].

use super::{
    BucketSubscriberConfig, FunctionEventInvoker, FunctionInvocation, HttpFunctionEventInvoker,
    RejectReason, S3EventDispatcherMetrics, S3EventSubscriberRegistry,
};
use crate::table_runtime::AgentAutoRagRpc;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    s3_events::{
        EventRequestContext, FunctionS3EventInput, S3_EVENT_DISPATCH_BATCH_MAX,
        S3_EVENT_KEY_PREFIX, S3_EVENT_RETENTION_MS, S3_EVENT_SUBSCRIBER_AUTO_RAG,
        S3_EVENT_SUBSCRIBER_CONTROLLER, S3_EVENT_SUBSCRIBER_FUNCTION, S3_EVENT_SUBSCRIBERS,
        S3EventOwner, S3ObjectEvent, build_function_s3_event_record_json_from,
        decode_s3_event_cursor_value, decode_s3_event_key, decode_s3_object_event,
        encode_s3_event_cursor_key, encode_s3_event_cursor_value, encode_s3_event_key,
        function_rule_matches,
    },
    storage::KvBatchOp,
};
use gateway_kit::{SupervisedWorker, TaskSupervisor};
use model::{
    DatasetId, Error, Result,
    time::{Clock, SystemClock},
};
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use volume::Snapshot;

const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(20);
const REGISTRY_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Per-tick progress summary returned by [`S3EventDispatcherRuntime::dispatch_shard_once`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShardDispatchReport {
    pub dispatched_function: usize,
    pub dispatched_auto_rag: usize,
    pub expired_function: usize,
    pub expired_auto_rag: usize,
    pub pruned: usize,
    /// `true` when at least one subscriber hit its batch cap or more prunable keys remain.
    pub more_work: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeliveryOutcome {
    Delivered,
    Skipped,
    Rejected(RejectReason),
}

#[derive(Default)]
struct SubscriberAdvance {
    new_cursor: u64,
    dispatched: usize,
    expired: usize,
    hit_batch_cap: bool,
    rejections: Vec<(RejectReason, String, u64)>,
}

/// Node-wide coordinator owning the per-shard S3 object-event outbox dispatchers and metrics.
pub struct S3EventDispatcherRuntime {
    router: Arc<MicroStoreRouter>,
    registry: Arc<S3EventSubscriberRegistry>,
    auto_rag_rpc: Arc<AgentAutoRagRpc>,
    function_invoker: ArcSwapOption<Arc<dyn FunctionEventInvoker>>,
    http_invoker: Option<Arc<HttpFunctionEventInvoker>>,
    controller: Option<transport::ControllerClient>,
    metrics: Arc<S3EventDispatcherMetrics>,
    clock: ArcSwap<Arc<dyn Clock>>,
    shard_locks: Mutex<Vec<Arc<Mutex<()>>>>,
}

impl S3EventDispatcherRuntime {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        registry: Arc<S3EventSubscriberRegistry>,
        auto_rag_rpc: Arc<AgentAutoRagRpc>,
        http_invoker: Option<Arc<HttpFunctionEventInvoker>>,
        controller: Option<transport::ControllerClient>,
    ) -> Self {
        let function_invoker = ArcSwapOption::empty();
        if let Some(ref inv) = http_invoker {
            let dyn_inv: Arc<dyn FunctionEventInvoker> = inv.clone();
            function_invoker.store(Some(Arc::new(dyn_inv)));
        }
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let shard_locks = Mutex::new(Vec::new());
        Self {
            router,
            registry,
            auto_rag_rpc,
            function_invoker,
            http_invoker,
            controller,
            metrics: Arc::new(S3EventDispatcherMetrics::default()),
            clock: ArcSwap::from_pointee(clock),
            shard_locks,
        }
    }

    /// Replace the wall clock used for 24-hour retention expiration checks (deterministic tests).
    pub fn set_clock(&self, clock: Arc<dyn Clock>) {
        self.clock.store(Arc::new(clock));
    }

    /// Attach the running agent's Tokio runtime handle to the HTTP invoker.
    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        if let Some(ref inv) = self.http_invoker {
            inv.attach_tokio_handle(handle);
        }
    }

    /// Override the active [`FunctionEventInvoker`] (used by tests to inject deterministic stubs).
    pub fn set_function_invoker(&self, invoker: Option<Arc<dyn FunctionEventInvoker>>) {
        self.function_invoker.store(invoker.map(Arc::new));
    }

    pub fn registry(&self) -> &Arc<S3EventSubscriberRegistry> {
        &self.registry
    }

    pub fn metrics(&self) -> &Arc<S3EventDispatcherMetrics> {
        &self.metrics
    }

    /// Spawn one supervised dispatcher worker per [`MicroStoreShard`] plus a periodic subscriber
    /// registry refresh worker.
    pub fn spawn_workers(self: &Arc<Self>, workers: &TaskSupervisor) -> Result<()> {
        let reg_ref = Arc::clone(&self.registry);
        let router_ref = Arc::clone(&self.router);
        workers.spawn_periodic("gamja-s3-evt-reg", REGISTRY_REFRESH_INTERVAL, move || {
            if !router_ref.primary_shard().owner.runtime().is_follower() {
                let _ = reg_ref.refresh();
            }
            Ok(())
        })?;

        self.spawn_shard_workers(workers, 0..self.router.shards().len())
    }

    pub(crate) fn spawn_shard_workers(
        self: &Arc<Self>,
        supervisor: &TaskSupervisor,
        indices: std::ops::Range<usize>,
    ) -> Result<()> {
        let workers = indices
            .map(|index| self.shard_worker(index))
            .collect::<Result<Vec<_>>>()?;
        for worker in workers {
            supervisor.register(worker);
        }
        Ok(())
    }

    fn shard_worker(self: &Arc<Self>, shard_idx: usize) -> Result<SupervisedWorker> {
        let rt = Arc::clone(self);
        SupervisedWorker::spawn(format!("gamja-s3-evt-{shard_idx}"), move |signal| {
            while !signal.is_stopped() {
                match rt.dispatch_shard_once(shard_idx) {
                    Ok(report) if report.more_work => continue,
                    Ok(_) => {}
                    Err(err) => model::log::warn(
                        "gamja-agent",
                        "s3 object-event shard dispatcher tick failed",
                        &[
                            model::log::Field::usize("shard", shard_idx),
                            model::log::Field::display("error", &err),
                        ],
                    ),
                }
                let _ = signal.wait_timeout(IDLE_POLL_INTERVAL);
            }
            Ok(())
        })
    }

    /// Drain all currently ready events across every healthy Primary shard until idle (tests).
    pub fn drain_all_shards_once(&self) -> Result<ShardDispatchReport> {
        let mut total = ShardDispatchReport::default();
        let shard_count = self.router.shards().len();
        for shard_idx in 0..shard_count {
            loop {
                let part = self.dispatch_shard_once(shard_idx)?;
                total.dispatched_function += part.dispatched_function;
                total.dispatched_auto_rag += part.dispatched_auto_rag;
                total.expired_function += part.expired_function;
                total.expired_auto_rag += part.expired_auto_rag;
                total.pruned += part.pruned;
                if !part.more_work {
                    break;
                }
            }
        }
        Ok(total)
    }

    /// Execute one bounded dispatch + cursor-commit + prune pass on `shard_idx`.
    pub fn dispatch_shard_once(&self, shard_idx: usize) -> Result<ShardDispatchReport> {
        let shards = self.router.shards();
        let Some(shard) = shards.get(shard_idx) else {
            return Ok(ShardDispatchReport::default());
        };
        let lock = {
            let mut locks = self.shard_locks.lock();
            if locks.len() <= shard_idx {
                locks.resize_with(shard_idx + 1, || Arc::new(Mutex::new(())));
            }
            Arc::clone(&locks[shard_idx])
        };
        let _shard_guard = lock.lock();
        if shard.is_fenced() || shard.is_draining() || shard.runtime().is_follower() {
            return Ok(ShardDispatchReport::default());
        }

        shard.runtime().require_healthy()?;
        // CRITICAL: sample `safe_upper_bound()` BEFORE `snapshot()` so no in-flight commit with
        // `seq < safe_upper` can become visible after a cursor advances past it.
        let safe_upper = shard.s3_event_sequencer().safe_upper_bound();
        let cursors = {
            let snap = shard.read_snapshot().snapshot()?;
            if !snap.may_contain_prefix(S3_EVENT_KEY_PREFIX) {
                return Ok(ShardDispatchReport::default());
            }
            S3_EVENT_SUBSCRIBERS
                .iter()
                .map(|subscriber| {
                    read_cursor(&snap, subscriber).map(|cursor| (*subscriber, cursor))
                })
                .collect::<Result<Vec<_>>>()?
        };

        let now_ms = self.clock.load().now_ms();
        let mut advances = Vec::with_capacity(cursors.len());
        let mut updates = Vec::with_capacity(cursors.len());
        for (subscriber, cursor) in cursors {
            // Subscriber I/O can outlive a Store generation. Keep only the bounded event batch
            // so the old CoW root can be reclaimed while the subscriber is processing it.
            let entries = {
                let snap = shard.read_snapshot().snapshot()?;
                let after = (cursor > 0).then(|| encode_s3_event_key(cursor));
                scan_s3_events_bounded(&snap, after.as_deref(), S3_EVENT_DISPATCH_BATCH_MAX)?
            };
            let advance =
                self.advance_subscriber(&entries, cursor, safe_upper, now_ms, subscriber)?;
            if advance.new_cursor > cursor {
                updates.push((subscriber, advance.new_cursor));
            }
            advances.push(advance);
        }
        let min_cursor = advances
            .iter()
            .map(|advance| advance.new_cursor)
            .min()
            .unwrap_or(0);
        let (prune_keys, more_to_prune) = {
            let snap = shard.read_snapshot().snapshot()?;
            collect_prunable_keys(&snap, min_cursor)?
        };
        commit_cursors_and_prunes(shard, &updates, &prune_keys)?;
        let fn_adv = &advances[0];
        let rag_adv = &advances[1];

        for (reason, bucket, seq) in &fn_adv.rejections {
            self.metrics.reject_function(*reason);
            model::log::warn(
                "gamja-agent",
                "S3 object event rejected by the Function subscriber",
                &[
                    model::log::Field::str("bucket", bucket),
                    model::log::Field::u64("seq", *seq),
                    model::log::Field::str("reason", reason.as_str()),
                ],
            );
        }
        if fn_adv.dispatched > 0 {
            self.metrics
                .dispatched_function
                .fetch_add(fn_adv.dispatched as u64, Ordering::Relaxed);
        }
        if rag_adv.dispatched > 0 {
            self.metrics
                .dispatched_auto_rag
                .fetch_add(rag_adv.dispatched as u64, Ordering::Relaxed);
        }
        if fn_adv.expired > 0 {
            self.metrics
                .expired_function
                .fetch_add(fn_adv.expired as u64, Ordering::Relaxed);
        }
        if rag_adv.expired > 0 {
            self.metrics
                .expired_auto_rag
                .fetch_add(rag_adv.expired as u64, Ordering::Relaxed);
        }
        if !prune_keys.is_empty() {
            self.metrics
                .pruned_events
                .fetch_add(prune_keys.len() as u64, Ordering::Relaxed);
        }

        Ok(ShardDispatchReport {
            dispatched_function: fn_adv.dispatched,
            dispatched_auto_rag: rag_adv.dispatched,
            expired_function: fn_adv.expired,
            expired_auto_rag: rag_adv.expired,
            pruned: prune_keys.len(),
            more_work: advances.iter().any(|adv| adv.hit_batch_cap) || more_to_prune,
        })
    }

    fn advance_subscriber(
        &self,
        entries: &[(Vec<u8>, Vec<u8>)],
        cursor: u64,
        safe_upper: u64,
        now_ms: u64,
        subscriber: &str,
    ) -> Result<SubscriberAdvance> {
        let hit_batch_cap = entries.len() >= S3_EVENT_DISPATCH_BATCH_MAX;
        let mut adv = SubscriberAdvance {
            new_cursor: cursor,
            dispatched: 0,
            expired: 0,
            hit_batch_cap: false,
            rejections: Vec::new(),
        };
        let mut processed_all = true;

        for (key, value) in entries {
            let seq = decode_s3_event_key(key)
                .ok_or_else(|| Error::corruption("invalid S3 object-event outbox key"))?;
            if seq >= safe_upper {
                processed_all = false;
                break;
            }
            let event = decode_s3_object_event(value.as_slice())?;
            if event.seq != seq {
                return Err(Error::corruption(
                    "S3 outbox record sequence differs from its key",
                ));
            }
            if now_ms.saturating_sub(event.at_ms) >= S3_EVENT_RETENTION_MS {
                adv.expired += 1;
                adv.new_cursor = seq;
                continue;
            }
            let delivered = self.deliver(subscriber, seq, &event);
            match delivered {
                Ok(DeliveryOutcome::Delivered) => {
                    adv.dispatched += 1;
                    adv.new_cursor = seq;
                }
                Ok(DeliveryOutcome::Skipped) => {
                    adv.new_cursor = seq;
                }
                Ok(DeliveryOutcome::Rejected(reason)) => {
                    adv.rejections.push((reason, event.bucket, seq));
                    adv.new_cursor = seq;
                }
                Err(err) => {
                    match subscriber {
                        S3_EVENT_SUBSCRIBER_FUNCTION => {
                            self.metrics.failed_function.fetch_add(1, Ordering::Relaxed);
                        }
                        S3_EVENT_SUBSCRIBER_AUTO_RAG => {
                            self.metrics.failed_auto_rag.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                    model::log::warn(
                        "gamja-agent",
                        "s3 object-event subscriber delivery failed; holding cursor for retry",
                        &[
                            model::log::Field::str("subscriber", subscriber),
                            model::log::Field::u64("seq", seq),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    processed_all = false;
                    break;
                }
            }
        }
        adv.hit_batch_cap = hit_batch_cap && processed_all;
        Ok(adv)
    }

    fn deliver(
        &self,
        subscriber: &str,
        seq: u64,
        event: &S3ObjectEvent,
    ) -> Result<DeliveryOutcome> {
        let Some(_lease) = self
            .registry
            .lease_live_bucket(&event.bucket, event.dataset)?
        else {
            return Ok(DeliveryOutcome::Skipped);
        };
        match subscriber {
            S3_EVENT_SUBSCRIBER_FUNCTION => self.deliver_function_event(seq, event),
            S3_EVENT_SUBSCRIBER_AUTO_RAG => self.deliver_auto_rag_event(event),
            S3_EVENT_SUBSCRIBER_CONTROLLER => {
                let Some(controller) = &self.controller else {
                    return Ok(DeliveryOutcome::Skipped);
                };
                controller.ingest_outbox_event(&event.to_cloud_event()?)?;
                Ok(DeliveryOutcome::Delivered)
            }
            _ => Err(Error::corruption("unknown S3 outbox subscriber")),
        }
    }

    fn deliver_function_event(&self, seq: u64, event: &S3ObjectEvent) -> Result<DeliveryOutcome> {
        let Some(cfg) = self.lookup_bucket_config(event)? else {
            return Ok(DeliveryOutcome::Skipped);
        };
        if cfg.function_rules.is_empty() {
            return Ok(DeliveryOutcome::Skipped);
        }
        let event_name = event.event.as_s3_event_name();
        let matching: Vec<_> = cfg
            .function_rules
            .iter()
            .filter(|rule| function_rule_matches(rule, event_name, &event.key))
            .collect();
        if matching.is_empty() {
            return Ok(DeliveryOutcome::Skipped);
        }
        let S3EventOwner::Verified {
            namespace,
            bucket_generation,
        } = &event.owner
        else {
            return Ok(DeliveryOutcome::Rejected(RejectReason::OwnerUnverified));
        };
        if bucket_generation.rsplit_once(':').map(|(live, _)| live) != Some(cfg.live_id.as_str()) {
            return Ok(DeliveryOutcome::Rejected(RejectReason::OwnerUnverified));
        }
        let active_rules: Vec<_> = matching
            .into_iter()
            .filter(|rule| rule.bucket_generation.as_deref() == Some(bucket_generation.as_str()))
            .collect();
        if active_rules.is_empty() {
            return Ok(DeliveryOutcome::Skipped);
        }
        let invoker = self.function_invoker.load_full().ok_or_else(|| {
            Error::Conflict("s3_function_endpoint is not configured on this agent".into())
        })?;
        let ctx = EventRequestContext::generated(
            event.principal.clone(),
            String::new(),
            seq,
            event.at_ms,
        );
        let size = event
            .event
            .is_created()
            .then(|| i64::try_from(event.size).unwrap_or(i64::MAX));

        for rule in active_rules {
            let payload_json = build_function_s3_event_record_json_from(&FunctionS3EventInput {
                region: "us-east-1",
                bucket: &cfg.bucket_name,
                key: &event.key,
                event_name,
                config_id: rule.id.as_deref().unwrap_or(""),
                size,
                e_tag: event.etag.as_deref(),
                version_id: event.version_id.as_deref(),
                owner_principal_id: namespace,
                ctx: &ctx,
                at_ms: event.at_ms,
                seq,
            });
            invoker.invoke(FunctionInvocation {
                function_arn: rule.function_arn.clone(),
                bucket: event.bucket.clone(),
                source_account: Some(namespace.clone()),
                payload_json,
            })?;
        }
        Ok(DeliveryOutcome::Delivered)
    }

    fn deliver_auto_rag_event(&self, event: &S3ObjectEvent) -> Result<DeliveryOutcome> {
        let Some(cfg) = self.lookup_bucket_config(event)? else {
            return Ok(DeliveryOutcome::Skipped);
        };
        if !cfg.matches_auto_rag_key(&event.key) {
            return Ok(DeliveryOutcome::Skipped);
        }
        self.auto_rag_rpc
            .process_outbox_event(event.to_cloud_event()?)?;
        Ok(DeliveryOutcome::Delivered)
    }

    fn lookup_bucket_config(
        &self,
        event: &S3ObjectEvent,
    ) -> Result<Option<BucketSubscriberConfig>> {
        if let Ok(Some(config)) = self.registry.bucket_config(&event.bucket)
            && config.dataset == event.dataset
        {
            return Ok(Some(config));
        }
        self.registry.refresh()?;
        Ok(self
            .registry
            .bucket_config(&event.bucket)?
            .filter(|cfg| cfg.dataset == event.dataset))
    }
}

fn read_cursor(snap: &Snapshot, subscriber: &str) -> Result<u64> {
    let key = encode_s3_event_cursor_key(subscriber);
    match snap.get(&key)? {
        Some(value) => decode_s3_event_cursor_value(&value),
        None => Ok(0),
    }
}

fn scan_s3_events_bounded(
    snap: &Snapshot,
    after: Option<&[u8]>,
    max_entries: usize,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut entries = Vec::with_capacity(max_entries.min(volume::tree::MAX_SCAN));
    let mut cursor: Option<Vec<u8>> = after.map(|k| k.to_vec());
    while entries.len() < max_entries {
        let remaining = max_entries - entries.len();
        let page_limit = remaining.min(volume::tree::MAX_SCAN);
        let page = snap.scan_prefix(S3_EVENT_KEY_PREFIX, cursor.as_deref(), page_limit)?;
        let count = page.entries.len();
        if count == 0 {
            break;
        }
        cursor = page.entries.last().map(|(k, _)| k.clone());
        entries.extend(page.entries.iter().cloned());
        if count < page_limit {
            break;
        }
    }
    Ok(entries)
}

fn collect_prunable_keys(snap: &Snapshot, min_cursor: u64) -> Result<(Vec<Vec<u8>>, bool)> {
    if min_cursor == 0 {
        return Ok((Vec::new(), false));
    }
    let entries = scan_s3_events_bounded(snap, None, S3_EVENT_DISPATCH_BATCH_MAX)?;
    let mut keys = Vec::new();
    for (key, _) in &entries {
        let seq = decode_s3_event_key(key)
            .ok_or_else(|| Error::corruption("invalid S3 object-event outbox key"))?;
        if seq <= min_cursor {
            keys.push(key.clone());
        } else {
            break;
        }
    }
    let more = keys.len() >= S3_EVENT_DISPATCH_BATCH_MAX;
    Ok((keys, more))
}

fn commit_cursors_and_prunes(
    shard: &MicroStoreShard,
    cursors: &[(&str, u64)],
    prune_keys: &[Vec<u8>],
) -> Result<()> {
    let cursor_rows: Vec<_> = cursors
        .iter()
        .map(|(subscriber, seq)| {
            (
                encode_s3_event_cursor_key(subscriber),
                encode_s3_event_cursor_value(*seq),
            )
        })
        .collect();
    let mut ops = Vec::with_capacity(prune_keys.len() + cursor_rows.len());
    for (key, value) in &cursor_rows {
        ops.push(KvBatchOp::Put(key, value));
    }
    for key in prune_keys {
        ops.push(KvBatchOp::Delete(key));
    }
    if ops.is_empty() {
        return Ok(());
    }
    let cap_hint = ops.len().saturating_mul(48);
    shard
        .kv_durability()
        .commit_replicated_batch(DatasetId::SYSTEM.0, &ops, cap_hint)
}
