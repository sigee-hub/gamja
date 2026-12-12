//! Bounded local Pub/Sub broker with OOM-proof per-subscriber queues and
//! demand-driven cross-pod `_gamja.kvstore.pubsub` stripe pollers.

use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::{future::poll_fn, task::Poll};

use bytes::Bytes;
use contracts::table::TablePort;
use model::time::Clock;
use tokio::sync::{RwLock, Semaphore, mpsc, watch};

use super::config::{
    AtomicCounters, MAX_CHANNEL_BYTES, MAX_POLL_INTERVAL, MAX_SUBSCRIPTIONS_PER_CONN,
    MIN_POLL_INTERVAL, PubSubConfig, PubSubCounters,
};
use super::cursor::WindowFault;
use super::ddb_fanout::PubSubRow;
use super::poller::{
    ACTIVATION_TIMED_OUT_ERR, Activation, ActivationError, StripePollerSpec, spawn_stripe_poller,
};
use super::state::{
    BrokerState, DisconnectReason, PubSubScope, SubKind, SubscriberHandle, SubscriberSlot,
};
use crate::resp::RespValue;

/// Hybrid bounded Pub/Sub broker combining microsecond in-pod delivery with
/// demand-driven cross-pod `_gamja.kvstore.pubsub` fan-out.
pub struct PubSubBroker {
    config: PubSubConfig,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
    state: RwLock<BrokerState>,
    next_sub_id: AtomicU64,
    next_seq: AtomicU32,
    ddb_polls: Arc<AtomicU64>,
    counters: AtomicCounters,
    #[cfg(debug_assertions)]
    local_copies: AtomicUsize,
    #[cfg(debug_assertions)]
    overflow_probes: AtomicUsize,
    query_permits: Arc<Semaphore>,
}

impl PubSubBroker {
    /// Construct a new hybrid broker wrapped in `Arc`.
    pub fn new(
        mut config: PubSubConfig,
        table: Arc<dyn TablePort>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        config.pod_id = sanitize_pod_id(&config.pod_id);
        config.max_subscriber_queue_msgs = config.max_subscriber_queue_msgs.max(1);
        config.max_subscriber_queue_bytes = config.max_subscriber_queue_bytes.max(1);
        config.max_subscriptions_per_conn = config
            .max_subscriptions_per_conn
            .clamp(1, MAX_SUBSCRIPTIONS_PER_CONN);
        config.poll_interval = config
            .poll_interval
            .clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
        config.max_inflight_polls = config.max_inflight_polls.max(1);
        let query_permits = Arc::new(Semaphore::new(config.max_inflight_polls));
        Arc::new(Self {
            config,
            table,
            clock,
            state: RwLock::new(BrokerState::default()),
            next_sub_id: AtomicU64::new(1),
            next_seq: AtomicU32::new(1),
            ddb_polls: Arc::new(AtomicU64::new(0)),
            counters: AtomicCounters::default(),
            #[cfg(debug_assertions)]
            local_copies: AtomicUsize::new(0),
            #[cfg(debug_assertions)]
            overflow_probes: AtomicUsize::new(0),
            query_permits,
        })
    }

    pub fn pod_id(&self) -> &str {
        &self.config.pod_id
    }

    /// Total number of `_gamja.kvstore.pubsub` poll queries executed by this broker.
    pub fn ddb_poll_count(&self) -> u64 {
        self.ddb_polls.load(Ordering::Relaxed)
    }

    /// Snapshot of the monotonic fan-out counters.
    pub fn counters(&self) -> PubSubCounters {
        let c = &self.counters;
        PubSubCounters {
            skew_dropped: c.skew_dropped.load(Ordering::Relaxed),
            window_overflows: c.window_overflows.load(Ordering::Relaxed),
            window_gaps: c.window_gaps.load(Ordering::Relaxed),
            slow_consumer_evictions: c.slow_consumer_evictions.load(Ordering::Relaxed),
            activation_backpressure_retries: c
                .activation_backpressure_retries
                .load(Ordering::Relaxed),
        }
    }

    /// Number of blocking poll queries currently queued or executing (bounded by
    /// `max_inflight_polls`, including queries outliving a stopped poller).
    pub fn inflight_poll_queries(&self) -> usize {
        self.config
            .max_inflight_polls
            .saturating_sub(self.query_permits.available_permits())
    }

    /// Number of registered subscriber connections.
    pub async fn subscriber_count(&self) -> usize {
        self.state.read().await.subscribers.len()
    }

    /// Number of currently running active-stripe background pollers (`0` when no subscribers exist).
    pub async fn active_poller_count(&self) -> usize {
        self.state.read().await.active_pollers.len()
    }

    /// Register a new bounded subscriber connection scoped to `(namespace, cluster)`.
    pub async fn register_subscriber(
        &self,
        scope: PubSubScope,
    ) -> Result<SubscriberHandle, RespValue> {
        scope.validate()?;
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(self.config.max_subscriber_queue_msgs);
        let (disconnect_tx, disconnect_rx) = watch::channel(None);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let slot = SubscriberSlot {
            scope: scope.clone(),
            tx,
            queued_bytes: Arc::clone(&queued_bytes),
            max_bytes: self.config.max_subscriber_queue_bytes,
            disconnect_tx,
            channels: BTreeSet::new(),
            patterns: BTreeSet::new(),
        };
        self.state.write().await.subscribers.insert(id, slot);
        Ok(SubscriberHandle {
            id,
            scope,
            queued_bytes,
            rx,
            disconnect_rx,
        })
    }

    /// Remove an idle subscriber and cancel any stripe pollers that become idle. A
    /// subscriber the broker already evicted keeps its [`DisconnectReason`].
    pub async fn disconnect(&self, sub_id: u64) {
        self.state.write().await.evict_subscriber(sub_id, None);
    }

    /// Current total subscription count (channels + patterns) for `sub_id`, or `None`
    /// once the registration is gone (evicted by the broker or disconnected).
    pub async fn subscription_count(&self, sub_id: u64) -> Option<usize> {
        self.state
            .read()
            .await
            .subscribers
            .get(&sub_id)
            .map(SubscriberSlot::total_subscriptions)
    }

    /// Subscribe `sub_id` to one or more exact channels (`SUBSCRIBE ch...`). Returns only
    /// after every newly activated stripe completed its baseline scan.
    pub async fn subscribe(
        self: &Arc<Self>,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.add_subscriptions(SubKind::Exact, sub_id, channels)
            .await
    }

    /// Subscribe `sub_id` to one or more glob patterns (`PSUBSCRIBE pat...`). Returns only
    /// after every newly activated stripe completed its baseline scan.
    pub async fn psubscribe(
        self: &Arc<Self>,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.add_subscriptions(SubKind::Pattern, sub_id, patterns)
            .await
    }

    /// Unsubscribe `sub_id` from specified channels, or all channels if `channels` is empty.
    pub async fn unsubscribe(
        &self,
        sub_id: u64,
        channels: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.remove_subscriptions(SubKind::Exact, sub_id, channels)
            .await
    }

    /// Unsubscribe `sub_id` from specified glob patterns, or all patterns if `patterns` is empty.
    pub async fn punsubscribe(
        &self,
        sub_id: u64,
        patterns: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        self.remove_subscriptions(SubKind::Pattern, sub_id, patterns)
            .await
    }

    async fn add_subscriptions(
        self: &Arc<Self>,
        kind: SubKind,
        sub_id: u64,
        raw: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let (command, ack, _) = kind.verbs();
        if raw.is_empty() {
            return Err(RespValue::error(format!(
                "ERR wrong number of arguments for '{command}' command"
            )));
        }
        let parsed = parse_names(raw, kind.label())?;
        let mut st = self.state.write().await;
        let (scope, existing_total, new_count) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let names = slot.names(kind);
            let distinct_new: BTreeSet<&str> = parsed
                .iter()
                .filter(|name| !names.contains(*name))
                .map(String::as_str)
                .collect();
            (
                slot.scope.clone(),
                slot.total_subscriptions(),
                distinct_new.len(),
            )
        };
        if existing_total.saturating_add(new_count) > self.config.max_subscriptions_per_conn {
            return Err(RespValue::error(format!(
                "ERR max subscriptions per connection ({}) exceeded",
                self.config.max_subscriptions_per_conn
            )));
        }

        let mut frames = Vec::with_capacity(parsed.len());
        let mut added = Vec::new();
        let mut activations = BTreeMap::new();
        for name in parsed {
            if st.add_membership(kind, sub_id, &scope, &name) {
                for stripe in kind.stripes(&name) {
                    activations
                        .entry(stripe)
                        .or_insert_with(|| self.ensure_stripe_poller(&mut st, &scope, stripe));
                }
                added.push(name.clone());
            }
            frames.push(ack_frame(
                ack,
                RespValue::bulk(name),
                st.total_subscriptions(sub_id),
            ));
        }
        drop(st);

        // Deliveries are routed only after every stripe finished its baseline, and before
        // the confirmation is returned: nothing published after the reply is missed and a
        // rolled-back subscription never queues messages.
        let activated = self.await_activation(activations.into_values()).await;
        let mut st = self.state.write().await;
        for name in &added {
            if activated.is_ok() {
                st.route_membership(kind, sub_id, &scope, name);
            } else {
                st.remove_membership(kind, sub_id, &scope, name);
            }
        }
        activated.map(|()| frames)
    }

    async fn remove_subscriptions(
        &self,
        kind: SubKind,
        sub_id: u64,
        raw: &[Bytes],
    ) -> Result<Vec<RespValue>, RespValue> {
        let (_, _, ack) = kind.verbs();
        let mut st = self.state.write().await;
        let (scope, targets) = {
            let Some(slot) = st.subscribers.get(&sub_id) else {
                return Err(RespValue::error("ERR subscriber disconnected"));
            };
            let targets = if raw.is_empty() {
                slot.names(kind).iter().cloned().collect::<Vec<_>>()
            } else {
                parse_names(raw, kind.label())?
            };
            (slot.scope.clone(), targets)
        };
        if targets.is_empty() {
            let total = st.total_subscriptions(sub_id);
            return Ok(vec![ack_frame(ack, RespValue::Null, total)]);
        }
        let mut frames = Vec::with_capacity(targets.len());
        for name in targets {
            st.remove_membership(kind, sub_id, &scope, &name);
            frames.push(ack_frame(
                ack,
                RespValue::bulk(name),
                st.total_subscriptions(sub_id),
            ));
        }
        Ok(frames)
    }

    /// Wait (bounded by `activation_timeout`) until every stripe is `Ready`.
    async fn await_activation(
        &self,
        activations: impl Iterator<Item = watch::Receiver<Activation>>,
    ) -> Result<(), RespValue> {
        let mut pending: Vec<_> = activations
            .map(|mut rx| {
                Box::pin(async move {
                    let state = rx
                        .wait_for(|a| *a != Activation::Priming)
                        .await
                        .map(|a| *a)
                        .map_err(|_| {
                            RespValue::error("ERR pubsub stripe stopped during activation")
                        })?;
                    match state {
                        Activation::Failed(err) => Err(err.into_resp()),
                        _ => Ok(()),
                    }
                })
            })
            .collect();
        // Poll all remaining receivers together (at most PUBSUB_STRIPES). A stripe
        // retrying back-pressure must not hide another stripe's definitive failure.
        let wait = poll_fn(|cx| {
            let mut i = 0;
            while i < pending.len() {
                match pending[i].as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => drop(pending.swap_remove(i)),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => i += 1,
                }
            }
            if pending.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(self.config.activation_timeout, wait)
            .await
            .unwrap_or_else(|_| Err(RespValue::error(ACTIVATION_TIMED_OUT_ERR)))
    }

    /// Validate the fan-out row and deliver locally, then return the blocking write
    /// for the caller to schedule. The write returns the local delivery count on success.
    /// Validation errors leave subscriber queues untouched.
    ///
    /// On the first local match the payload is copied once into broker-owned compact storage shared by
    /// every local subscriber queue, so queued frames never retain the caller's (possibly
    /// much larger) request buffer.
    pub async fn prepare_publish(
        &self,
        scope: &PubSubScope,
        channel: &[u8],
        payload: &[u8],
    ) -> Result<impl FnOnce() -> Result<i64, RespValue> + Send + 'static, RespValue> {
        scope.validate()?;
        let channel_str = parse_single_name(channel, "channel")?;
        let row = PubSubRow::build(
            scope,
            channel_str,
            payload,
            self.clock.now_ms(),
            self.allocate_seq(),
            &self.config.pod_id,
        )?;
        let delivered = self
            .deliver_local(scope, channel_str, || {
                #[cfg(debug_assertions)]
                self.local_copies.fetch_add(1, Ordering::Relaxed);
                Bytes::copy_from_slice(payload)
            })
            .await;

        let table = Arc::clone(&self.table);
        let table_id = self.config.pubsub_table_id;
        Ok(move || row.put(table.as_ref(), table_id).map(|_| delivered as i64))
    }

    /// Local payload detachments and overflow membership checks for regression tests.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn routing_work(&self) -> (usize, usize) {
        (
            self.local_copies.load(Ordering::Relaxed),
            self.overflow_probes.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn record_skew_drop(&self) {
        self.counters.skew_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_activation_backpressure_retry(&self) {
        self.counters
            .activation_backpressure_retries
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_activation_failure(&self, err: ActivationError) {
        if err == ActivationError::WindowOverflow {
            self.counters
                .window_overflows
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Steady-state window fault: disconnect every local subscriber routed through
    /// `(scope, stripe)` with an explicit reason and drop the stripe's poller state.
    /// No-op if the calling poller was already stopped (its stripe was replaced or idle).
    pub(crate) async fn reset_stripe(
        &self,
        scope: &PubSubScope,
        stripe: u8,
        fault: WindowFault,
        poller_stopped: &AtomicBool,
    ) {
        let (counter, reason) = match fault {
            WindowFault::Overflow => (
                &self.counters.window_overflows,
                DisconnectReason::StripeWindowOverflow,
            ),
            WindowFault::Gap => (
                &self.counters.window_gaps,
                DisconnectReason::StripeWindowGap,
            ),
        };
        let mut st = self.state.write().await;
        // Pollers are only stopped under this lock, so the check is race-free.
        if poller_stopped.load(Ordering::Acquire) {
            return;
        }
        counter.fetch_add(1, Ordering::Relaxed);
        for sub_id in st.stripe_subscribers(scope, stripe) {
            st.evict_subscriber(sub_id, Some(reason));
        }
        if let Some(handle) = st.active_pollers.remove(&(scope.clone(), stripe)) {
            handle.stop();
        }
    }

    /// Stop all active background stripe pollers and disconnect all local subscribers.
    pub async fn shutdown(&self) {
        let mut st = self.state.write().await;
        for (_, handle) in st.active_pollers.drain() {
            handle.stop();
        }
        for (_, slot) in st.subscribers.drain() {
            slot.mark_disconnected(DisconnectReason::Shutdown);
        }
        st.exact_index.clear();
        st.pattern_index.clear();
        st.scope_patterns.clear();
        st.exact_stripe_refs.clear();
        st.pattern_scope_refs.clear();
    }

    pub(crate) async fn deliver_local(
        &self,
        scope: &PubSubScope,
        channel: &str,
        payload: impl FnOnce() -> Bytes,
    ) -> usize {
        let payload = LazyCell::new(payload);
        let mut delivered = 0usize;
        let mut overflowed = HashSet::new();
        let ch_bytes = LazyCell::new(|| Bytes::copy_from_slice(channel.as_bytes()));

        {
            let st = self.state.read().await;
            st.for_each_route(scope, channel, |sub_id, pattern| {
                let Some(slot) = st.subscribers.get(&sub_id) else {
                    return;
                };
                #[cfg(debug_assertions)]
                self.overflow_probes.fetch_add(1, Ordering::Relaxed);
                if overflowed.contains(&sub_id) {
                    return;
                }
                if slot.try_enqueue(pattern, &ch_bytes, &payload) {
                    delivered += 1;
                } else {
                    // Signal before removal so a concurrent idle release cannot hide eviction.
                    slot.mark_disconnected(DisconnectReason::SlowConsumer);
                    overflowed.insert(sub_id);
                }
            });
        }

        if !overflowed.is_empty() {
            self.counters
                .slow_consumer_evictions
                .fetch_add(overflowed.len() as u64, Ordering::Relaxed);
            let mut st = self.state.write().await;
            for sub_id in overflowed {
                st.evict_subscriber(sub_id, Some(DisconnectReason::SlowConsumer));
            }
        }
        delivered
    }

    /// Return the activation receiver of `(scope, stripe)`, spawning a fresh poller (whose
    /// first cycle is the baseline) if none is running or the previous one failed.
    fn ensure_stripe_poller(
        self: &Arc<Self>,
        st: &mut BrokerState,
        scope: &PubSubScope,
        stripe: u8,
    ) -> watch::Receiver<Activation> {
        let key = (scope.clone(), stripe);
        if let Some(handle) = st.active_pollers.get(&key)
            && !handle.failed()
        {
            return handle.activation();
        }
        let handle = spawn_stripe_poller(StripePollerSpec {
            broker: Arc::downgrade(self),
            table: Arc::clone(&self.table),
            clock: Arc::clone(&self.clock),
            table_id: self.config.pubsub_table_id,
            scope: scope.clone(),
            stripe,
            pod_id: self.config.pod_id.clone(),
            poll_interval: self.config.poll_interval,
            jitter_bps: self.config.poll_jitter_bps,
            activation_timeout: self.config.activation_timeout,
            poll_counter: Arc::clone(&self.ddb_polls),
            query_permits: Arc::clone(&self.query_permits),
        });
        let activation = handle.activation();
        if let Some(previous) = st.active_pollers.insert(key, handle) {
            previous.stop();
        }
        activation
    }

    fn allocate_seq(&self) -> u32 {
        loop {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            if seq != 0 {
                return seq;
            }
        }
    }
}

fn ack_frame(kind: &'static str, name: RespValue, total: usize) -> RespValue {
    RespValue::Push(vec![
        RespValue::bulk(kind),
        name,
        RespValue::integer(total as i64),
    ])
}

fn parse_names(raw: &[Bytes], label: &str) -> Result<Vec<String>, RespValue> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(parse_single_name(item, label)?.to_owned());
    }
    Ok(out)
}

fn parse_single_name<'a>(raw: &'a [u8], label: &str) -> Result<&'a str, RespValue> {
    if raw.is_empty() || raw.len() > MAX_CHANNEL_BYTES {
        return Err(RespValue::error(format!(
            "ERR invalid {label} length (must be 1..={MAX_CHANNEL_BYTES} bytes)"
        )));
    }
    std::str::from_utf8(raw)
        .map_err(|_| RespValue::error(format!("ERR {label} must be valid UTF-8")))
}

fn sanitize_pod_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "pod-default".to_owned()
    } else {
        cleaned
    }
}
