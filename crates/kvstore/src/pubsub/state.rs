//! Bounded subscriber registry, queue byte-accounting, and active-stripe state for Pub/Sub.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use model::pattern::glob_match;
use tokio::sync::{mpsc, watch};

use super::ddb_fanout::{PUBSUB_STRIPES, channel_stripe};
use super::poller::StripePollerHandle;
use crate::engine::schema::MAX_TENANT_SEGMENT_BYTES;
use crate::resp::{RespValue, RespVersion, encoded_len};

/// Tenant & cluster isolation scope for Pub/Sub channels and patterns.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PubSubScope {
    pub namespace: String,
    pub cluster: String,
}

impl PubSubScope {
    pub fn new(namespace: impl Into<String>, cluster: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            cluster: cluster.into(),
        }
    }

    pub fn validate(&self) -> Result<(), RespValue> {
        if self.namespace.is_empty()
            || self.namespace.len() > MAX_TENANT_SEGMENT_BYTES
            || self.namespace.contains(':')
        {
            return Err(RespValue::error("ERR invalid namespace"));
        }
        if self.cluster.is_empty()
            || self.cluster.len() > MAX_TENANT_SEGMENT_BYTES
            || self.cluster.contains(':')
        {
            return Err(RespValue::error("ERR invalid cluster"));
        }
        Ok(())
    }
}

/// Exact conservative byte charge for one queued push frame: the larger of its RESP2 and
/// RESP3 wire encodings (the bytes the session materializes when transferring it to the
/// socket, whatever version is negotiated by then) plus the heap the queue entry owns
/// (the entry itself and the frame's element vector). Every `Bytes` element of a queued
/// frame is a compact, exactly-sized allocation owned by the broker (`publish` copies the
/// caller's payload once, channel and pattern names are copied per delivery, and remote
/// payloads are decoded into fresh allocations), so the wire term bounds the retained
/// payload storage: a queued frame never pins a larger request buffer.
pub fn queued_frame_charge(frame: &RespValue) -> usize {
    let wire = encoded_len(frame, RespVersion::Resp2).max(encoded_len(frame, RespVersion::Resp3));
    let elements = match frame {
        RespValue::Push(items) | RespValue::Array(items) => items.len(),
        _ => 0,
    };
    wire.saturating_add(elements.saturating_mul(std::mem::size_of::<RespValue>()))
        .saturating_add(std::mem::size_of::<QueuedPubSubFrame>())
}

/// Why the broker disconnected a subscriber connection. The first reason recorded wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// The subscriber's bounded outbound queue overflowed its message or byte cap.
    SlowConsumer,
    /// The cross-pod row window of one of its stripes exceeded `PUBSUB_MAX_WINDOW_ROWS`.
    StripeWindowOverflow,
    /// A stripe poller could not observe its whole delivery window (poll gap or forward
    /// clock jump beyond `PUBSUB_MAX_CLOCK_SKEW_MS`), so exact delivery was not guaranteed.
    StripeWindowGap,
    /// The broker shut down.
    Shutdown,
}

/// Exact-channel (`SUBSCRIBE`) or glob-pattern (`PSUBSCRIBE`) subscription kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubKind {
    Exact,
    Pattern,
}

impl SubKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Exact => "channel",
            Self::Pattern => "pattern",
        }
    }

    pub(crate) const fn verbs(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Exact => ("SUBSCRIBE", "subscribe", "unsubscribe"),
            Self::Pattern => ("PSUBSCRIBE", "psubscribe", "punsubscribe"),
        }
    }

    /// Stripes whose cross-pod rows can match a subscription of this kind on `name`.
    pub(crate) fn stripes(self, name: &str) -> std::ops::Range<u8> {
        match self {
            Self::Exact => {
                let stripe = channel_stripe(name.as_bytes());
                stripe..stripe + 1
            }
            Self::Pattern => 0..PUBSUB_STRIPES,
        }
    }
}

/// RAII-accounted Pub/Sub frame held inside a subscriber's bounded `mpsc` channel.
pub(crate) struct QueuedPubSubFrame {
    frame: Option<RespValue>,
    bytes: usize,
    queued_bytes: Arc<AtomicUsize>,
}

impl QueuedPubSubFrame {
    pub(crate) fn into_frame(mut self) -> RespValue {
        self.frame
            .take()
            .unwrap_or_else(|| RespValue::Push(Vec::new()))
    }
}

impl Drop for QueuedPubSubFrame {
    fn drop(&mut self) {
        self.queued_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Receiver handle owned by one subscribed client connection.
pub struct SubscriberHandle {
    pub(crate) id: u64,
    pub(crate) scope: PubSubScope,
    pub(crate) queued_bytes: Arc<AtomicUsize>,
    pub(crate) rx: mpsc::Receiver<QueuedPubSubFrame>,
    pub(crate) disconnect_rx: watch::Receiver<Option<DisconnectReason>>,
}

impl SubscriberHandle {
    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn scope(&self) -> &PubSubScope {
        &self.scope
    }

    /// Receive the next pushed Pub/Sub frame (`None` if disconnected).
    pub async fn recv(&mut self) -> Option<RespValue> {
        self.rx.recv().await.map(QueuedPubSubFrame::into_frame)
    }

    /// Non-blocking drain for batching already-queued Pub/Sub frames.
    pub fn try_recv(&mut self) -> Result<RespValue, mpsc::error::TryRecvError> {
        self.rx.try_recv().map(QueuedPubSubFrame::into_frame)
    }

    /// Number of frames currently queued (bounded by the per-subscriber message cap).
    pub fn queued_frames(&self) -> usize {
        self.rx.len()
    }

    /// Receive the next pushed Pub/Sub frame, or return `None` immediately if evicted or closed.
    pub async fn recv_or_disconnected(&mut self) -> Option<RespValue> {
        if self.is_disconnected() {
            return None;
        }
        tokio::select! {
            biased;
            res = self.disconnect_rx.changed() => {
                if res.is_err() || self.is_disconnected() {
                    None
                } else {
                    self.rx.recv().await.map(QueuedPubSubFrame::into_frame)
                }
            }
            msg = self.rx.recv() => msg.map(QueuedPubSubFrame::into_frame),
        }
    }

    /// Resolves once the broker evicts this subscriber (see [`DisconnectReason`]).
    pub async fn wait_disconnected(&mut self) {
        let _ = self.disconnect_rx.wait_for(Option::is_some).await;
    }

    /// Bytes currently charged against this subscriber's outbound queue cap.
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Why the broker evicted this subscriber, if it did.
    pub fn disconnect_reason(&self) -> Option<DisconnectReason> {
        *self.disconnect_rx.borrow()
    }

    /// Returns `true` once the broker evicted this subscriber for any [`DisconnectReason`].
    pub fn is_disconnected(&self) -> bool {
        self.disconnect_reason().is_some()
    }
}

pub(crate) struct SubscriberSlot {
    pub(crate) scope: PubSubScope,
    pub(crate) tx: mpsc::Sender<QueuedPubSubFrame>,
    pub(crate) queued_bytes: Arc<AtomicUsize>,
    pub(crate) max_bytes: usize,
    pub(crate) disconnect_tx: watch::Sender<Option<DisconnectReason>>,
    pub(crate) channels: BTreeSet<String>,
    pub(crate) patterns: BTreeSet<String>,
}

impl SubscriberSlot {
    pub(crate) fn total_subscriptions(&self) -> usize {
        self.channels.len().saturating_add(self.patterns.len())
    }

    pub(crate) const fn names(&self, kind: SubKind) -> &BTreeSet<String> {
        match kind {
            SubKind::Exact => &self.channels,
            SubKind::Pattern => &self.patterns,
        }
    }

    const fn names_mut(&mut self, kind: SubKind) -> &mut BTreeSet<String> {
        match kind {
            SubKind::Exact => &mut self.channels,
            SubKind::Pattern => &mut self.patterns,
        }
    }

    /// Record the eviction reason (first one wins). Visible to the connection immediately,
    /// even before the registration is removed under the broker write lock.
    pub(crate) fn mark_disconnected(&self, reason: DisconnectReason) {
        self.disconnect_tx.send_if_modified(|cur| {
            if cur.is_some() {
                return false;
            }
            *cur = Some(reason);
            true
        });
    }

    /// Non-blocking bounded enqueue enforcing both message-count and exact byte caps
    /// ([`queued_frame_charge`]). Returns `false` if the subscriber overflowed either cap
    /// or already closed.
    pub(crate) fn try_enqueue(
        &self,
        pattern: Option<&Bytes>,
        channel: &Bytes,
        payload: &Bytes,
    ) -> bool {
        let frame = RespValue::Push(match pattern {
            None => vec![
                RespValue::bulk("message"),
                RespValue::bulk(channel.clone()),
                RespValue::bulk(payload.clone()),
            ],
            Some(pat) => vec![
                RespValue::bulk("pmessage"),
                RespValue::bulk(pat.clone()),
                RespValue::bulk(channel.clone()),
                RespValue::bulk(payload.clone()),
            ],
        });
        let charge = queued_frame_charge(&frame);
        let reserved = self
            .queued_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(charge)
                    .filter(|&next| next <= self.max_bytes)
            });
        if reserved.is_err() {
            return false;
        }
        let queued = QueuedPubSubFrame {
            frame: Some(frame),
            bytes: charge,
            queued_bytes: Arc::clone(&self.queued_bytes),
        };
        // On Full/Closed, dropping `queued` automatically releases `charge`.
        self.tx.try_send(queued).is_ok()
    }
}

#[derive(Default)]
pub(crate) struct BrokerState {
    pub(crate) subscribers: HashMap<u64, SubscriberSlot>,
    pub(crate) exact_index: HashMap<(PubSubScope, String), BTreeSet<u64>>,
    pub(crate) pattern_index: HashMap<(PubSubScope, String), BTreeSet<u64>>,
    pub(crate) scope_patterns: HashMap<PubSubScope, BTreeSet<String>>,
    pub(crate) exact_stripe_refs: HashMap<(PubSubScope, u8), BTreeMap<u64, usize>>,
    pub(crate) pattern_scope_refs: HashMap<PubSubScope, BTreeMap<u64, usize>>,
    pub(crate) active_pollers: HashMap<(PubSubScope, u8), StripePollerHandle>,
}

impl BrokerState {
    pub(crate) fn for_each_route(
        &self,
        scope: &PubSubScope,
        channel: &str,
        mut offer: impl FnMut(u64, Option<&Bytes>),
    ) {
        if let Some(ids) = self.exact_index.get(&(scope.clone(), channel.to_owned())) {
            for &id in ids {
                offer(id, None);
            }
        }
        let Some(patterns) = self.scope_patterns.get(scope) else {
            return;
        };
        for pat in patterns {
            if glob_match(pat, channel)
                && let Some(ids) = self.pattern_index.get(&(scope.clone(), pat.clone()))
            {
                let pattern = Bytes::copy_from_slice(pat.as_bytes());
                for &id in ids {
                    offer(id, Some(&pattern));
                }
            }
        }
    }

    pub(crate) fn total_subscriptions(&self, sub_id: u64) -> usize {
        self.subscribers
            .get(&sub_id)
            .map_or(0, SubscriberSlot::total_subscriptions)
    }

    pub(crate) fn is_stripe_active(&self, scope: &PubSubScope, stripe: u8) -> bool {
        self.exact_stripe_refs
            .contains_key(&(scope.clone(), stripe))
            || self.pattern_scope_refs.contains_key(scope)
    }

    pub(crate) fn stop_idle_stripe(&mut self, scope: &PubSubScope, stripe: u8) {
        if !self.is_stripe_active(scope, stripe)
            && let Some(handle) = self.active_pollers.remove(&(scope.clone(), stripe))
        {
            handle.stop();
        }
    }

    /// Reserve `name` for `sub_id` (subscription set + stripe refs that keep its pollers
    /// alive) without routing deliveries yet; `false` if already present or the subscriber
    /// is gone. [`Self::route_membership`] makes it deliverable once activation succeeds.
    pub(crate) fn add_membership(
        &mut self,
        kind: SubKind,
        sub_id: u64,
        scope: &PubSubScope,
        name: &str,
    ) -> bool {
        let inserted = self
            .subscribers
            .get_mut(&sub_id)
            .is_some_and(|slot| slot.names_mut(kind).insert(name.to_owned()));
        if inserted {
            // Reservations count during priming, before route_membership makes them visible.
            let refs = match kind {
                SubKind::Exact => self
                    .exact_stripe_refs
                    .entry((scope.clone(), channel_stripe(name.as_bytes())))
                    .or_default(),
                SubKind::Pattern => self.pattern_scope_refs.entry(scope.clone()).or_default(),
            };
            *refs.entry(sub_id).or_default() += 1;
        }
        inserted
    }

    /// Route deliveries of a reserved membership to `sub_id` (no-op if it is gone).
    pub(crate) fn route_membership(
        &mut self,
        kind: SubKind,
        sub_id: u64,
        scope: &PubSubScope,
        name: &str,
    ) {
        let reserved = self
            .subscribers
            .get(&sub_id)
            .is_some_and(|slot| slot.names(kind).contains(name));
        if !reserved {
            return;
        }
        let key = (scope.clone(), name.to_owned());
        match kind {
            SubKind::Exact => {
                self.exact_index.entry(key).or_default().insert(sub_id);
            }
            SubKind::Pattern => {
                self.pattern_index.entry(key).or_default().insert(sub_id);
                self.scope_patterns
                    .entry(scope.clone())
                    .or_default()
                    .insert(name.to_owned());
            }
        }
    }

    /// Remove `name` from `sub_id`'s subscriptions and indexes, stopping stripe pollers
    /// that become idle; `false` if it was not subscribed.
    pub(crate) fn remove_membership(
        &mut self,
        kind: SubKind,
        sub_id: u64,
        scope: &PubSubScope,
        name: &str,
    ) -> bool {
        let removed = self
            .subscribers
            .get_mut(&sub_id)
            .is_some_and(|slot| slot.names_mut(kind).remove(name));
        if removed {
            self.drop_index_entry(kind, sub_id, scope, name);
        }
        removed
    }

    fn drop_index_entry(&mut self, kind: SubKind, sub_id: u64, scope: &PubSubScope, name: &str) {
        let key = (scope.clone(), name.to_owned());
        let index = match kind {
            SubKind::Exact => &mut self.exact_index,
            SubKind::Pattern => &mut self.pattern_index,
        };
        if let Some(set) = index.get_mut(&key) {
            set.remove(&sub_id);
            if set.is_empty() {
                index.remove(&key);
                if kind == SubKind::Pattern
                    && let Some(pats) = self.scope_patterns.get_mut(scope)
                {
                    pats.remove(name);
                    if pats.is_empty() {
                        self.scope_patterns.remove(scope);
                    }
                }
            }
        }
        match kind {
            SubKind::Exact => decrement(
                &mut self.exact_stripe_refs,
                &(scope.clone(), channel_stripe(name.as_bytes())),
                sub_id,
            ),
            SubKind::Pattern => decrement(&mut self.pattern_scope_refs, scope, sub_id),
        }
        for stripe in kind.stripes(name) {
            self.stop_idle_stripe(scope, stripe);
        }
    }

    /// Remove a subscriber registration, recording `reason` (if any) for its connection.
    pub(crate) fn evict_subscriber(&mut self, sub_id: u64, reason: Option<DisconnectReason>) {
        let Some(slot) = self.subscribers.remove(&sub_id) else {
            return;
        };
        if let Some(reason) = reason {
            slot.mark_disconnected(reason);
        }
        for ch in &slot.channels {
            self.drop_index_entry(SubKind::Exact, sub_id, &slot.scope, ch);
        }
        for pat in &slot.patterns {
            self.drop_index_entry(SubKind::Pattern, sub_id, &slot.scope, pat);
        }
    }

    /// Subscribers in `scope` whose subscriptions route rows of `stripe`.
    pub(crate) fn stripe_subscribers(&self, scope: &PubSubScope, stripe: u8) -> HashSet<u64> {
        self.exact_stripe_refs
            .get(&(scope.clone(), stripe))
            .into_iter()
            .chain(self.pattern_scope_refs.get(scope))
            .flat_map(|refs| refs.keys().copied())
            .collect()
    }
}

fn decrement<K: std::hash::Hash + Eq>(
    refs: &mut HashMap<K, BTreeMap<u64, usize>>,
    key: &K,
    sub_id: u64,
) {
    if let Some(ids) = refs.get_mut(key) {
        if let Some(count) = ids.get_mut(&sub_id) {
            *count -= 1;
            if *count == 0 {
                ids.remove(&sub_id);
            }
        }
        if ids.is_empty() {
            refs.remove(key);
        }
    }
}
