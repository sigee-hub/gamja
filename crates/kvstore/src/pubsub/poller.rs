//! Demand-driven active-stripe pollers with baseline-gated activation and
//! lifecycle-bound query admission.
//!
//! A new stripe poller first runs the bounded baseline cycle of its delivery window
//! ([`LookbackCursor`]) and publishes the outcome through a `watch` channel; subscriptions
//! that need the stripe are confirmed only once it is [`Activation::Ready`]. A steady-state
//! [`WindowFault`] resets the stripe: every local subscriber routed through it is
//! disconnected with an explicit reason and the poller exits.
//!
//! Every blocking `_gamja.kvstore.pubsub` query holds a broker-wide [`Semaphore`]
//! permit for its whole lifetime and re-checks the owning stripe's `stopped` flag
//! right before executing. Stopping a stripe therefore cancels queued-but-unstarted
//! queries, and poller replacement can never stack unbounded outstanding queries.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use contracts::table::{TableId, TablePort};
use model::jitter::JitterSchedule;
use model::time::Clock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::broker::PubSubBroker;
use super::cursor::{Admission, LookbackCursor, WindowFault};
use super::ddb_fanout::{DdbPubSubEvent, PUBSUB_QUERY_LIMIT, poll_pubsub_stripe, pubsub_pk};
use super::state::PubSubScope;
use crate::resp::RespValue;

/// Initial base delay for jittered exponential backoff on activation back-pressure.
const ACTIVATION_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
/// Maximum base delay for jittered exponential backoff on activation back-pressure.
const ACTIVATION_BACKOFF_MAX: Duration = Duration::from_millis(200);

/// Canonical RESP error returned when subscription activation exceeds `activation_timeout`.
pub(crate) const ACTIVATION_TIMED_OUT_ERR: &str =
    "ERR pubsub subscription activation timed out; retry";

/// Activation state of one stripe poller, observed by subscribing connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activation {
    Priming,
    Ready,
    Failed(ActivationError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivationError {
    WindowOverflow,
    QueryFailed,
    TimedOut,
}

impl ActivationError {
    pub(crate) fn into_resp(self) -> RespValue {
        RespValue::error(match self {
            Self::WindowOverflow => {
                "ERR pubsub stripe window overflow during subscription activation; retry"
            }
            Self::QueryFailed => "ERR pubsub subscription activation failed; retry",
            Self::TimedOut => ACTIVATION_TIMED_OUT_ERR,
        })
    }
}

/// Owned handle to one active-stripe background poller task; stopping (or dropping)
/// it cancels the task and any of its queries that have not started executing.
pub(crate) struct StripePollerHandle {
    stopped: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    activation: watch::Receiver<Activation>,
    task: JoinHandle<()>,
}

impl StripePollerHandle {
    pub(crate) fn stop(self) {
        drop(self);
    }

    pub(crate) fn activation(&self) -> watch::Receiver<Activation> {
        self.activation.clone()
    }

    pub(crate) fn failed(&self) -> bool {
        matches!(*self.activation.borrow(), Activation::Failed(_))
    }
}

impl Drop for StripePollerHandle {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = self.stop_tx.send(true);
        self.task.abort();
    }
}

pub(crate) struct StripePollerSpec {
    pub broker: Weak<PubSubBroker>,
    pub table: Arc<dyn TablePort>,
    pub clock: Arc<dyn Clock>,
    pub table_id: TableId,
    pub scope: PubSubScope,
    pub stripe: u8,
    pub pod_id: String,
    pub poll_interval: Duration,
    pub jitter_bps: u16,
    pub activation_timeout: Duration,
    pub poll_counter: Arc<AtomicU64>,
    pub query_permits: Arc<Semaphore>,
}

enum PageOutcome {
    Page(Vec<DdbPubSubEvent>),
    Backpressure,
    Failed,
    Stopped,
}

enum BaselineOutcome {
    Ready,
    Failed(ActivationError),
    Stopped,
}

enum CycleOutcome {
    Complete,
    Backpressure,
    Failed,
    Fault(WindowFault),
    Stopped,
}

struct PollerRun {
    spec: StripePollerSpec,
    pk: String,
    stopped: Arc<AtomicBool>,
    stop_rx: watch::Receiver<bool>,
    cursor: LookbackCursor,
}

pub(crate) fn spawn_stripe_poller(spec: StripePollerSpec) -> StripePollerHandle {
    let (stop_tx, stop_rx) = watch::channel(false);
    let (activation_tx, activation) = watch::channel(Activation::Priming);
    let stopped = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + spec.activation_timeout;
    let run = PollerRun {
        pk: pubsub_pk(&spec.scope.namespace, &spec.scope.cluster, spec.stripe),
        spec,
        stopped: Arc::clone(&stopped),
        stop_rx,
        cursor: LookbackCursor::new(),
    };
    let task = tokio::spawn(run_poller(run, activation_tx, deadline));
    StripePollerHandle {
        stopped,
        stop_tx,
        activation,
        task,
    }
}

async fn run_poller(
    mut run: PollerRun,
    activation_tx: watch::Sender<Activation>,
    deadline: Instant,
) {
    // The stripe owns one deadline, independent of the deadlines of all subscribers
    // retaining it. Dropping the baseline future also cancels a pending permit wait,
    // while a blocking query keeps its owned permit until it actually exits.
    let outcome = tokio::select! {
        biased;
        _ = tokio::time::sleep_until(deadline) => BaselineOutcome::Failed(ActivationError::TimedOut),
        outcome = run.baseline(deadline) => outcome,
    };
    // A cycle can finish in the same poll that crosses the deadline.
    let outcome = if Instant::now() >= deadline {
        BaselineOutcome::Failed(ActivationError::TimedOut)
    } else {
        outcome
    };
    match outcome {
        BaselineOutcome::Ready => {}
        BaselineOutcome::Failed(err) => {
            if let Some(broker) = run.spec.broker.upgrade() {
                broker.record_activation_failure(err);
            }
            let _ = activation_tx.send(Activation::Failed(err));
            return;
        }
        BaselineOutcome::Stopped => return,
    }
    let _ = activation_tx.send(Activation::Ready);

    let mut schedule = JitterSchedule::new_random(run.spec.poll_interval, run.spec.jitter_bps);
    let mut delay = schedule.next_bounded_interval();
    loop {
        tokio::select! {
            biased;
            _ = run.stop_rx.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        match run.cycle(None).await {
            CycleOutcome::Complete | CycleOutcome::Backpressure | CycleOutcome::Failed => {}
            CycleOutcome::Stopped => return,
            CycleOutcome::Fault(fault) => {
                if let Some(broker) = run.spec.broker.upgrade() {
                    broker
                        .reset_stripe(&run.spec.scope, run.spec.stripe, fault, &run.stopped)
                        .await;
                }
                return;
            }
        }
        delay = schedule.next_bounded_interval();
    }
}

impl PollerRun {
    /// Prime the cursor with one paginated pass, suppressing every observed row.
    /// Publications racing activation may be seen here or delivered in a later cycle.
    ///
    /// Transient backend back-pressure is absorbed with jittered exponential backoff
    /// bounded by `activation_timeout`; any non-back-pressure error fails at once.
    async fn baseline(&mut self, deadline: Instant) -> BaselineOutcome {
        let mut backoff = ACTIVATION_BACKOFF_INITIAL;
        loop {
            match self.cycle(Some(deadline)).await {
                CycleOutcome::Complete => return BaselineOutcome::Ready,
                CycleOutcome::Failed => {
                    return BaselineOutcome::Failed(ActivationError::QueryFailed);
                }
                CycleOutcome::Fault(_) => {
                    return BaselineOutcome::Failed(ActivationError::WindowOverflow);
                }
                CycleOutcome::Stopped => return BaselineOutcome::Stopped,
                CycleOutcome::Backpressure => {
                    if Instant::now() >= deadline {
                        return BaselineOutcome::Failed(ActivationError::TimedOut);
                    }
                    let Some(broker) = self.spec.broker.upgrade() else {
                        return BaselineOutcome::Stopped;
                    };
                    broker.record_activation_backpressure_retry();
                    drop(broker);
                    let delay = JitterSchedule::new_random(backoff, self.spec.jitter_bps)
                        .next_bounded_interval();
                    backoff = backoff.saturating_mul(2).min(ACTIVATION_BACKOFF_MAX);
                    tokio::select! {
                        biased;
                        _ = self.stop_rx.changed() => return BaselineOutcome::Stopped,
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
            }
        }
    }

    /// Read the whole window once (page by page) and act on every row.
    async fn cycle(&mut self, deadline: Option<Instant>) -> CycleOutcome {
        let mut after_sk = match self.cursor.begin_cycle(self.spec.clock.now_ms()) {
            Ok(sk) => sk,
            Err(fault) => return CycleOutcome::Fault(fault),
        };
        loop {
            let events = match query_page(
                &self.spec,
                &self.pk,
                &after_sk,
                &self.stopped,
                &mut self.stop_rx,
                deadline,
            )
            .await
            {
                PageOutcome::Page(events) => events,
                PageOutcome::Backpressure => return CycleOutcome::Backpressure,
                PageOutcome::Failed => return CycleOutcome::Failed,
                PageOutcome::Stopped => return CycleOutcome::Stopped,
            };
            let full_page = events.len() >= PUBSUB_QUERY_LIMIT;
            if let Some(last) = events.last() {
                after_sk.clone_from(&last.sk);
            }
            let Some(broker) = self.spec.broker.upgrade() else {
                return CycleOutcome::Stopped;
            };
            for ev in events {
                let remote = ev.origin_pod != self.spec.pod_id;
                match self.cursor.admit(&ev) {
                    Err(fault) => return CycleOutcome::Fault(fault),
                    Ok(Admission::Deliver) if remote => {
                        broker
                            .deliver_local(&self.spec.scope, &ev.channel, || ev.payload)
                            .await;
                    }
                    Ok(Admission::SkewDropped) if remote => broker.record_skew_drop(),
                    Ok(_) => {}
                }
            }
            drop(broker);
            if !full_page {
                self.cursor.end_cycle();
                return CycleOutcome::Complete;
            }
            tokio::task::yield_now().await;
        }
    }
}

async fn query_page(
    spec: &StripePollerSpec,
    pk: &str,
    after_sk: &str,
    stopped: &Arc<AtomicBool>,
    stop_rx: &mut watch::Receiver<bool>,
    deadline: Option<Instant>,
) -> PageOutcome {
    let permit: OwnedSemaphorePermit = tokio::select! {
        biased;
        _ = stop_rx.changed() => return PageOutcome::Stopped,
        permit = Arc::clone(&spec.query_permits).acquire_owned() => match permit {
            Ok(permit) => permit,
            Err(_) => return PageOutcome::Stopped,
        },
    };
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return PageOutcome::Stopped;
    }
    let table = Arc::clone(&spec.table);
    let table_id = spec.table_id;
    let pk = pk.to_owned();
    let after_sk = after_sk.to_owned();
    let stopped = Arc::clone(stopped);
    let counter = Arc::clone(&spec.poll_counter);
    let res = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A queued blocking task may start after its poller's deadline. Do not
        // admit that query, even if another subscriber still retains the poller.
        if stopped.load(Ordering::Acquire)
            || deadline.is_some_and(|deadline| Instant::now() >= deadline)
        {
            return None;
        }
        counter.fetch_add(1, Ordering::Relaxed);
        Some(poll_pubsub_stripe(
            table.as_ref(),
            table_id,
            &pk,
            &after_sk,
            PUBSUB_QUERY_LIMIT,
        ))
    })
    .await;
    match res {
        Ok(Some(Ok(events))) => PageOutcome::Page(events),
        Ok(None) => PageOutcome::Stopped,
        Ok(Some(Err(err))) if err.is_backpressure() => PageOutcome::Backpressure,
        Ok(Some(Err(_))) | Err(_) => PageOutcome::Failed,
    }
}
