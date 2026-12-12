//! Shared synchronization primitives, vote tracking, bounded peer queues, and lifecycle state.

use super::MAX_PEER_QUEUE;
use crate::{ReplState, ReplicatedLog};
use contracts::replication::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, ReadFenceRequest, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, StampDescriptorFormatRequest, SupersedeDescriptorsRequest,
};
use model::{OrderedMutex, lock_order};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fences for quorum votes/queues.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) const LIFECYCLE_LOCK_LEVEL: u8 = 7;
pub(super) const CURSOR_LOCK_LEVEL: u8 = 8;

pub(super) struct VoteState {
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    lock: Mutex<Votes>,
    changed: Condvar,
    poisoned: AtomicBool,
}

struct Votes {
    successes: usize,
    in_flight: usize,
    stale_term: Option<AuthorityTerm>,
}

impl VoteState {
    pub(super) fn new(peer_count: usize) -> Arc<Self> {
        Arc::new(Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            lock: Mutex::new(Votes {
                successes: 1, // Local Primary is already counted (durable or active).
                in_flight: peer_count,
                stale_term: None,
            }),
            changed: Condvar::new(),
            poisoned: AtomicBool::new(false),
        })
    }

    pub(super) fn record_success(&self) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.successes += 1;
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_failure(&self) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_stale_term(&self, current_term: AuthorityTerm) {
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            self.changed.notify_all();
            return;
        };
        guard.stale_term = Some(match guard.stale_term {
            Some(prev) => prev.max(current_term),
            None => current_term,
        });
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn wait(&self, quorum: usize, timeout: Duration) -> VoteOutcome {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.lock.lock() else {
            self.poisoned.store(true, Ordering::Release);
            return VoteOutcome::Poisoned;
        };
        loop {
            if self.poisoned.load(Ordering::Acquire) {
                return VoteOutcome::Poisoned;
            }
            if let Some(term) = guard.stale_term {
                return VoteOutcome::StaleTerm(term);
            }
            if guard.successes >= quorum {
                return VoteOutcome::QuorumReached;
            }
            if guard.successes + guard.in_flight < quorum {
                return VoteOutcome::QuorumLost;
            }
            let now = Instant::now();
            if now >= deadline {
                return VoteOutcome::TimedOut;
            }
            let Ok((next, _)) = self
                .changed
                .wait_timeout(guard, deadline.saturating_duration_since(now))
            else {
                self.poisoned.store(true, Ordering::Release);
                return VoteOutcome::Poisoned;
            };
            guard = next;
        }
    }
}

pub(super) enum VoteOutcome {
    QuorumReached,
    StaleTerm(AuthorityTerm),
    QuorumLost,
    TimedOut,
    Poisoned,
}

pub(super) enum PeerCommand {
    Replicate {
        batch: Arc<ReplicatedBatch>,
        votes: Arc<VoteState>,
    },
    ReadFence {
        request: ReadFenceRequest,
        votes: Arc<VoteState>,
    },
    SupersedeDescriptors {
        request: Arc<SupersedeDescriptorsRequest>,
        votes: Arc<VoteState>,
    },
    StampDescriptorFormat {
        request: StampDescriptorFormatRequest,
        votes: Arc<VoteState>,
        peer_v1_remaining: Arc<AtomicBool>,
    },
    Barrier(Arc<BarrierState>),
    Shutdown,
}

pub(super) struct BarrierState {
    #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for barrier rendezvous.
    remaining: Mutex<usize>,
    done: Condvar,
}

impl BarrierState {
    pub(super) fn new(count: usize) -> Arc<Self> {
        Arc::new(Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for barrier rendezvous.
            remaining: Mutex::new(count),
            done: Condvar::new(),
        })
    }

    pub(super) fn arrive(&self) {
        let Ok(mut guard) = self.remaining.lock() else {
            self.done.notify_all();
            return;
        };
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            self.done.notify_all();
        }
    }

    pub(super) fn wait_until(&self, deadline: Instant) {
        let Ok(mut guard) = self.remaining.lock() else {
            return;
        };
        while *guard > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let Ok((next, _)) = self
                .done
                .wait_timeout(guard, deadline.saturating_duration_since(now))
            else {
                break;
            };
            guard = next;
        }
    }
}

pub(super) struct LifecycleState {
    pub(super) draining: bool,
    pub(super) in_flight: usize,
}

/// RAII guard keeping [`super::QuorumCoordinator::planned_step_down`] waiting until an admitted batch settles.
pub struct BatchGuard {
    pub(super) shared: Arc<SharedState>,
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let Ok(mut guard) = self.shared.lifecycle.state.lock() else {
            self.shared.fence_poisoned();
            self.shared.lifecycle.changed.notify_all();
            return;
        };
        guard.in_flight = guard.in_flight.saturating_sub(1);
        if guard.in_flight == 0 {
            self.shared.lifecycle.changed.notify_all();
        }
    }
}

pub(super) struct PeerQueue {
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    items: Mutex<VecDeque<PeerCommand>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl PeerQueue {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            items: Mutex::new(VecDeque::with_capacity(MAX_PEER_QUEUE)),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
        })
    }

    pub(super) fn try_push(&self, command: PeerCommand) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut queue) = self.items.lock() else {
            self.closed.store(true, Ordering::Release);
            return false;
        };
        if self.closed.load(Ordering::Acquire) || queue.len() >= MAX_PEER_QUEUE {
            return false;
        }
        queue.push_back(command);
        self.ready.notify_one();
        true
    }

    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let Ok(mut queue) = self.items.lock() else {
            self.ready.notify_all();
            return;
        };
        // Wake any still-queued callers immediately as failed before pushing Shutdown.
        while let Some(cmd) = queue.pop_front() {
            match cmd {
                PeerCommand::Replicate { votes, .. }
                | PeerCommand::ReadFence { votes, .. }
                | PeerCommand::SupersedeDescriptors { votes, .. }
                | PeerCommand::StampDescriptorFormat { votes, .. } => {
                    votes.record_failure();
                }
                PeerCommand::Barrier(barrier) => barrier.arrive(),
                PeerCommand::Shutdown => {}
            }
        }
        queue.push_back(PeerCommand::Shutdown);
        self.ready.notify_all();
    }

    pub(super) fn pop_blocking(&self) -> PeerCommand {
        let Ok(mut queue) = self.items.lock() else {
            self.closed.store(true, Ordering::Release);
            return PeerCommand::Shutdown;
        };
        loop {
            if let Some(cmd) = queue.pop_front() {
                return cmd;
            }
            let Ok(next) = self.ready.wait(queue) else {
                self.closed.store(true, Ordering::Release);
                return PeerCommand::Shutdown;
            };
            queue = next;
        }
    }

    pub(super) fn drain_contiguous_replicates(
        &self,
        first: &ReplicatedBatch,
    ) -> Vec<(Arc<ReplicatedBatch>, Arc<VoteState>)> {
        let mut drained = Vec::new();
        let Ok(mut queue) = self.items.lock() else {
            return drained;
        };
        let mut cur_tail = first.last_order();
        let mut cur_entries = first.entries.len();
        let mut cur_bytes: usize = first.entries.iter().map(|e| e.payload.len()).sum();

        while let Some(PeerCommand::Replicate { batch, .. }) = queue.front() {
            let next_bytes: usize = batch.entries.iter().map(|e| e.payload.len()).sum();
            let can_merge = batch.group == first.group
                && batch.term == first.term
                && batch.leader == first.leader
                && batch.entry_term == first.entry_term
                && batch.prev_term == first.entry_term
                && batch.prev_order == cur_tail
                && cur_entries.saturating_add(batch.entries.len()) <= MAX_BATCH_ENTRIES
                && cur_bytes.saturating_add(next_bytes) <= MAX_BATCH_BYTES;
            if !can_merge {
                break;
            }
            let Some(PeerCommand::Replicate { batch, votes }) = queue.pop_front() else {
                break;
            };
            cur_tail = batch.last_order();
            cur_entries += batch.entries.len();
            cur_bytes += next_bytes;
            drained.push((batch, votes));
        }
        drained
    }
}

pub(super) struct PeerTrack {
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) reachable: AtomicBool,
    pub(super) durable_order: AtomicU64,
    pub(super) queue: Arc<PeerQueue>,
}

pub(super) struct QuorumIdentity {
    pub(super) group: ReplicaGroupId,
    pub(super) replica: ReplicaId,
    pub(super) term: AuthorityTerm,
    pub(super) quorum: usize,
    pub(super) rpc_timeout: Duration,
}

pub(super) struct QuorumStorage {
    pub(super) state: Arc<ReplState>,
    pub(super) log: Arc<ReplicatedLog>,
}

pub(super) struct QuorumProgress {
    pub(super) current_term: AtomicU64,
    pub(super) committed_order: AtomicU64,
    pub(super) stepped_down: AtomicBool,
    pub(super) fenced: AtomicBool,
}

pub(super) struct QuorumLifecycle {
    pub(super) state: OrderedMutex<LIFECYCLE_LOCK_LEVEL, LifecycleState>,
    pub(super) changed: Condvar,
    pub(super) last_cursor: OrderedMutex<CURSOR_LOCK_LEVEL, (u64, AuthorityTerm)>,
}

pub(super) struct SharedState {
    pub(super) identity: QuorumIdentity,
    pub(super) storage: QuorumStorage,
    pub(super) progress: QuorumProgress,
    pub(super) lifecycle: QuorumLifecycle,
    pub(super) peers: Vec<Arc<PeerTrack>>,
}

impl SharedState {
    pub(super) fn fence_poisoned(&self) {
        self.progress.fenced.store(true, Ordering::Release);
        self.progress.stepped_down.store(true, Ordering::Release);
    }

    pub(super) fn handle_stale_term(&self, higher_term: AuthorityTerm) {
        if higher_term <= self.identity.term {
            return;
        }
        self.progress.stepped_down.store(true, Ordering::Release);
        self.progress
            .current_term
            .fetch_max(higher_term.get(), Ordering::AcqRel);
        if self.storage.state.advance_term(higher_term).is_err() {
            self.fence_poisoned();
        }
    }

    pub(super) fn is_deposed(&self) -> bool {
        self.progress.fenced.load(Ordering::Acquire)
            || self.progress.stepped_down.load(Ordering::Acquire)
            || self.progress.current_term.load(Ordering::Acquire) > self.identity.term.get()
    }

    pub(super) fn is_draining(&self) -> bool {
        let Ok(guard) = self.lifecycle.state.lock() else {
            self.fence_poisoned();
            return true;
        };
        guard.draining
    }

    pub(super) fn wait_lifecycle_timeout<'a>(
        &self,
        guard: model::OrderedMutexGuard<'a, LIFECYCLE_LOCK_LEVEL, LifecycleState>,
        timeout: Duration,
    ) -> std::sync::LockResult<(
        model::OrderedMutexGuard<'a, LIFECYCLE_LOCK_LEVEL, LifecycleState>,
        std::sync::WaitTimeoutResult,
    )> {
        lock_order::wait_timeout(&self.lifecycle.changed, guard, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{create_store, grp_id, memory_log, rep_id};
    use crate::{QuorumConfig, QuorumCoordinator};
    use model::Error;
    use std::thread;
    use volume::Limits;

    #[test]
    fn quorum_lifecycle_lock_poison_fences_fail_closed() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(dir.path(), "quorum-poison.img", 64 << 20, Limits::default())?;
        let state = Arc::new(ReplState::new(store.clone()));
        let (_journal, log) = memory_log(&dir.path().join("catchup"), store, grp_id(1), rep_id(2))?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(grp_id(1), rep_id(2), AuthorityTerm(1)),
            vec![],
            state,
            log,
        )?;
        let shared = coord.shared_for_test().clone();
        assert!(
            thread::spawn(move || {
                let _guard = shared.lifecycle.state.lock().unwrap();
                panic!("poison");
            })
            .join()
            .is_err()
        );
        assert!(matches!(
            coord.begin_batch_guard(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(
            coord.is_stepped_down()
                && coord
                    .shared_for_test()
                    .progress
                    .fenced
                    .load(Ordering::Acquire)
        );
        assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));
        Ok(())
    }

    #[test]
    fn handle_stale_term_fences_fail_closed_when_advance_term_fails() -> model::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "quorum-stale-term-err.img",
            64 << 20,
            Limits::default(),
        )?;
        let state = Arc::new(ReplState::new(store.clone()));
        let (_journal, log) = memory_log(
            &dir.path().join("catchup"),
            store.clone(),
            grp_id(1),
            rep_id(2),
        )?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(grp_id(1), rep_id(2), AuthorityTerm(1)),
            vec![],
            state,
            log,
        )?;
        let shared = coord.shared_for_test();
        assert!(!shared.progress.fenced.load(Ordering::Acquire));

        // Remove persisted replication metadata so `ReplState::advance_term` returns `Err`.
        store.transaction(|tx| {
            tx.delete(crate::META_KEY)?;
            Ok(())
        })?;

        shared.handle_stale_term(AuthorityTerm(5));

        assert!(
            shared.progress.fenced.load(Ordering::Acquire),
            "failed advance_term must fence coordinator fail-closed immediately"
        );
        assert!(shared.progress.stepped_down.load(Ordering::Acquire));
        assert_eq!(shared.progress.current_term.load(Ordering::Acquire), 5);
        assert!(matches!(coord.begin_batch(), Err(Error::Conflict(_))));
        Ok(())
    }
}
