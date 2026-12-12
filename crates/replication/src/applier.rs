//! Tier 1 `QuorumReplica` implementation for deterministic follower apply,
//! monotonic authority term fencing, `ReadFence`, and `FetchLog` catch-up sync.

use super::{
    ApprovalApplyPort, CatchupLog, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
    ReplicatedLog,
};
use contracts::agent::PromoteTermRequest;
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogRequest, LogCursor, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
    QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply,
    ReplicatedBatch, encode_shard_route,
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::{Arc, Weak};
use volume::journal::approval::{ApprovalJournal, ReplicatedRecord};

const MAX_CHECKPOINT_RETRIES: usize = 8;

/// Summary returned by [`ReplicaApplier::catch_up_from`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchupReport {
    pub applied_batches: u64,
    pub applied_entries: u64,
    pub durable_order: u64,
    pub term: AuthorityTerm,
}

/// Callback invoked when a strictly higher authority term forces step-down.
pub type StepDownHook = Arc<dyn Fn(AuthorityTerm) + Send + Sync>;

/// Deterministic Tier 1 follower applier and `QuorumReplica` RPC handler.
///
/// Can be mounted on both Followers (applying replicated batches from the Primary)
/// and on the Primary (serving `FetchLog` to recovering followers and stepping down
/// if a higher-term `ReplicateBatch` or `ReadFence` arrives).
pub struct ReplicaApplier {
    group: ReplicaGroupId,
    replica: ReplicaId,
    /// Keeps the approval runtime alive; [`ReplicatedLog`] only holds it weakly.
    runtime: Arc<dyn ApprovalApplyPort>,
    state: Arc<ReplState>,
    log: Arc<ReplicatedLog>,
    coordinator: Mutex<Option<Weak<QuorumCoordinator>>>,
    on_step_down: Mutex<Option<StepDownHook>>,
    /// Serializes log mutation and holds the prefix proven to match the current term's leader.
    apply_lock: Mutex<LeaderMatch>,
}

/// The longest log prefix this replica has proven identical to the leader of `term`.
///
/// A leader's commit index is only safe to adopt within this prefix: below it every entry is the
/// leader's own, so committing there can never make a deposed entry visible.
#[derive(Clone, Copy, Debug, Default)]
struct LeaderMatch {
    term: AuthorityTerm,
    order: u64,
}

impl LeaderMatch {
    fn record(&mut self, term: AuthorityTerm, order: u64) {
        if self.term != term {
            *self = Self { term, order };
        } else {
            self.order = self.order.max(order);
        }
    }

    fn through(self, term: AuthorityTerm, leader_commit: u64) -> Option<u64> {
        (self.term == term).then(|| leader_commit.min(self.order))
    }
}

impl ReplicaApplier {
    pub fn new(
        group: ReplicaGroupId,
        replica: ReplicaId,
        runtime: Arc<dyn ApprovalApplyPort>,
        state: Arc<ReplState>,
        catchup: Arc<CatchupLog>,
    ) -> Result<Self> {
        let log = ReplicatedLog::new(group, replica, &runtime, catchup)?;
        state.ensure_meta(group, replica, AuthorityTerm::ZERO)?;
        // Re-project any committed prefix already present in the archive after a restart before checkpoint.
        let committed_floor = log.committed_floor()?.min(runtime.last_order());
        if committed_floor > runtime.projected_order() {
            log.commit_through(committed_floor)?;
        }
        Ok(Self {
            group,
            replica,
            runtime,
            state,
            log,
            coordinator: Mutex::new(None),
            on_step_down: Mutex::new(None),
            apply_lock: Mutex::new(LeaderMatch::default()),
        })
    }

    /// Optionally link a local Primary [`QuorumCoordinator`] via a `Weak` handle so
    /// incoming higher-term RPCs step down leadership immediately and `FetchLog` reports
    /// the live `committed_order`.
    pub fn attach_coordinator(&self, coordinator: &Arc<QuorumCoordinator>) {
        *self.coordinator.lock() = Some(Arc::downgrade(coordinator));
    }

    /// Register a callback invoked whenever a strictly higher authority term deposes leadership.
    pub fn set_step_down_hook(&self, hook: StepDownHook) {
        *self.on_step_down.lock() = Some(hook);
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.group
    }

    pub fn current_term(&self) -> Result<AuthorityTerm> {
        Ok(self
            .state
            .load_meta()?
            .map_or(AuthorityTerm::ZERO, |m| m.current_term))
    }

    pub fn applied_order(&self) -> u64 {
        self.runtime.last_order()
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    /// Raft up-to-date cursor of this replica's last durable entry (creation term, order).
    pub fn last_log(&self) -> LogCursor {
        LogCursor::new(
            AuthorityTerm(self.runtime.last_term()),
            self.runtime.last_order(),
        )
    }

    /// The replicated log this replica applies to and ships from.
    pub fn replicated_log(&self) -> &Arc<ReplicatedLog> {
        &self.log
    }

    /// Durably adopt a strictly higher authority `term` observed from a peer (clearing this
    /// replica's vote for the old term) and depose any attached lower-term coordinator.
    pub fn observe_term(&self, term: AuthorityTerm) -> Result<AuthorityTerm> {
        term.validate()?;
        let _guard = self.apply_lock.lock();
        let meta = self.state.advance_term(term)?;
        self.notify_step_down(meta.current_term);
        Ok(meta.current_term)
    }

    /// Highest order known committed: the local committed floor, or the attached leader's.
    pub fn committed_order(&self) -> u64 {
        let local = self.log.committed_floor().unwrap_or(0);
        self.coordinator_ref()
            .map_or(local, |coord| local.max(coord.committed_order()))
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.state
    }

    /// Commit this replica as the owner of `new_term`, verifying that its durable applied order
    /// meets `min_required_order` BEFORE persisting anything.
    ///
    /// `new_term` must either be strictly higher than the durable `current_term` (the term is then
    /// claimed by recording this replica's own vote for it) or equal to it with this replica's
    /// vote already cast for itself (an election it won). Any other equal term belongs to, or may
    /// still be granted to, another candidate and is rejected as stale, so no two replicas can
    /// both commit leadership of one term.
    ///
    /// On success, `ReplMeta.current_term` is durably `new_term` with `voted_for = self`, any
    /// attached lower-term `QuorumCoordinator` is stepped down, and the durable order is returned.
    /// Nothing is committed here: the held tail commits only through quorum on this term's
    /// leadership barrier (see [`QuorumCoordinator::new`]).
    pub fn promote_to_term(&self, new_term: AuthorityTerm, min_required_order: u64) -> Result<u64> {
        new_term.validate()?;
        let _guard = self.apply_lock.lock();

        let meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        let owns_term = new_term == meta.current_term && meta.voted_for == Some(self.replica);
        if new_term < meta.current_term || (new_term == meta.current_term && !owns_term) {
            return Err(PromoteTermRequest::stale_term_error(
                new_term,
                meta.current_term,
            ));
        }

        let durable_order = self.runtime.last_order();
        if durable_order < min_required_order {
            return Err(Error::Conflict(format!(
                "replica durable order {durable_order} lags behind required order {min_required_order}"
            ).into()));
        }

        if !owns_term {
            let (_, granted) = self.state.cast_vote(new_term, self.replica, true)?;
            if !granted {
                return Err(PromoteTermRequest::stale_term_error(
                    new_term,
                    meta.current_term,
                ));
            }
        }
        self.notify_step_down(new_term);
        Ok(durable_order)
    }

    /// Establish verified Primary leadership for the term this replica owns: build a
    /// [`QuorumCoordinator`] at `config.term`, confirm it with a quorum `ReadFence(config.term)`
    /// (fencing any returning stale Primary), and attach it to this applier.
    ///
    /// Fails closed (coordinator shut down, nothing attached) unless this replica durably owns
    /// `config.term` (see [`Self::promote_to_term`]) and the quorum read fence succeeds.
    pub fn assume_leadership(
        &self,
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
    ) -> Result<std::sync::Arc<QuorumCoordinator>> {
        if config.group != self.group || config.replica != self.replica {
            return Err(Error::InvalidArgument(
                "leadership config does not match this replica".into(),
            ));
        }
        let meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if meta.current_term != config.term || meta.voted_for != Some(self.replica) {
            return Err(PromoteTermRequest::stale_term_error(
                config.term,
                meta.current_term,
            ));
        }
        let coordinator =
            QuorumCoordinator::new(config, peers, self.state.clone(), self.log.clone())?;
        if let Err(error) = coordinator.read_fence(self.last_log().order) {
            coordinator.shutdown();
            return Err(error);
        }
        self.attach_coordinator(&coordinator);
        Ok(coordinator)
    }

    /// Pull `leader`'s log after this replica's committed floor via bounded `FetchLog` rounds,
    /// replacing any divergent uncommitted suffix and applying what the leader holds.
    ///
    /// Starting from the committed floor (not the local log end) lets a longer divergent tail
    /// be verified entry by entry and replaced, instead of hiding the leader's entries.
    pub fn catch_up_from(&self, leader: &dyn QuorumReplica) -> Result<CatchupReport> {
        let mut applied_batches = 0u64;
        let mut applied_entries = 0u64;
        let mut last_term = self.current_term()?;
        let mut cursor = self.log.committed_floor()?;

        loop {
            let min_term = self.current_term()?;
            let reply = leader.fetch_log(FetchLogRequest {
                group: self.group,
                requester: self.replica,
                min_term,
                after_order: cursor,
                max_entries: MAX_FETCH_LOG_ENTRIES as u32,
                max_bytes: MAX_FETCH_LOG_BYTES as u32,
            })?;

            if reply.term < min_term {
                return Err(Error::Conflict(
                    format!(
                        "FetchLog leader term {} precedes local term {min_term}",
                        reply.term
                    )
                    .into(),
                ));
            }
            if reply.term > min_term {
                last_term = self.observe_term(reply.term)?;
            }
            if reply.is_cursor_pruned(cursor) {
                return Err(CatchupLog::follower_lags_retained_error(
                    cursor,
                    reply.earliest_retained_order,
                ));
            }
            if reply.batches.is_empty() {
                break;
            }

            let start = cursor;
            for batch in reply.batches {
                let entry_count = batch.entries.len() as u64;
                let before = self.runtime.last_order();
                match self.apply_batch(&batch, Some(reply.term))? {
                    ReplicateReply::Accepted {
                        term,
                        durable_order,
                    } => {
                        last_term = term;
                        cursor = durable_order;
                        if durable_order > before {
                            applied_batches += 1;
                            applied_entries += entry_count;
                        }
                    }
                    ReplicateReply::StaleTerm { current_term } => {
                        return Err(Error::Conflict(
                            format!("catch-up batch rejected by higher local term {current_term}")
                                .into(),
                        ));
                    }
                    ReplicateReply::LogGap {
                        last_durable_order, ..
                    } => {
                        // A divergent suffix was removed: resume from the reported cursor.
                        if last_durable_order >= start {
                            return Err(Error::Conflict(
                                format!(
                                    "catch-up made no progress at local order {last_durable_order}"
                                )
                                .into(),
                            ));
                        }
                        cursor = last_durable_order;
                        break;
                    }
                }
            }
            if cursor == start || (!reply.has_more && cursor > start) {
                break;
            }
        }

        Ok(CatchupReport {
            applied_batches,
            applied_entries,
            durable_order: self.runtime.last_order(),
            term: last_term,
        })
    }

    fn coordinator_ref(&self) -> Option<Arc<QuorumCoordinator>> {
        self.coordinator.lock().as_ref().and_then(Weak::upgrade)
    }

    fn notify_step_down(&self, higher_term: AuthorityTerm) {
        let mut deposed = false;
        if let Some(coord) = self.coordinator_ref()
            && higher_term > coord.term()
        {
            coord.step_down(higher_term);
            deposed = true;
        }
        if deposed && let Some(hook) = self.on_step_down.lock().clone() {
            hook(higher_term);
        }
    }

    fn append_with_checkpoint_retry(&self, records: &[ReplicatedRecord<'_>]) -> Result<()> {
        let mut attempts = 0usize;
        loop {
            match self.runtime.append_replicated_batch(records) {
                Ok(_) => return Ok(()),
                Err(error)
                    if ApprovalJournal::needs_checkpoint(&error)
                        && attempts < MAX_CHECKPOINT_RETRIES =>
                {
                    attempts += 1;
                    let batch_limit = self.runtime.checkpoint_batch_limit();
                    let checkpointed = self.runtime.checkpoint(batch_limit)?;
                    if checkpointed == 0 {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Raft `AppendEntries`: accept `batch` only where this log matches the leader at
    /// `(prev_order, prev_term)`, replacing a conflicting uncommitted suffix.
    fn apply_batch(
        &self,
        batch: &ReplicatedBatch,
        authority_term: Option<AuthorityTerm>,
    ) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.group != self.group {
            return Err(Error::InvalidArgument(
                "replicated batch group mismatch".into(),
            ));
        }
        let rpc_term = authority_term.unwrap_or(batch.term);
        if rpc_term < batch.entry_term {
            return Err(Error::InvalidArgument(
                "authority term precedes replicated batch term".into(),
            ));
        }

        let mut leader_match = self.apply_lock.lock();

        let mut meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;

        if rpc_term < meta.current_term {
            return Ok(ReplicateReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        if rpc_term > meta.current_term {
            meta = self.state.advance_term(rpc_term)?;
            self.notify_step_down(rpc_term);
        }
        let gap = |cursor: LogCursor| ReplicateReply::LogGap {
            term: meta.current_term,
            last_durable_order: cursor.order,
            last_durable_term: cursor.term,
        };

        // Log matching at the predecessor. The committed prefix is identical on every replica
        // (Leader Completeness), so only an uncommitted predecessor needs its term checked.
        let local = self.log.last_log()?;
        if batch.prev_order > local.order {
            return Ok(gap(local));
        }
        let floor = self.log.committed_floor()?;
        if batch.prev_order > floor {
            let held = self.log.term_at(batch.prev_order)?.ok_or_else(|| {
                Error::Corruption("held uncommitted replicated entry has no term".into())
            })?;
            if held != batch.prev_term {
                self.log.truncate_after(batch.prev_order - 1)?;
                return Ok(gap(self.log.last_log()?));
            }
        }

        // Entries this replica already holds are verified against what it actually holds: a
        // different creation term marks a deposed suffix to replace; the same term with
        // different content can never happen and is corruption.
        let mut matched = 0usize;
        let overlap_through = local.order.min(batch.last_order());
        if overlap_through > batch.prev_order {
            for (held_term, held) in self.log.held_entries(batch.prev_order, overlap_through)? {
                if held_term != batch.entry_term {
                    if held.order <= floor {
                        return Err(Error::Corruption(
                            "replicated batch conflicts with a committed log entry".into(),
                        ));
                    }
                    self.log.truncate_after(held.order - 1)?;
                    break;
                }
                if held != batch.entries[matched] {
                    return Err(Error::Corruption(
                        "replicated entry differs from the held entry of the same term".into(),
                    ));
                }
                matched += 1;
            }
        }

        // Commit what the leader committed and this log now provably shares, so checkpointing
        // can free journal space before the append.
        let prefix = batch.prev_order + matched as u64;
        self.log.commit_through(batch.leader_commit.min(prefix))?;

        let wrapped_mutations: Vec<Option<Vec<u8>>> = batch.entries[matched..]
            .iter()
            .map(|entry| {
                (entry.shard_id > 0).then(|| encode_shard_route(entry.shard_id, &entry.mutation))
            })
            .collect();
        let records: Vec<ReplicatedRecord<'_>> = batch.entries[matched..]
            .iter()
            .zip(wrapped_mutations.iter())
            .map(|(entry, wrapped)| ReplicatedRecord {
                order: entry.order,
                epoch: entry.epoch,
                term: batch.entry_term.get(),
                origin_incarnation: entry.origin_incarnation,
                origin_sequence: entry.origin_sequence,
                mutation: wrapped.as_deref().unwrap_or(&entry.mutation),
                payload: entry.payload.as_ref(),
            })
            .collect();
        if !records.is_empty() {
            self.append_with_checkpoint_retry(&records)?;
        }

        let matched_through = batch.last_order();
        leader_match.record(meta.current_term, matched_through);
        self.log
            .commit_through(batch.leader_commit.min(matched_through))?;
        self.runtime.notify_checkpoint_if_needed();

        Ok(ReplicateReply::Accepted {
            term: meta.current_term,
            durable_order: matched_through,
        })
    }
    pub(crate) fn apply_batch_rpc(
        &self,
        batch: &ReplicatedBatch,
        authority_term: Option<AuthorityTerm>,
    ) -> Result<ReplicateReply> {
        self.apply_batch(batch, authority_term)
    }

    pub(crate) fn read_fence_rpc(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("ReadFence group mismatch".into()));
        }
        let leader_match = self.apply_lock.lock();
        let mut meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;

        if request.term < meta.current_term {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        if request.term > meta.current_term {
            meta = self.state.advance_term(request.term)?;
            self.notify_step_down(request.term);
        }
        if let Some(through) = leader_match.through(meta.current_term, request.read_order) {
            self.log.commit_through(through)?;
        }
        let last = self.last_log();
        Ok(ReadFenceReply::Confirmed {
            term: meta.current_term,
            durable_order: last.order,
            durable_term: last.term,
        })
    }

    pub(crate) fn request_vote_rpc(&self, request: VoteRequest) -> Result<VoteReply> {
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("vote request group mismatch".into()));
        }
        let _guard = self.apply_lock.lock();
        let candidate_log = LogCursor::new(request.last_term, request.last_order);
        let up_to_date = crate::election::is_log_up_to_date(candidate_log, self.last_log());
        let (meta, granted) = self
            .state
            .cast_vote(request.term, request.candidate, up_to_date)?;
        self.notify_step_down(meta.current_term);
        Ok(VoteReply {
            term: meta.current_term,
            granted,
        })
    }

    pub(crate) fn with_term_checked<R>(
        &self,
        term: AuthorityTerm,
        on_stale: impl FnOnce(AuthorityTerm) -> Result<R>,
        on_ready: impl FnOnce(AuthorityTerm, &dyn ApprovalApplyPort) -> Result<R>,
    ) -> Result<R> {
        let _guard = self.apply_lock.lock();
        let mut meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if term < meta.current_term {
            return on_stale(meta.current_term);
        }
        if term > meta.current_term {
            meta = self.state.advance_term(term)?;
            self.notify_step_down(term);
        }
        on_ready(meta.current_term, self.runtime.as_ref())
    }
}
