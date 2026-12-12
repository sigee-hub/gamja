//! Quorum batch replication dispatch, vote tracking, read fence, and commit settlement.

use super::{
    QuorumCoordinator,
    state::{BatchGuard, PeerCommand, VoteOutcome, VoteState},
};
use contracts::replication::{
    AuthorityTerm, ReadFenceRequest, ReplicatedBatch, ReplicatedEntry,
    StampDescriptorFormatRequest, SupersedeDescriptor, SupersedeDescriptorsRequest,
};
use model::{Error, Result};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Result of replicating the v2 descriptor format stamp across the quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampQuorumOutcome {
    /// Majority quorum durably recorded the v2 format stamp.
    Reached,
    /// Quorum could not be reached because at least one reachable peer still holds v1 slots.
    PeersHaveV1Slots,
}

impl QuorumCoordinator {
    /// Pre-write authority check invoked BEFORE local disk durability in `Runtime::dispatch_batch`.
    /// Cleanly returns `Error::Conflict` if this Primary has stepped down or is draining.
    pub fn begin_batch(&self) -> Result<AuthorityTerm> {
        if self.shared.is_deposed() || self.shared.is_draining() {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) stepped down; current term is {}",
                    self.shared.identity.term,
                    self.current_term()
                )
                .into(),
            ));
        }
        Ok(self.shared.identity.term)
    }

    /// Pre-write authority check returning an RAII guard that keeps `planned_step_down`
    /// waiting until the admitted batch settles.
    pub fn begin_batch_guard(&self) -> Result<(AuthorityTerm, BatchGuard)> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() || lifecycle.draining {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) stepped down; current term is {}",
                    self.shared.identity.term,
                    self.current_term()
                )
                .into(),
            ));
        }
        lifecycle.in_flight += 1;
        Ok((
            self.shared.identity.term,
            BatchGuard {
                shared: self.shared.clone(),
            },
        ))
    }

    /// Construct a contiguous [`ReplicatedBatch`] from locally durable primary entries and
    /// replicate it across the Tier 1 quorum.
    pub fn replicate_entries(&self, entries: Vec<ReplicatedEntry>) -> Result<()> {
        let (prev_order, prev_term) = {
            let guard = self
                .shared
                .lifecycle
                .last_cursor
                .lock()
                .map_err(|_| Error::OutcomeUnknown("quorum cursor lock poisoned".into()))?;
            *guard
        };
        let batch = ReplicatedBatch {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            prev_order,
            prev_term,
            entry_term: self.shared.identity.term,
            leader_commit: self.shared.progress.committed_order.load(Ordering::Acquire),
            entries,
        };
        self.replicate_batch(batch)
    }

    /// Replicate `batch` (already durable in the local approval journal) in parallel to
    /// `r - 1` followers, returning `Ok(())` once `1 + accepted >= q` and the committed
    /// entries are archived.
    ///
    /// Nothing is archived before quorum: the archive holds committed entries only, derived
    /// from the journal by [`crate::ReplicatedLog::archive_through`].
    pub fn replicate_batch(&self, batch: ReplicatedBatch) -> Result<()> {
        self.validate_batch_identity(&batch)?;
        let _in_flight = self.enter_replication_in_flight()?;

        let last_order = batch.last_order();
        let batch_term = batch.term;

        if self.shared.identity.quorum > 1 && !self.shared.peers.is_empty() {
            let shared_batch = Arc::new(batch);
            let votes = self.fan_out_votes(|votes| PeerCommand::Replicate {
                batch: shared_batch.clone(),
                votes,
            });
            self.settle_votes(&votes, QuorumRound::Replicate)?;
        }
        self.shared
            .storage
            .log
            .archive_through(last_order)
            .map_err(|error| {
                Error::OutcomeUnknown(
                    format!("Tier 1 batch committed but archiving it failed: {error}").into(),
                )
            })?;
        self.advance_committed(last_order, batch_term);
        Ok(())
    }

    /// Execute a linearizable quorum read fence (no disk sync on peers).
    /// Returns `Ok(())` once `1 + confirmed >= q`; steps down and returns `Conflict` on `StaleTerm`.
    ///
    /// The fence is admitted under the lifecycle lock exactly like a write batch: a fence
    /// admitted after `planned_step_down` started draining fails with `Conflict`, and an
    /// admitted fence stays counted in `in_flight` until its quorum round settles, so
    /// step-down can neither queue its handoff barrier ahead of the fence's RPCs nor
    /// finalize while the fence may still confirm this primary's lease.
    pub fn read_fence(&self, read_order: u64) -> Result<()> {
        let (_term, _in_flight) = self.begin_batch_guard()?;
        if self.shared.identity.quorum <= 1 || self.shared.peers.is_empty() {
            return Ok(());
        }
        let request = ReadFenceRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            // The read index is never above the commit index: followers adopt it as committed.
            read_order: read_order
                .min(self.shared.progress.committed_order.load(Ordering::Acquire)),
        };
        request.validate()?;
        let votes = self.fan_out_votes(|votes| PeerCommand::ReadFence { request, votes });
        self.settle_read_fence_votes(&votes)
    }

    /// Replicate a batch of replace-at-slot `SupersedeDescriptor` commands to a quorum without
    /// consuming any free journal ring slots.
    pub fn replicate_supersede_descriptors(
        &self,
        commands: Vec<SupersedeDescriptor>,
    ) -> Result<()> {
        let (_term, _in_flight) = self.begin_batch_guard()?;
        let request = SupersedeDescriptorsRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            commands,
        };
        request.validate()?;
        if self.shared.identity.quorum <= 1 || self.shared.peers.is_empty() {
            return Ok(());
        }
        let shared_req = Arc::new(request);
        let votes = self.fan_out_votes(|votes| PeerCommand::SupersedeDescriptors {
            request: Arc::clone(&shared_req),
            votes,
        });
        self.settle_votes(&votes, QuorumRound::Replicate)
    }

    /// Replicate the separate v2 descriptor format stamp write across the quorum.
    pub fn replicate_stamp_descriptor_format(&self, shard_id: u32) -> Result<StampQuorumOutcome> {
        let (_term, _in_flight) = self.begin_batch_guard()?;
        let request = StampDescriptorFormatRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            shard_id,
            through_order: self.committed_order(),
        };
        request.validate()?;
        if self.shared.identity.quorum <= 1 || self.shared.peers.is_empty() {
            return Ok(StampQuorumOutcome::Reached);
        }
        let peer_v1_remaining = Arc::new(AtomicBool::new(false));
        let votes = self.fan_out_votes(|votes| PeerCommand::StampDescriptorFormat {
            request,
            votes,
            peer_v1_remaining: Arc::clone(&peer_v1_remaining),
        });
        let outcome = votes.wait(
            self.shared.identity.quorum,
            self.shared.identity.rpc_timeout,
        );
        match outcome {
            VoteOutcome::QuorumReached => Ok(StampQuorumOutcome::Reached),
            VoteOutcome::StaleTerm(higher) => {
                self.shared.handle_stale_term(higher);
                Err(Error::Conflict(
                    format!(
                        "Tier 1 primary (term {}) deposed by higher term {higher}",
                        self.shared.identity.term
                    )
                    .into(),
                ))
            }
            VoteOutcome::Poisoned => {
                self.shared.fence_poisoned();
                Err(Error::OutcomeUnknown(
                    "Tier 1 quorum vote lock poisoned".into(),
                ))
            }
            VoteOutcome::QuorumLost | VoteOutcome::TimedOut
                if peer_v1_remaining.load(Ordering::Acquire) =>
            {
                Ok(StampQuorumOutcome::PeersHaveV1Slots)
            }
            VoteOutcome::QuorumLost | VoteOutcome::TimedOut => Err(Error::OutcomeUnknown(
                format!(
                    "Tier 1 quorum unreachable for descriptor format stamp (need {} of {})",
                    self.shared.identity.quorum,
                    1 + self.shared.peers.len()
                )
                .into(),
            )),
        }
    }

    fn validate_batch_identity(&self, batch: &ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        if batch.group != self.shared.identity.group
            || batch.term != self.shared.identity.term
            || batch.entry_term != self.shared.identity.term
            || batch.leader != self.shared.identity.replica
        {
            return Err(Error::InvalidArgument(
                "ReplicatedBatch identity does not match QuorumCoordinator".into(),
            ));
        }
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        Ok(())
    }

    fn enter_replication_in_flight(&self) -> Result<BatchGuard> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        lifecycle.in_flight += 1;
        Ok(BatchGuard {
            shared: self.shared.clone(),
        })
    }

    fn fan_out_votes(
        &self,
        mut build_cmd: impl FnMut(Arc<VoteState>) -> PeerCommand,
    ) -> Arc<VoteState> {
        let votes = VoteState::new(self.shared.peers.len());
        for peer in &self.shared.peers {
            let queued = peer.queue.try_push(build_cmd(votes.clone()));
            if !queued {
                peer.reachable.store(false, Ordering::Release);
                votes.record_failure();
            }
        }
        votes
    }

    fn settle_read_fence_votes(&self, votes: &VoteState) -> Result<()> {
        self.settle_votes(votes, QuorumRound::ReadFence)
    }

    /// Wait for `votes` and apply the single vote-outcome policy: step down on a
    /// higher term, fence on a poisoned vote, and report [`QuorumRound::failure`].
    fn settle_votes(&self, votes: &VoteState, round: QuorumRound) -> Result<()> {
        let outcome = votes.wait(
            self.shared.identity.quorum,
            self.shared.identity.rpc_timeout,
        );
        match outcome {
            VoteOutcome::StaleTerm(higher) => self.shared.handle_stale_term(higher),
            VoteOutcome::Poisoned => self.shared.fence_poisoned(),
            VoteOutcome::QuorumReached | VoteOutcome::QuorumLost | VoteOutcome::TimedOut => {}
        }
        match round.failure(
            &outcome,
            self.shared.identity.term,
            self.shared.identity.quorum,
            1 + self.shared.peers.len(),
        ) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn advance_committed(&self, last_order: u64, term: AuthorityTerm) {
        match self.shared.lifecycle.last_cursor.lock() {
            Ok(mut cursor) => {
                if last_order > cursor.0 {
                    *cursor = (last_order, term);
                }
            }
            Err(_) => {
                self.shared.fence_poisoned();
                return;
            }
        }
        self.shared
            .progress
            .committed_order
            .fetch_max(last_order, Ordering::AcqRel);
    }
}

/// What a quorum round asked the followers to establish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuorumRound {
    /// Replicate locally durable entries.
    Replicate,
    /// Confirm leadership for a linearizable read.
    ReadFence,
}

impl QuorumRound {
    /// The single vote-outcome -> [`Error`] mapping; `None` when quorum was reached.
    ///
    /// The vote outcome names what went wrong; the round decides the kind:
    /// * `Replicate`: the entries are already durable on this primary and may
    ///   have reached some followers, so a failed round leaves the write's
    ///   outcome unknown ([`Error::OutcomeUnknown`]).
    /// * `ReadFence`: the round has no side effect. Leadership was not confirmed,
    ///   so the read is refused (fail closed) with a definite [`Error::Conflict`]
    ///   the caller may retry against the current primary.
    ///
    /// A poisoned vote fences the coordinator, so both rounds report it as
    /// [`Error::OutcomeUnknown`]. Message texts are unchanged from the per-round
    /// mappings this replaces.
    fn failure(
        self,
        outcome: &VoteOutcome,
        term: AuthorityTerm,
        quorum: usize,
        members: usize,
    ) -> Option<Error> {
        let read = self == Self::ReadFence;
        let message = match outcome {
            VoteOutcome::QuorumReached => return None,
            VoteOutcome::Poisoned => {
                return Some(Error::OutcomeUnknown(if read {
                    "Tier 1 read fence vote lock poisoned".into()
                } else {
                    "Tier 1 quorum vote lock poisoned".into()
                }));
            }
            VoteOutcome::StaleTerm(higher) if read => {
                format!("Tier 1 primary (term {term}) deposed during read fence by term {higher}")
                    .into()
            }
            VoteOutcome::StaleTerm(higher) => {
                format!("Tier 1 primary (term {term}) deposed by higher term {higher}").into()
            }
            VoteOutcome::QuorumLost if read => {
                format!("Tier 1 read fence lost quorum (need {quorum} of {members})").into()
            }
            VoteOutcome::QuorumLost => {
                format!("Tier 1 quorum unreachable (need {quorum} of {members})").into()
            }
            VoteOutcome::TimedOut if read => "Tier 1 read fence timed out".into(),
            VoteOutcome::TimedOut => "Tier 1 quorum replication timed out".into(),
        };
        Some(match self {
            Self::Replicate => Error::OutcomeUnknown(message),
            Self::ReadFence => Error::Conflict(message),
        })
    }
}

#[cfg(test)]
mod round_tests {
    use super::*;
    use model::ErrorKind;

    fn outcomes() -> [VoteOutcome; 5] {
        [
            VoteOutcome::QuorumReached,
            VoteOutcome::StaleTerm(AuthorityTerm(9)),
            VoteOutcome::QuorumLost,
            VoteOutcome::TimedOut,
            VoteOutcome::Poisoned,
        ]
    }

    fn failure(round: QuorumRound, outcome: &VoteOutcome) -> Option<Error> {
        round.failure(outcome, AuthorityTerm(4), 2, 3)
    }

    #[test]
    fn quorum_reached_is_the_only_success_for_either_round() {
        for round in [QuorumRound::Replicate, QuorumRound::ReadFence] {
            for outcome in outcomes() {
                let reached = matches!(outcome, VoteOutcome::QuorumReached);
                assert_eq!(failure(round, &outcome).is_none(), reached);
            }
        }
    }

    #[test]
    fn a_failed_replicate_round_is_always_indeterminate() {
        for outcome in outcomes() {
            if let Some(error) = failure(QuorumRound::Replicate, &outcome) {
                assert_eq!(error.kind(), ErrorKind::OutcomeUnknown, "{error}");
            }
        }
    }

    #[test]
    fn a_failed_read_fence_refuses_the_read() {
        for outcome in outcomes() {
            let Some(error) = failure(QuorumRound::ReadFence, &outcome) else {
                continue;
            };
            let expected = if matches!(outcome, VoteOutcome::Poisoned) {
                ErrorKind::OutcomeUnknown
            } else {
                ErrorKind::Conflict
            };
            assert_eq!(error.kind(), expected, "{error}");
        }
    }

    #[test]
    fn round_failure_texts_are_unchanged() {
        let text = |round, outcome: VoteOutcome| {
            failure(round, &outcome)
                .and_then(|error| error.message().map(str::to_owned))
                .unwrap_or_default()
        };
        let cases = [
            (
                QuorumRound::Replicate,
                VoteOutcome::StaleTerm(AuthorityTerm(9)),
                "Tier 1 primary (term 4) deposed by higher term 9",
            ),
            (
                QuorumRound::ReadFence,
                VoteOutcome::StaleTerm(AuthorityTerm(9)),
                "Tier 1 primary (term 4) deposed during read fence by term 9",
            ),
            (
                QuorumRound::Replicate,
                VoteOutcome::QuorumLost,
                "Tier 1 quorum unreachable (need 2 of 3)",
            ),
            (
                QuorumRound::ReadFence,
                VoteOutcome::QuorumLost,
                "Tier 1 read fence lost quorum (need 2 of 3)",
            ),
            (
                QuorumRound::Replicate,
                VoteOutcome::TimedOut,
                "Tier 1 quorum replication timed out",
            ),
            (
                QuorumRound::ReadFence,
                VoteOutcome::TimedOut,
                "Tier 1 read fence timed out",
            ),
            (
                QuorumRound::Replicate,
                VoteOutcome::Poisoned,
                "Tier 1 quorum vote lock poisoned",
            ),
            (
                QuorumRound::ReadFence,
                VoteOutcome::Poisoned,
                "Tier 1 read fence vote lock poisoned",
            ),
        ];
        for (round, outcome, expected) in cases {
            assert_eq!(text(round, outcome), expected);
        }
    }
}
