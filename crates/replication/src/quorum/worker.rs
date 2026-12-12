//! Per-peer persistent sender loop, `LogGap` repair, and read-fence RPC execution.
//!
//! A fresh batch is sent as-is. Once a peer reports `LogGap`, everything it is sent comes from
//! one authority, [`crate::ReplicatedLog::read`], starting at the cursor the peer reported:
//! never from the in-memory batch and never from a leader-side guess of the peer's log.

use super::{
    MAX_LOG_GAP_BACKFILL_ROUNDS,
    state::{PeerCommand, PeerTrack, SharedState, VoteState},
};
use contracts::replication::{
    AuthorityTerm, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReplicateReply, ReplicatedBatch, StampDescriptorFormatReply,
    StampDescriptorFormatRequest, SupersedeDescriptorsReply, SupersedeDescriptorsRequest,
};
use model::{Error, ErrorKind};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(super) fn peer_worker_loop(
    shared: Arc<SharedState>,
    track: Arc<PeerTrack>,
    client: Arc<dyn QuorumReplica>,
) {
    loop {
        match track.queue.pop_blocking() {
            PeerCommand::Shutdown => break,
            PeerCommand::Replicate { batch, votes } => {
                let extra = track.queue.drain_contiguous_replicates(&batch);
                if extra.is_empty() {
                    handle_peer_replicate(&shared, &track, client.as_ref(), &batch, &[votes]);
                } else {
                    let mut all_votes = Vec::with_capacity(1 + extra.len());
                    all_votes.push(votes);
                    let total_entries = batch.entries.len()
                        + extra.iter().map(|(b, _)| b.entries.len()).sum::<usize>();
                    let mut merged_entries = Vec::with_capacity(total_entries);
                    merged_entries.extend(batch.entries.iter().cloned());
                    let mut max_leader_commit = batch.leader_commit;
                    for (next_batch, next_votes) in extra {
                        max_leader_commit = max_leader_commit.max(next_batch.leader_commit);
                        merged_entries.extend(next_batch.entries.iter().cloned());
                        all_votes.push(next_votes);
                    }
                    let merged = ReplicatedBatch {
                        group: batch.group,
                        term: batch.term,
                        leader: batch.leader,
                        prev_order: batch.prev_order,
                        prev_term: batch.prev_term,
                        entry_term: batch.entry_term,
                        leader_commit: max_leader_commit,
                        entries: merged_entries,
                    };
                    handle_peer_replicate(&shared, &track, client.as_ref(), &merged, &all_votes);
                }
            }
            PeerCommand::ReadFence { request, votes } => {
                handle_peer_read_fence(&shared, &track, client.as_ref(), request, &votes);
            }
            PeerCommand::SupersedeDescriptors { request, votes } => {
                handle_peer_supersede(&shared, &track, client.as_ref(), &request, &votes);
            }
            PeerCommand::StampDescriptorFormat {
                request,
                votes,
                peer_v1_remaining,
            } => {
                handle_peer_stamp(
                    &shared,
                    &track,
                    client.as_ref(),
                    request,
                    &votes,
                    &peer_v1_remaining,
                );
            }
            PeerCommand::Barrier(barrier) => {
                barrier.arrive();
            }
        }
    }
}

fn handle_peer_replicate(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    batch: &ReplicatedBatch,
    votes_list: &[Arc<VoteState>],
) {
    if shared.is_deposed() {
        for votes in votes_list {
            votes.record_failure();
        }
        return;
    }
    let outcome = match client.replicate_batch(batch) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            track.record_durable(durable_order);
            ShipResult::Shipped
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            ShipResult::StaleTerm(current_term)
        }
        Ok(ReplicateReply::LogGap {
            term,
            last_durable_order,
            ..
        }) => {
            track.reachable.store(true, Ordering::Release);
            if term > batch.term {
                ShipResult::StaleTerm(term)
            } else {
                ship_log(
                    shared,
                    track,
                    client,
                    last_durable_order,
                    batch.last_order(),
                )
            }
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            ShipResult::Failed
        }
    };
    match outcome {
        ShipResult::Shipped => {
            for votes in votes_list {
                votes.record_success();
            }
        }
        ShipResult::StaleTerm(higher) if higher > shared.identity.term => {
            shared.handle_stale_term(higher);
            for votes in votes_list {
                votes.record_stale_term(higher);
            }
        }
        ShipResult::StaleTerm(_) | ShipResult::Failed => {
            for votes in votes_list {
                votes.record_failure();
            }
        }
    }
}

enum ShipResult {
    Shipped,
    StaleTerm(AuthorityTerm),
    Failed,
}

/// Ship this leader's log to a peer from the peer-reported `cursor` until it holds `target`.
///
/// Every batch is read from [`crate::ReplicatedLog::read`] at the peer's current cursor; each
/// `LogGap` reply (the peer removed a divergent suffix, or lags) resets the cursor to what the
/// peer reports, so a follower's deposed tail is replaced rather than skipped.
fn ship_log(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    mut cursor: u64,
    target: u64,
) -> ShipResult {
    for _ in 0..MAX_LOG_GAP_BACKFILL_ROUNDS {
        if cursor >= target {
            return ShipResult::Shipped;
        }
        let Ok(slice) = shared
            .storage
            .log
            .read(cursor, MAX_FETCH_LOG_ENTRIES, MAX_FETCH_LOG_BYTES)
        else {
            return ShipResult::Failed;
        };
        if slice.batches.is_empty() {
            return ShipResult::Failed;
        }
        for mut held in slice.batches {
            held.entries.retain(|entry| entry.order <= target);
            if held.entries.is_empty() {
                break;
            }
            // Re-send under this leader's authority, preserving each entry's creation term and
            // its predecessor cursor so the peer's log matching stays exact.
            let mut held = held.with_authority(shared.identity.term, shared.identity.replica);
            held.leader_commit = shared.progress.committed_order.load(Ordering::Acquire);
            match client.replicate_batch(&held) {
                Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                    track.record_durable(durable_order);
                    cursor = durable_order;
                }
                Ok(ReplicateReply::StaleTerm { current_term }) => {
                    return ShipResult::StaleTerm(current_term);
                }
                Ok(ReplicateReply::LogGap {
                    term,
                    last_durable_order,
                    ..
                }) => {
                    if term > shared.identity.term {
                        return ShipResult::StaleTerm(term);
                    }
                    cursor = last_durable_order;
                    break;
                }
                Err(error) => {
                    track.record_rpc_failure(&error);
                    return ShipResult::Failed;
                }
            }
        }
    }
    if cursor >= target {
        ShipResult::Shipped
    } else {
        ShipResult::Failed
    }
}

fn handle_peer_read_fence(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    request: ReadFenceRequest,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.read_fence(request) {
        Ok(ReadFenceReply::Confirmed { durable_order, .. }) => {
            track.reachable.store(true, Ordering::Release);
            track
                .durable_order
                .fetch_max(durable_order, Ordering::AcqRel);
            votes.record_success();
        }
        Ok(ReadFenceReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            votes.record_failure();
        }
    }
}

fn handle_peer_supersede(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    request: &SupersedeDescriptorsRequest,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.supersede_descriptors(request) {
        Ok(SupersedeDescriptorsReply::Applied { .. }) => {
            track.reachable.store(true, Ordering::Release);
            votes.record_success();
        }
        Ok(SupersedeDescriptorsReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            votes.record_failure();
        }
    }
}

fn handle_peer_stamp(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    request: StampDescriptorFormatRequest,
    votes: &VoteState,
    peer_v1_remaining: &AtomicBool,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    let mut reply = client.stamp_descriptor_format(request);
    if let Ok(StampDescriptorFormatReply::LogBehind {
        committed_order, ..
    }) = reply
    {
        match ship_log(
            shared,
            track,
            client,
            committed_order,
            request.through_order,
        ) {
            ShipResult::Shipped => reply = client.stamp_descriptor_format(request),
            ShipResult::StaleTerm(current_term) => {
                shared.handle_stale_term(current_term);
                votes.record_stale_term(current_term);
                return;
            }
            ShipResult::Failed => {
                votes.record_failure();
                return;
            }
        }
    }
    match reply {
        Ok(StampDescriptorFormatReply::Stamped { .. }) => {
            track.reachable.store(true, Ordering::Release);
            votes.record_success();
        }
        Ok(StampDescriptorFormatReply::V1SlotsRemaining { .. }) => {
            track.reachable.store(true, Ordering::Release);
            peer_v1_remaining.store(true, Ordering::Release);
            votes.record_failure();
        }
        Ok(StampDescriptorFormatReply::LogBehind { .. }) => {
            track.reachable.store(true, Ordering::Release);
            votes.record_failure();
        }
        Ok(StampDescriptorFormatReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Err(error) => {
            track.record_rpc_failure(&error);
            votes.record_failure();
        }
    }
}

/// Whether a failed peer RPC means the peer did not answer at all.
///
/// Transport failures carry no answer: a connect or socket error (`Io`), a
/// closed or timed-out exchange (`OutcomeUnknown`) and an opaque transport or
/// runtime failure (`Backend`). Every other kind is a reply from a peer that
/// rejected the request (it may be lagging, misconfigured or unauthorized), so
/// the peer stays reachable: its vote still fails, but step-down keeps it as a
/// catch-up flush target.
fn peer_unreachable(error: &Error) -> bool {
    match error.kind() {
        ErrorKind::Io | ErrorKind::OutcomeUnknown | ErrorKind::Backend => true,
        ErrorKind::Unauthorized
        | ErrorKind::InvalidArgument
        | ErrorKind::NotFound
        | ErrorKind::Conflict
        | ErrorKind::Corruption
        | ErrorKind::ResourceExhausted => false,
    }
}

impl PeerTrack {
    /// Record an accepted reply: the peer is reachable and holds the leader's log through
    /// `durable_order`.
    fn record_durable(&self, durable_order: u64) {
        self.reachable.store(true, Ordering::Release);
        self.durable_order
            .fetch_max(durable_order, Ordering::AcqRel);
    }

    /// Record the reachability a failed RPC to this peer proves.
    fn record_rpc_failure(&self, error: &Error) {
        self.reachable
            .store(!peer_unreachable(error), Ordering::Release);
    }
}

#[cfg(test)]
mod reachability_tests {
    use super::*;

    #[test]
    fn only_transport_failures_mark_a_peer_unreachable() {
        let errors = [
            Error::InvalidArgument("bad batch".into()),
            Error::NotFound,
            Error::Conflict("stale".into()),
            Error::Corruption("bad reply".into()),
            Error::ResourceExhausted("busy".into()),
            Error::OutcomeUnknown("RPC mux connection closed".into()),
            Error::Io(std::io::Error::other("connection refused")),
            Error::backend_message("runtime gone"),
            Error::Unauthorized,
        ];
        let kinds: Vec<_> = errors.iter().map(Error::kind).collect();
        assert_eq!(kinds, ErrorKind::ALL.to_vec());
        for error in &errors {
            let transport = matches!(
                error.kind(),
                ErrorKind::Io | ErrorKind::OutcomeUnknown | ErrorKind::Backend
            );
            assert_eq!(peer_unreachable(error), transport, "{error}");
        }
    }
}
