//! Tier 1 Quorum replication contracts for hot batched `ApprovalJournal` decisions.

use super::{
    AuthorityTerm, MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, MAX_ENTRY_BYTES, MAX_FETCH_LOG_BYTES,
    MAX_FETCH_LOG_ENTRIES, ReplicaGroupId, ReplicaId,
};
use crate::controller::{VoteReply, VoteRequest};
use bytes::Bytes;
use model::{ChunkId, Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Byte length of the `GJS1` multi-shard routing header (`magic(4) || shard_id_be(4)`).
pub const SHARD_ROUTE_HEADER_BYTES: usize = 8;

/// Wrap a raw approval mutation in a `GJS1` shard-routing envelope for `shard_id > 0`.
pub fn encode_shard_route(shard_id: u32, mutation: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SHARD_ROUTE_HEADER_BYTES + mutation.len());
    out.extend_from_slice(&Magic::PoolShardRoute.as_4());
    out.extend_from_slice(&shard_id.to_be_bytes());
    out.extend_from_slice(mutation);
    out
}

/// Returns `true` when `mutation` carries a `GJS1` multi-shard routing envelope.
pub fn is_shard_route(mutation: &[u8]) -> bool {
    mutation.len() >= SHARD_ROUTE_HEADER_BYTES && &mutation[..4] == Magic::PoolShardRoute.as_bytes()
}

/// Decode a `GJS1` multi-shard routing envelope into `(shard_id, inner_mutation)`.
pub fn decode_shard_route(mutation: &[u8]) -> Option<(u32, &[u8])> {
    if !is_shard_route(mutation) {
        return None;
    }
    let shard_id = u32::from_be_bytes([mutation[4], mutation[5], mutation[6], mutation[7]]);
    Some((shard_id, &mutation[SHARD_ROUTE_HEADER_BYTES..]))
}

/// One logical approval entry inside a [`ReplicatedBatch`].
///
/// Carries leader-assigned logical identities (`order`, `epoch`, `origin_incarnation`,
/// `origin_sequence`) and BLAKE3-protected payload bytes so followers apply the exact
/// same logical records while allocating their own local physical addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedEntry {
    /// Target `MicroStoreShard` identifier (`0` for the primary shard).
    #[serde(default)]
    pub shard_id: u32,
    /// Strictly increasing global approval decision order assigned by the Primary.
    pub order: u64,
    /// Protocol epoch (block owner epoch, files generation, or S3 routing epoch).
    pub epoch: u64,
    /// Primary journal shard incarnation used to derive deterministic `OperationId`s.
    pub origin_incarnation: [u8; 16],
    /// Primary lane sequence used to derive deterministic `OperationId`s.
    pub origin_sequence: u64,
    /// Raw logical mutation descriptor without the `GJA1`/`GJA2` envelope header.
    pub mutation: Vec<u8>,
    /// Contiguous payload bytes (S3 descriptor+frames, Block sectors, or Files data).
    #[serde(with = "super::bytes_serde")]
    pub payload: Bytes,
    /// BLAKE3 digest of `payload`.
    #[serde(with = "super::chunk_id_hex")]
    pub payload_hash: ChunkId,
}

impl ReplicatedEntry {
    pub fn validate(&self) -> Result<()> {
        if self.order == 0
            || self.origin_incarnation == [0; 16]
            || self.origin_sequence == 0
            || self.mutation.is_empty()
            || self.mutation.len() > MAX_ENTRY_BYTES
            || self.payload.len() > MAX_BATCH_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid replicated approval entry bounds or identity".into(),
            ));
        }
        if ChunkId::from_bytes(&self.payload) != self.payload_hash {
            return Err(Error::Corruption(
                "replicated entry payload BLAKE3 digest mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Raft up-to-date log position of a replica: its last durable entry's creation term and order.
///
/// The derived ordering compares `term` first and `order` second, which is exactly Raft's
/// "at least as up-to-date" rule (§5.4.1): a log whose last entry has a newer term wins regardless
/// of length, so a longer stale-term uncommitted tail never outranks a committed newer-term log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogCursor {
    pub term: AuthorityTerm,
    pub order: u64,
}

impl LogCursor {
    pub const EMPTY: Self = Self {
        term: AuthorityTerm::ZERO,
        order: 0,
    };

    pub fn new(term: AuthorityTerm, order: u64) -> Self {
        Self { term, order }
    }
}

/// One contiguous, term-fenced Tier 1 batch replicated from Primary to Quorum Followers.
///
/// Two terms travel with every batch and must never be conflated:
/// - `term` is the sender's *authority* term, the fencing term the receiver checks against its
///   durable `current_term`. A leader re-sending historical batches (backfill) re-wraps them under
///   its own authority with [`ReplicatedBatch::with_authority`].
/// - `entry_term` is the term in which the entries were *created*. Receivers persist it as each
///   record's term, so every replica holds an identical term history for the same orders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedBatch {
    pub group: ReplicaGroupId,
    /// Sender's authority (fencing) term.
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    /// Global order of the entry immediately preceding `entries[0]` (`0` for the first batch).
    pub prev_order: u64,
    /// Creation term of `prev_order` (`AuthorityTerm::ZERO` iff `prev_order == 0`).
    pub prev_term: AuthorityTerm,
    /// Creation term of every entry in this batch (`prev_term <= entry_term <= term`).
    pub entry_term: AuthorityTerm,
    /// Leader's known quorum-committed global order (piggybacked commit notification).
    pub leader_commit: u64,
    /// `1..=MAX_BATCH_ENTRIES` strictly contiguous entries.
    pub entries: Vec<ReplicatedEntry>,
}

impl ReplicatedBatch {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.entry_term.validate()?;
        self.leader.validate()?;
        if (self.prev_order == 0) != (self.prev_term == AuthorityTerm::ZERO)
            || self.prev_term > self.entry_term
            || self.entry_term > self.term
        {
            return Err(Error::InvalidArgument(
                "invalid replicated batch predecessor cursor or term".into(),
            ));
        }
        if self.entries.is_empty() || self.entries.len() > MAX_BATCH_ENTRIES {
            return Err(Error::InvalidArgument(
                "replicated batch entry count outside bound".into(),
            ));
        }
        let mut total_payload = 0usize;
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_order =
                self.prev_order
                    .checked_add(idx as u64 + 1)
                    .ok_or(Error::InvalidArgument(
                        "replicated batch order overflow".into(),
                    ))?;
            if entry.order != expected_order {
                return Err(Error::InvalidArgument(
                    "replicated batch entries are not strictly contiguous".into(),
                ));
            }
            entry.validate()?;
            total_payload = total_payload
                .checked_add(entry.payload.len())
                .filter(|&sum| sum <= MAX_BATCH_BYTES)
                .ok_or(Error::InvalidArgument(
                    "replicated batch payload bytes exceed bound".into(),
                ))?;
        }
        Ok(())
    }

    /// Re-wrap this batch (typically a stored historical batch) under a leader's authority
    /// `term` for re-sending, preserving its `entry_term`, predecessor cursor, and digest.
    pub fn with_authority(mut self, term: AuthorityTerm, leader: ReplicaId) -> Self {
        self.term = term;
        self.leader = leader;
        self
    }

    /// Log cursor of this batch's last entry.
    pub fn last_cursor(&self) -> LogCursor {
        LogCursor::new(self.entry_term, self.last_order())
    }

    pub fn first_order(&self) -> u64 {
        self.entries.first().map_or(0, |e| e.order)
    }

    pub fn last_order(&self) -> u64 {
        self.entries.last().map_or(0, |e| e.order)
    }

    pub fn total_payload_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.payload.len()).sum()
    }

    /// Deterministic BLAKE3 fingerprint of this batch's logical contents for idempotency checks.
    ///
    /// Covers the creation `entry_term`, never the sender's authority `term`, so a historical batch
    /// re-wrapped under a newer leader keeps the digest every replica stored for it.
    pub fn batch_digest(&self) -> ChunkId {
        let mut buf = Vec::with_capacity(64 + self.entries.len() * 112);
        buf.extend_from_slice(b"gamja/repl/batch/v2");
        buf.extend_from_slice(&self.group.0);
        buf.extend_from_slice(&self.entry_term.0.to_be_bytes());
        buf.extend_from_slice(&self.prev_order.to_be_bytes());
        buf.extend_from_slice(&self.prev_term.0.to_be_bytes());
        buf.extend_from_slice(
            &u32::try_from(self.entries.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for entry in &self.entries {
            buf.extend_from_slice(&entry.shard_id.to_be_bytes());
            buf.extend_from_slice(&entry.order.to_be_bytes());
            buf.extend_from_slice(&entry.epoch.to_be_bytes());
            buf.extend_from_slice(&entry.origin_incarnation);
            buf.extend_from_slice(&entry.origin_sequence.to_be_bytes());
            buf.extend_from_slice(
                &u32::try_from(entry.mutation.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            buf.extend_from_slice(&ChunkId::from_bytes(&entry.mutation).0);
            buf.extend_from_slice(&(entry.payload.len() as u64).to_be_bytes());
            buf.extend_from_slice(&entry.payload_hash.0);
        }
        ChunkId::from_bytes(&buf)
    }
}

/// Follower response to `QuorumReplica::replicate_batch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplicateReply {
    /// Batch payloads and dual-copy proofs are durably fsynced on the follower.
    Accepted {
        term: AuthorityTerm,
        durable_order: u64,
    },
    /// Follower holds a strictly higher authority term; sender must step down and fence.
    StaleTerm { current_term: AuthorityTerm },
    /// Follower log is behind `prev_order`; caller should catch it up via `FetchLog`.
    LogGap {
        term: AuthorityTerm,
        last_durable_order: u64,
        last_durable_term: AuthorityTerm,
    },
}

/// Quorum read-index leadership confirmation request (no disk sync on followers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadFenceRequest {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    /// The leader's read index. It never exceeds the leader's commit index, so a follower adopts
    /// it as committed within the log prefix it has proven to share with this term's leader.
    pub read_order: u64,
}

impl ReadFenceRequest {
    /// A term probe sent by a replica that does not (yet) lead `term`: an election candidate or a
    /// restarting primary checking for a newer term. It fences peers up to `term` and collects
    /// their log cursors but carries no read index (`read_order == 0`), because the sender knows
    /// no commit index that a peer could adopt within its prefix matched to `term`'s leader.
    pub fn probe(group: ReplicaGroupId, term: AuthorityTerm, sender: ReplicaId) -> Self {
        Self {
            group,
            term,
            leader: sender,
            read_order: 0,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.leader.validate()?;
        Ok(())
    }
}

/// Follower response to `QuorumReplica::read_fence`.
///
/// A read fence only confirms or fences authority; it never grants leadership. Leadership of a
/// term is granted exclusively through `QuorumReplica::request_vote`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadFenceReply {
    /// Follower accepts `term`; reports its last durable log cursor for election ranking.
    Confirmed {
        term: AuthorityTerm,
        durable_order: u64,
        durable_term: AuthorityTerm,
    },
    StaleTerm {
        current_term: AuthorityTerm,
    },
}

/// Bounded log catch-up request sent by a lagging or restarted replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchLogRequest {
    pub group: ReplicaGroupId,
    pub requester: ReplicaId,
    pub min_term: AuthorityTerm,
    /// Exclusive cursor: fetch batches strictly after `after_order`.
    pub after_order: u64,
    pub max_entries: u32,
    pub max_bytes: u32,
}

impl FetchLogRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.requester.validate()?;
        if self.max_entries == 0
            || self.max_entries as usize > MAX_FETCH_LOG_ENTRIES
            || self.max_bytes == 0
            || self.max_bytes as usize > MAX_FETCH_LOG_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid FetchLog entry or byte bound".into(),
            ));
        }
        Ok(())
    }
}

/// Bounded catch-up log slice returned by `QuorumReplica::fetch_log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchLogReply {
    pub term: AuthorityTerm,
    pub leader_commit: u64,
    pub earliest_retained_order: u64,
    pub batches: Vec<ReplicatedBatch>,
    pub has_more: bool,
}

impl FetchLogReply {
    /// Returns `true` when `after_order` precedes `earliest_retained_order` so log catch-up
    /// cannot close the gap without snapshot/rebuild.
    pub const fn is_cursor_pruned(&self, after_order: u64) -> bool {
        self.earliest_retained_order > 1
            && after_order.saturating_add(1) < self.earliest_retained_order
    }
}

/// Synchronous Tier 1 peer replication port.
///
/// Implemented by `replication::ReplicaApplier` locally and by
/// `transport::replication::ReplicationClient` over authenticated TCP/mTLS.
pub trait QuorumReplica: Send + Sync {
    fn replica_id(&self) -> ReplicaId;

    /// Durably persist and deterministically apply `batch` before returning `Accepted`.
    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply>;

    /// Confirm the caller's `AuthorityTerm` is still current without requiring disk sync.
    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply>;

    /// Grant or deny this replica's single vote for `request.term` (Raft `RequestVote`).
    ///
    /// A replica grants at most one candidate per term (durably recorded before replying) and
    /// only a candidate whose last log cursor is at least as up-to-date as its own.
    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply>;

    /// Return committed batches strictly after `request.after_order` for catch-up sync.
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply>;

    /// Deterministically apply a batch of replace-at-slot `SupersedeDescriptor` commands without
    /// consuming free journal ring slots.
    fn supersede_descriptors(
        &self,
        _request: &super::SupersedeDescriptorsRequest,
    ) -> Result<super::SupersedeDescriptorsReply> {
        Err(Error::Conflict(
            "replica does not support descriptor supersede".into(),
        ))
    }

    /// Durably record the v2 descriptor format stamp if and only if zero v1 slots remain.
    fn stamp_descriptor_format(
        &self,
        _request: super::StampDescriptorFormatRequest,
    ) -> Result<super::StampDescriptorFormatReply> {
        Err(Error::Conflict(
            "replica does not support descriptor format stamping".into(),
        ))
    }
}
