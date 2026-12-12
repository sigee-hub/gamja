#![forbid(unsafe_code)]
//! 2-Tier Asymmetric Replication engine:
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**:
//!   - [`ReplState`], [`ReplMeta`], [`PendingShardDelete`] (`\x80repl/` metadata)
//!   - [`ReplicatedLog`] & [`ApprovalApplyPort`] (the approval journal as the single replicated-log
//!     authority; commit, truncation of the uncommitted suffix, and the one shipping read path)
//!   - [`CatchupLog`] (bounded BLAKE3-framed archive of committed entries derived from the journal)
//!   - [`QuorumCoordinator`] (`r - 1` persistent bounded peer-sender threads, quorum-before-visible,
//!     stale-term fencing, `LogGap` backfill, `read_fence`)
//!   - [`ReplicaApplier`] (deterministic follower `QuorumReplica` with Raft log matching, per-term
//!     vote exclusivity, `catch_up_from`, term claim and verified leadership attachment)
//!   - [`run_election`] (Raft-equivalent RPO=0 election: `ReadFence` probe, up-to-date ranking by
//!     `(last_term, last_order)`, one-vote-per-term `RequestVote`, follower catch-up, winner commit)
//! - **Tier 2 (`SlabFabric` Adaptive `1x / RS / LRC` + Self-Healing)**:
//!   - [`SlabFabric`] (`FastCDC` + `BLAKE3-256` `CAS` + `Zstd` delta + adaptive `RS`/`LRC` stripes)
//!   - [`SelfHealer`] (3 safety brakes: down-node ratio breaker, grace window w/ immediate bit-rot heal,
//!     token-bucket byte-rate throttle, plus durable `pending_shard_delete` relocation queue)
//!   - [`OrphanShardGc`] (grace-windowed `delete_shard` sweep + fail-closed local reverse-scrub)

mod applier;
mod applier_supersede;
mod catchup;
mod election;
#[cfg(feature = "tier2-slab")]
mod healer;
mod log;
mod multi_shard;
#[cfg(feature = "tier2-slab")]
mod orphan_gc;
mod placement_policy;
mod quorum;
#[cfg(feature = "tier2-slab")]
pub mod slab;
mod state;

#[cfg(all(test, feature = "tier2-slab"))]
mod behavior_tests;
#[cfg(test)]
mod election_membership_tests;
#[cfg(test)]
mod election_tests;
#[cfg(test)]
mod log_archive_tests;
#[cfg(all(test, feature = "tier2-slab"))]
mod orphan_gc_tests;
#[cfg(test)]
pub(crate) mod test_support;

use std::time::Duration;

/// Canonical writer admission timeout for synchronous metadata transactions inside `replication`.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

pub use applier::{CatchupReport, ReplicaApplier, StepDownHook};
pub use catchup::{CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, FetchSlice};
pub use contracts::replication::{AutoSealStats, OrphanShardGcStats};
pub use election::{
    ElectionOutcome, VoteDecision, VoteTally, VoteTallyOutcome, election_rank,
    evaluate_vote_request, is_log_up_to_date, random_election_timeout, run_election,
};
#[cfg(feature = "tier2-slab")]
pub use healer::{Clock, REBALANCE_BYTES_PER_MBPS, RebalanceThrottle, SelfHealer, SystemClock};
pub use log::{ApprovalApplyPort, ReplicatedLog, RoutedShardItem};
pub use multi_shard::{MultiShardQuorumReplica, derive_shard_group_id};
#[cfg(feature = "tier2-slab")]
pub use orphan_gc::{
    DEFAULT_ORPHAN_DELETE_GRACE_MS, DEFAULT_ORPHAN_GRACE_WINDOW_MS, OrphanShardGc,
    OrphanShardGcConfig, RetireSlabReport, ReverseScrubReport, SweepPendingDeletesReport,
};
pub use placement_policy::placement_policy_from_record;
pub use quorum::{BatchGuard, QuorumConfig, QuorumCoordinator, QuorumPeer, StampQuorumOutcome};
#[cfg(feature = "tier2-slab")]
pub use slab::{
    BlockDiskEntry, BlockTransport, DiskFencedHook, ErasureProfile, LocalSlabShard, ProbedStripe,
    ReadCache, ReconstructedStripe, SegmentHeader, ShardAppendItem, ShardProbeState,
    ShardTransport, SlabConfig, SlabFabric, SlabStats, StripeDir, StripeHeader, StripeRecord,
};
pub use state::{
    META_KEY, OrphanReason, PENDING_SHARD_DELETE_PREFIX, PendingShardDelete, ReplMeta, ReplState,
};
