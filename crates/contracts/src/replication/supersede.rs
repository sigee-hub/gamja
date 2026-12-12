//! Replicated replace-at-slot descriptor migration contracts (`SupersedeDescriptor`)
//! and the separate replicated v2 format stamp write.

use super::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use bytes::Bytes;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum `SupersedeDescriptor` commands carried in a single replicated write.
pub const MAX_SUPERSEDE_BATCH: usize = 64;

/// Maximum v2 descriptor payload bytes carried by one `SupersedeDescriptor` command.
pub const MAX_SUPERSEDE_DESCRIPTOR_BYTES: usize = 32 * 1024;

/// Maximum aggregate v2 descriptor bytes across one `SupersedeDescriptorsRequest`.
pub const MAX_SUPERSEDE_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// One deterministic replace-at-slot command migrating a v1 S3 approval descriptor to v2 in place.
///
/// Consumes zero free journal ring slots, keeps the exact slot and global order, and never
/// retires v1 while v2 is absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersedeDescriptor {
    /// Target `MicroStoreShard` (`0` for the primary shard; `> 0` for secondary shards).
    #[serde(default)]
    pub shard_id: u32,
    /// Origin approval lane (`0` or `1`).
    pub lane: u8,
    /// Lane sequence number identifying the slot (`ring_slot = (slot - 1) % 64`).
    pub slot: u64,
    /// Global approval decision order (`0` for local standalone addressing; `>= 1` when replicated
    /// so followers whose physical lane/sequence differs from the primary resolve the same entry).
    #[serde(default)]
    pub order: u64,
    /// Expected BLAKE3 digest of the v1 descriptor payload bytes currently in the slot.
    pub expected_v1_digest: [u8; 32],
    /// Canonical v2 descriptor payload bytes (same operation identity, owner = `Unverified`).
    #[serde(with = "super::bytes_serde")]
    pub v2_bytes: Bytes,
}

impl SupersedeDescriptor {
    pub fn validate(&self) -> Result<()> {
        if self.lane >= 2
            || self.slot == 0
            || self.v2_bytes.is_empty()
            || self.v2_bytes.len() > MAX_SUPERSEDE_DESCRIPTOR_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid SupersedeDescriptor lane, slot, or v2 payload size".into(),
            ));
        }
        Ok(())
    }
}

/// Typed reason why a `SupersedeDescriptor` command was a deterministic non-fatal stale no-op.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupersedeStaleReason {
    /// Target slot was already acked/checkpointed and retired from the active ring.
    Checkpointed,
    /// Target slot is not currently present in the active ring (empty or truncated).
    SlotMissing,
    /// Target slot holds different bytes (neither matching `expected_v1_digest` nor matching v2 identity).
    DigestMismatch,
}

/// Deterministic per-command outcome returned by every replica applying `SupersedeDescriptor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupersedeOutcome {
    /// Slot held v1 matching `expected_v1_digest` and was replaced with v2 in the same slot.
    Applied,
    /// Slot already held v2 with the same operation identity (idempotent no-op).
    AlreadySuperseded,
    /// Slot was already acked/checkpointed, missing, or held different bytes (non-fatal no-op).
    Stale { reason: SupersedeStaleReason },
}

/// Term-fenced replicated journal command batch replacing v1 descriptors in place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupersedeDescriptorsRequest {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    pub commands: Vec<SupersedeDescriptor>,
}

impl SupersedeDescriptorsRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.leader.validate()?;
        if self.commands.is_empty() || self.commands.len() > MAX_SUPERSEDE_BATCH {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptorsRequest command count outside bound".into(),
            ));
        }
        let mut total_bytes = 0usize;
        for cmd in &self.commands {
            cmd.validate()?;
            total_bytes = total_bytes
                .checked_add(cmd.v2_bytes.len())
                .filter(|&sum| sum <= MAX_SUPERSEDE_BATCH_BYTES)
                .ok_or_else(|| {
                    Error::InvalidArgument(
                        "SupersedeDescriptorsRequest payload bytes exceed bound".into(),
                    )
                })?;
        }
        Ok(())
    }
}

/// Follower response to `QuorumReplica::supersede_descriptors`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupersedeDescriptorsReply {
    /// Commands applied deterministically on this replica (each reporting `Applied`,
    /// `AlreadySuperseded`, or `Stale`).
    Applied {
        term: AuthorityTerm,
        outcomes: Vec<SupersedeOutcome>,
    },
    /// Follower holds a strictly higher authority term; sender must step down.
    StaleTerm { current_term: AuthorityTerm },
}

/// Term-fenced separate replicated write recording the v2 descriptor format stamp.
///
/// Issued only after a scan of all lanes finds zero remaining v1 slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StampDescriptorFormatRequest {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    #[serde(default)]
    pub shard_id: u32,
    /// Committed leader log prefix that must be projected before scanning local slots.
    pub through_order: u64,
}

impl StampDescriptorFormatRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.leader.validate()?;
        Ok(())
    }
}

/// Follower response to `QuorumReplica::stamp_descriptor_format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum StampDescriptorFormatReply {
    /// Zero v1 slots remained and the v2 format stamp is now durably persisted.
    Stamped { term: AuthorityTerm },
    /// At least one v1 slot still remains on this replica; stamp was NOT written.
    V1SlotsRemaining { term: AuthorityTerm, remaining: u32 },
    /// The follower must catch up from this committed cursor before scanning for v1 slots.
    LogBehind {
        term: AuthorityTerm,
        committed_order: u64,
    },
    /// Follower holds a strictly higher authority term; sender must step down.
    StaleTerm { current_term: AuthorityTerm },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supersede_descriptor_bounds_checked() {
        let valid = SupersedeDescriptor {
            shard_id: 0,
            lane: 0,
            slot: 1,
            order: 1,
            expected_v1_digest: [0x11; 32],
            v2_bytes: Bytes::from_static(b"v2-descriptor"),
        };
        assert!(valid.validate().is_ok());

        let mut bad_lane = valid.clone();
        bad_lane.lane = 2;
        assert!(bad_lane.validate().is_err());

        let mut zero_slot = valid.clone();
        zero_slot.slot = 0;
        assert!(zero_slot.validate().is_err());

        let mut empty_v2 = valid;
        empty_v2.v2_bytes = Bytes::new();
        assert!(empty_v2.validate().is_err());
    }
}
