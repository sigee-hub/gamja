//! One durable decision order across the Store's independent physical append lanes.

mod journal;
mod lane;
mod log;
mod merge;
mod supersede;

pub use log::{LogEntry, LogRead, LogReadCursor};
pub use supersede::{ActiveSlot, SlotReplacement};

use crate::journal::format::Identity;
use crate::journal::{Extent, Record, Shard};
use crate::{Error, Result};
use merge::derive_operation_id;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fences for checkpoint & replication gates.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

pub(super) const HEADER: usize = 20;
pub(super) const REPLICATED_HEADER: usize = 52;
pub(super) const MAGIC: &[u8; 4] = &model::binary::Magic::VolumeApprovalDecision.as_4();
pub(super) const REPLICATED_MAGIC: &[u8; 4] =
    &model::binary::Magic::VolumeApprovalReplicated.as_4();
/// The whole mutation of a leadership barrier entry (see [`Decision::is_barrier`]).
pub(super) const BARRIER: &[u8; 4] = &model::binary::Magic::VolumeApprovalBarrier.as_4();

/// One pre-ordered replicated entry for deterministic follower application onto lane 0.
pub struct ReplicatedRecord<'a> {
    pub order: u64,
    pub epoch: u64,
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: &'a [u8],
    pub payload: &'a [u8],
}

/// One validated survivor entry ready for batched group commit on a claimed lane.
pub struct BatchRecord<'a> {
    /// Index in the dispatched `Work::Mutations` batch (0..batch.len()).
    pub batch_index: usize,
    /// Validated protocol epoch stamped into the durable decision header.
    pub epoch: u64,
    /// Caller-owned scratch buffer: `[0..Decision::HEADER_BYTES]` is stamped by the
    /// journal; `[Decision::HEADER_BYTES..]` carries the logical mutation descriptor.
    pub encoded: &'a mut [u8],
    /// Optional prefix frame written contiguously before `frames` (empty if unused).
    pub descriptor: &'a [u8],
    /// Borrowed payload frame slices written contiguously after `descriptor`.
    pub frames: &'a [&'a [u8]],
}

/// Reuses the Store's two existing append slots. Lane numbers here describe
/// local proof streams and have no relationship to the distributed owner map.
pub struct ApprovalJournal {
    pub(in crate::journal::approval) lanes: [Shard; 2],
    active: AtomicU8,
    order: AtomicU64,
    term: AtomicU64,
    /// Highest order projected into read views. Replicated records above it are durable log
    /// entries awaiting commit: never visible, never checkpointed, and still removable.
    projected: AtomicU64,
    visible: [AtomicU64; 2],
    /// Process-unique identity of this live journal instance, binding read cursors to the
    /// in-memory lifecycle so cursors from before a reopen cannot pass generation checks.
    instance: u64,
    /// Monotonic counter bumped whenever uncommitted records are truncated so pre-truncation
    /// sequential read cursors cannot be reused across a leader change.
    truncation_generation: AtomicU64,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for journal checkpointing.
    checkpoint: Mutex<()>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for replication ordering.
    replication_gate: Mutex<()>,
}

pub(in crate::journal::approval) struct Lane<'a> {
    journal: &'a ApprovalJournal,
    index: usize,
}

impl Drop for Lane<'_> {
    fn drop(&mut self) {
        self.journal
            .active
            .fetch_and(!(1 << self.index), Ordering::Release);
    }
}

/// A read of the payload named by this exact decision, on its originating lane.
pub struct Payload<'a> {
    lane: usize,
    shard: &'a Shard,
    extent: Extent,
    sequence: u64,
    override_payload: Option<Arc<[u8]>>,
}

impl Payload<'_> {
    pub fn lane(&self) -> usize {
        self.lane
    }

    pub fn incarnation(&self) -> [u8; 16] {
        self.shard.identity.incarnation
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(&*self.shard.store, store)
    }

    pub fn checkpoint_reader(&self) -> LaneCheckpoint {
        LaneCheckpoint(self.shard.identity)
    }

    pub fn operation_id(&self, part: u8) -> u128 {
        self.shard.operation_id(self.sequence, part)
    }

    /// Derive the logical `OperationId` using the decision's primary origin identity
    /// when present (`GJA2`), or the local shard identity for single-node (`GJA1`) records.
    pub fn operation_id_for(&self, decision: &Decision<'_>, part: u8) -> u128 {
        match decision.origin {
            Some((incarnation, sequence)) => derive_operation_id(incarnation, sequence, part),
            None => self.operation_id(part),
        }
    }

    pub fn read(&self, output: &mut [u8]) -> Result<()> {
        if let Some(bytes) = &self.override_payload {
            if bytes.len() != output.len() {
                return Err(Error::InvalidArgument(
                    "shard payload length differs".into(),
                ));
            }
            if *blake3::hash(bytes).as_bytes() != self.extent.hash() {
                return Err(Error::corruption("published payload digest differs"));
            }
            output.copy_from_slice(bytes);
            return Ok(());
        }
        self.shard.read_payload(self.extent, output)
    }

    /// The caller verifies the frame digest for a partial read.
    pub fn read_part(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        if let Some(bytes) = &self.override_payload {
            let start = usize::try_from(offset).map_err(|_| {
                Error::InvalidArgument("shard extent identity or range differs".into())
            })?;
            let end = start.checked_add(output.len()).ok_or_else(|| {
                Error::InvalidArgument("shard extent identity or range differs".into())
            })?;
            let slice = bytes.get(start..end).ok_or_else(|| {
                Error::InvalidArgument("shard extent identity or range differs".into())
            })?;
            output.copy_from_slice(slice);
            return Ok(());
        }
        self.shard.read_part(self.extent, offset, output)
    }

    /// Resolve an immutable reference without copying the payload into the COW tree.
    pub fn segment_address(&self, offset: u64, bytes: usize) -> Result<crate::Address> {
        if self.override_payload.is_some() {
            return Err(Error::InvalidArgument(
                "overridden journal payload has no segment address".into(),
            ));
        }
        self.shard.segment_address(self.extent, offset, bytes)
    }
}

/// Resolves a lane's cut from the reader's exact immutable COW snapshot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LaneCheckpoint(Identity);

impl LaneCheckpoint {
    pub fn sequence(self, store: &crate::Store, snapshot: &crate::Snapshot) -> Result<u64> {
        if self.0.pool != store.id() || !snapshot.belongs_to(store) {
            return Err(Error::InvalidArgument(
                "approval checkpoint belongs to another Store".into(),
            ));
        }
        let key = self.0.checkpoint_key();
        Ok(self.0.read_cursor(snapshot.get(&key)?.as_deref())?.sequence)
    }
}

/// Checkpointable (visible, uncheckpointed) approval occupancy across the Store's two lanes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PendingStatus {
    /// Number of visible, uncheckpointed records currently queued in each lane.
    pub lanes: [usize; 2],
    /// Total visible, uncheckpointed records across both lanes.
    pub total: usize,
    /// Maximum uncheckpointed records per lane before checkpointing is required.
    pub max_lane: usize,
}

impl PendingStatus {
    pub fn is_empty(self) -> bool {
        self.total == 0
    }

    pub fn max_occupied(self) -> usize {
        self.lanes[0].max(self.lanes[1])
    }
}

/// The durable prefixes included in one successful checkpoint transaction.
pub struct Checkpoint {
    store: [u8; 16],
    lanes: [([u8; 16], u64); 2],
    count: usize,
}

impl Checkpoint {
    pub fn count(&self) -> usize {
        self.count
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        self.store == store.id()
    }

    pub fn includes(&self, lane: usize, incarnation: [u8; 16], sequence: u64) -> bool {
        self.lanes
            .get(lane)
            .is_some_and(|&(saved, through)| incarnation == saved && sequence <= through)
    }
}

pub struct Decision<'a> {
    pub order: u64,
    pub epoch: u64,
    pub term: u64,
    pub origin: Option<([u8; 16], u64)>,
    pub mutation: &'a [u8],
}

impl<'a> Decision<'a> {
    pub const HEADER_BYTES: usize = HEADER;
    pub const REPLICATED_HEADER_BYTES: usize = REPLICATED_HEADER;

    /// Whether this is a leadership barrier: a replicated entry a new leader appends in its own
    /// term so that quorum on it commits the earlier-term tail before it (Raft section 5.4.2).
    ///
    /// A barrier carries no mutation. The journal commits, ships, and checkpoints it like any
    /// replicated entry but never hands it to a projection, recovery, or checkpoint callback.
    pub fn is_barrier(&self) -> bool {
        self.term != 0 && self.mutation == BARRIER
    }

    pub fn decode(record: &'a Record) -> Result<Self> {
        let bytes = record.mutation();
        if bytes.len() > HEADER && &bytes[..4] == MAGIC {
            let mut cursor = model::binary::ByteCursor::new(&bytes[4..]);
            let order = cursor.read_u64_be()?;
            let epoch = cursor.read_u64_be()?;
            if order == 0 {
                return Err(Error::Corruption("invalid Store approval order".into()));
            }
            return Ok(Self {
                order,
                epoch,
                term: 0,
                origin: None,
                mutation: cursor.remaining(),
            });
        }
        if bytes.len() > REPLICATED_HEADER && &bytes[..4] == REPLICATED_MAGIC {
            let mut cursor = model::binary::ByteCursor::new(&bytes[4..]);
            let order = cursor.read_u64_be()?;
            let epoch = cursor.read_u64_be()?;
            let term = cursor.read_u64_be()?;
            let origin_incarnation: [u8; 16] = cursor.read_bytes()?;
            let origin_sequence = cursor.read_u64_be()?;
            if order == 0 || term == 0 || origin_incarnation == [0; 16] || origin_sequence == 0 {
                return Err(Error::Corruption(
                    "invalid replicated Store approval header".into(),
                ));
            }
            return Ok(Self {
                order,
                epoch,
                term,
                origin: Some((origin_incarnation, origin_sequence)),
                mutation: cursor.remaining(),
            });
        }
        Err(Error::Corruption("invalid Store approval decision".into()))
    }
}
