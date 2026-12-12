//! Shard-local append and durability on embedded Region-2 approval lanes.
//! Namespace materialization is a separate COW transaction.
pub mod approval;
mod batch;
mod embedded;
mod format;
mod override_slot;
mod proof;
mod recovery;
mod segments;
mod trim;

use crate::device::frame_io as frames;
use format::{Cursor, HEADER, Identity, Page};
pub use format::{Extent, MAX_MUTATION_BYTES, Record, RecordData};
pub use segments::is_segment_address;
pub(crate) use segments::{DEVICES, Segments};

#[cfg(test)]
use crate::transaction::Kind;
use crate::{
    Error, PAGE_BYTES, Result, Store, Transaction,
    budget::MemoryLease,
    device::{AlignedPage, AlignedPool, IoFile, JournalPhase},
    transaction::Permit,
};
use model::lock_order::{OrderedMutex, OrderedMutexGuard};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for journal shard writer serialization.
use std::{
    ops::Deref,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

pub(in crate::journal) fn page_at(file: &IoFile, offset: u64) -> Result<Page> {
    let mut page = AlignedPage::zeroed();
    file.read_exact_at(page.as_mut_slice(), offset)?;
    Ok(page.into_inner())
}

pub(in crate::journal) fn offsets(sequence: u64) -> [u64; 2] {
    let start = 1 + 2 * proof_slot(sequence);
    [start * PAGE_BYTES as u64, (start + 1) * PAGE_BYTES as u64]
}

pub(in crate::journal) fn proof_slot(sequence: u64) -> u64 {
    (sequence - 1) % SLOTS
}

pub(in crate::journal) fn next_owner() -> Result<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| Error::ResourceExhausted("shard owner identities exhausted".into()))
}

const LOG_MAGIC: &[u8; 8] = &model::binary::Magic::VolumeJournalLog.as_8();
pub const SLOTS: u64 = 64;
const LOG_LENGTH: u64 = PAGE_BYTES as u64 * (1 + 2 * SLOTS);
const BUFFER_CHARGE: usize = PAGE_BYTES * 6;
const SHARD_STATE_LOCK_LEVEL: u8 = 50;
static ZERO_PAGE: [u8; PAGE_BYTES] = [0; PAGE_BYTES];

struct State {
    committed: Cursor,
    checkpointed: Cursor,
}

/// Cumulative physical durability barriers issued by one journal shard.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BarrierCounts {
    pub payload: u64,
    pub proof: u64,
}

struct ShardIo {
    segments: Arc<Segments>,
    log: IoFile,
    aligned_pool: AlignedPool,
}

struct ShardSync {
    // One append or group-commit batch owns the unpublished tail while checkpoints advance their cut.
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for journal shard writer.
    writer: Mutex<()>,
    state: OrderedMutex<SHARD_STATE_LOCK_LEVEL, State>,
    fenced: AtomicBool,
}

struct ShardBarriers {
    payload: AtomicU64,
    proof: AtomicU64,
    proof_reads: AtomicU64,
    #[cfg(test)]
    fail_proof_write: AtomicBool,
}

impl ShardBarriers {
    fn new() -> Self {
        Self {
            payload: AtomicU64::new(0),
            proof: AtomicU64::new(0),
            proof_reads: AtomicU64::new(0),
            #[cfg(test)]
            fail_proof_write: AtomicBool::new(false),
        }
    }
}

pub struct Shard {
    identity: Identity,
    io: ShardIo,
    sync: ShardSync,
    barriers: ShardBarriers,
    override_mask: AtomicU64,
    store: Arc<Store>,
}

pub struct Append<'a> {
    shard: &'a Shard,
    cursor: Cursor,
    _writer: MutexGuard<'a, ()>,
    offset: u64,
    segment: Option<Arc<IoFile>>,
    bytes: u64,
    hash: [u8; 32],
    reply_memory: MemoryLease,
    _permit: Permit,
    _memory: MemoryLease,
}

pub(super) struct BatchPayload<'a> {
    pub encoded: &'a mut [u8],
    pub descriptor: &'a [u8],
    pub frames: &'a [&'a [u8]],
}

pub struct PublishedRecord {
    record: Record,
    _memory: MemoryLease,
}

impl Deref for PublishedRecord {
    type Target = Record;

    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

impl Shard {
    pub fn has_binding(store: &Store, shard: u16) -> Result<bool> {
        Ok(store.get(&Identity::checkpoint_key_for(shard))?.is_some())
    }

    fn bind_prepared<const N: usize>(
        prepared: [Self; N],
        store: &Store,
        bind: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<[Self; N]> {
        store.transaction(|tx| {
            for shard in &prepared {
                if tx
                    .get_committed(&shard.identity.checkpoint_key())?
                    .is_some()
                {
                    return Err(Error::Conflict(
                        "Pool shard binding changed before publication".into(),
                    ));
                }
            }
            bind(tx)?;
            for shard in &prepared {
                shard.identity.put_cursor(tx, Cursor::EMPTY)?;
            }
            Ok(())
        })?;
        for shard in &prepared {
            shard
                .store
                .bind_journal_segments(shard.io.segments.clone())?;
        }
        Ok(prepared)
    }

    fn state(&self) -> Result<OrderedMutexGuard<'_, SHARD_STATE_LOCK_LEVEL, State>> {
        self.healthy()?;
        let state = self.sync.state.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("shard state lock poisoned; journal fenced".into())
        })?;
        self.healthy()?;
        Ok(state)
    }

    /// Reject publication and new projections until an uncertain shard is reopened.
    pub fn healthy(&self) -> Result<()> {
        if self.sync.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "shard journal is fenced; reopen".into(),
            ));
        }
        Ok(())
    }

    /// Stop serving this owner after its projection worker has failed.
    pub fn fence(&self) {
        self.sync.fenced.store(true, Ordering::Release);
    }

    pub fn barrier_counts(&self) -> BarrierCounts {
        BarrierCounts {
            payload: self.barriers.payload.load(Ordering::Relaxed),
            proof: self.barriers.proof.load(Ordering::Relaxed),
        }
    }

    /// Cumulative proof records read from this shard's proof ring.
    pub fn proof_read_count(&self) -> u64 {
        self.barriers.proof_reads.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self) {
        self.barriers
            .fail_proof_write
            .store(true, Ordering::Release);
    }

    /// Read an already-issued immutable extent into the caller's existing byte budget.
    pub fn read_payload(&self, extent: Extent, out: &mut [u8]) -> Result<()> {
        if extent.bytes != out.len() as u64 {
            return Err(Error::InvalidArgument(
                "shard payload length differs".into(),
            ));
        }
        self.read_part(extent, 0, out)?;
        if *blake3::hash(out).as_bytes() != extent.hash {
            return Err(Error::corruption("published payload digest differs"));
        }
        Ok(())
    }

    /// Read a frame within an immutable published extent. The caller verifies its frame digest.
    pub fn read_part(&self, extent: Extent, offset: u64, out: &mut [u8]) -> Result<()> {
        if extent.incarnation != self.identity.incarnation
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > extent.bytes)
        {
            return Err(Error::InvalidArgument(
                "shard extent identity or range differs".into(),
            ));
        }
        if extent
            .offset
            .checked_add(extent.bytes)
            .is_none_or(|end| !self.io.segments.published(end))
        {
            return Err(Error::corruption(
                "referenced extent has no durable publication",
            ));
        }
        if !out.is_empty() {
            self.io.segments.read(extent.offset + offset, out)?;
        }
        Ok(())
    }

    fn advance(&self, mut before: Cursor, extent: Extent) -> Result<Cursor> {
        let expected = self.io.segments.next_position(before.tail, extent.bytes)?;
        if extent.offset != expected {
            return Err(Error::corruption("shard payload sequence has a hole"));
        }
        let padded = extent
            .bytes
            .checked_next_multiple_of(HEADER)
            .ok_or_else(|| Error::corruption("shard payload range overflow"))?;
        before.tail = extent
            .offset
            .checked_add(padded)
            .ok_or_else(|| Error::corruption("shard payload range overflow"))?;
        if !Identity::fits(before.tail) {
            return Err(Error::corruption("shard payload exceeds its capacity"));
        }
        before.sequence = before
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::corruption("shard sequence exhausted"))?;
        Ok(before)
    }

    /// Resolve a frame in a durable canonical payload extent.
    pub fn segment_address(
        &self,
        extent: Extent,
        offset: u64,
        bytes: usize,
    ) -> Result<crate::Address> {
        if extent.incarnation != self.identity.incarnation
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > extent.bytes)
        {
            return Err(Error::corruption(
                "journal locator is outside its approved record",
            ));
        }
        self.io
            .segments
            .payload_address(extent.offset + offset, bytes)
    }

    fn operation_id_at(&self, offset: usize, part: u8) -> Result<u128> {
        let delta = (offset as u64)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        let sequence = self
            .state()?
            .committed
            .sequence
            .checked_add(delta)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        Ok(self.operation_id(sequence, part))
    }

    fn operation_id(&self, sequence: u64, part: u8) -> u128 {
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/journal/operation/v1");
        hash.update(&self.identity.incarnation);
        hash.update(&sequence.to_be_bytes());
        if part != 0 {
            hash.update(&[part]);
        }
        let mut first16 = [0u8; 16];
        first16.copy_from_slice(&hash.finalize().as_bytes()[..16]);
        u128::from_be_bytes(first16) >> 1
    }

    /// Stage only the durable checkpoint cursor update without charging transaction write budget
    /// for its committed-guard check. Callers that advance the cut must also retire covered
    /// batch-head overrides in the same transaction.
    fn stage_checkpoint_cursor_only(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        if !tx.belongs_to(&self.store) {
            return Err(Error::corruption(
                "checkpoint transaction belongs to another store",
            ));
        }
        let key = self.identity.checkpoint_key();
        if tx.has_pending_prefix(&key) {
            return Err(Error::corruption(
                "durable checkpoint and shard cut disagree",
            ));
        }
        let saved = tx.get_committed(&key)?;
        if self.identity.read_cursor(saved.as_deref())? != start {
            return Err(Error::corruption(
                "durable checkpoint and shard cut disagree",
            ));
        }
        self.identity.put_cursor(tx, cursor)
    }

    #[cfg(test)]
    fn stage_checkpoint_cursor(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        self.stage_checkpoint_cursor_only(tx, start, cursor)?;
        self.retire_checkpointed_heads(tx, cursor.sequence)
    }

    fn lock_writer(&self) -> Result<MutexGuard<'_, ()>> {
        use model::io::trace::{self, Stage};
        let trace = trace::enabled().then(trace::current).flatten();
        let _waiting = trace
            .as_ref()
            .map(|trace| trace.span(Stage::ShardWriterWait));
        self.healthy()?;
        self.sync.writer.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("shard writer lock poisoned; journal fenced".into())
        })
    }

    pub fn has_pending(&self) -> Result<bool> {
        self.healthy()?;
        let state = self.state()?;
        Ok(state.checkpointed != state.committed)
    }
}

#[cfg(test)]
mod tests;
