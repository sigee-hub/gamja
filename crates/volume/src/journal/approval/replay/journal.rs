//! Recovery, checkpointing, fencing, and status queries for [`ApprovalJournal`].

use super::{
    ApprovalJournal, Checkpoint, Decision, Payload, PendingStatus,
    log::{durable_streams, log_end},
    merge::{
        APPROVAL_CHECKPOINT_KEY_BYTES, Replay, checkpoint_key, decode_checkpoint_cursor, merge,
    },
};
use crate::journal::{
    BUFFER_CHARGE, BarrierCounts, Record, SLOTS, Shard,
    format::{CHECKPOINT_KEY_BYTES, CURSOR_VALUE_BYTES, Cursor},
    override_slot::override_delete_cost,
    trim::head_delete_cost,
};
use crate::{
    Error, Result, Store, Transaction,
    budget::WriteCost,
    fault::{WritePhase, must_fence},
};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fences for checkpoint & replication gates.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};

static NEXT_JOURNAL_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Exact write cost of staging both lane cursors and the paired approval checkpoint cursor.
const CHECKPOINT_TAIL_COST: WriteCost = WriteCost {
    operations: 3,
    bytes: 2 * (CHECKPOINT_KEY_BYTES + CURSOR_VALUE_BYTES) + APPROVAL_CHECKPOINT_KEY_BYTES + 16,
};

impl ApprovalJournal {
    /// Another checkpoint already holds the checkpoint lock (transient contention).
    pub const CHECKPOINT_BUSY: &'static str = "approval checkpoint is busy";
    /// The visible lane frontier moved while the checkpoint cut was read (transient contention).
    pub const CHECKPOINT_CUT_CHANGED: &'static str = "approval checkpoint cut changed";
    /// Lane 0 has no free slot for a replicated batch until a checkpoint runs (capacity).
    pub const LANE_NEEDS_CHECKPOINT_SPACE: &'static str =
        "Store approval lane needs checkpoint space";
    /// No lane has a free slot until a checkpoint runs (capacity).
    pub const LANES_NEED_CHECKPOINT_SPACE: &'static str =
        "Store approval lanes need checkpoint space";
    /// Not even the oldest pending approval fits one checkpoint transaction (permanent:
    /// retrying the same checkpoint cannot make progress).
    pub const CHECKPOINT_UNFIT: &'static str = "first approval does not fit a checkpoint";
    const NEEDS_CHECKPOINT: [&'static str; 3] = [
        Self::LANE_NEEDS_CHECKPOINT_SPACE,
        Self::LANES_NEED_CHECKPOINT_SPACE,
        Shard::NEEDS_CHECKPOINT,
    ];

    pub(super) fn checkpoint_space_exhausted(sentinel: &'static str) -> Error {
        debug_assert!(Self::NEEDS_CHECKPOINT.contains(&sentinel));
        Error::ResourceExhausted(sentinel.into())
    }

    /// Returns `true` when `error` is the checkpoint-lock busy sentinel.
    pub fn is_checkpoint_busy(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_BUSY)
    }

    /// Returns `true` when a checkpoint (or the raw writer it needs) failed on transient
    /// contention and the SAME checkpoint call should be retried after backoff.
    pub fn is_checkpoint_contention(error: &Error) -> bool {
        Self::is_checkpoint_busy(error)
            || matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_CUT_CHANGED)
            || Store::is_raw_writer_contention(error)
    }

    /// Reject a request whose approval can never fit one checkpoint transaction
    /// under the configured write limit. The limit is static, so the identical
    /// request can never succeed: this is a request rejection (`InvalidArgument`,
    /// [`RetryClass::Permanent`](crate::fault::RetryClass::Permanent)), not
    /// backpressure. `what` names the approval kind, e.g. `"S3"`.
    pub fn request_unfit(what: &str) -> Error {
        Error::InvalidArgument(format!("{what} approval does not fit a checkpoint").into())
    }

    /// Returns `true` when a checkpoint cannot make progress because its first approval
    /// does not fit one checkpoint transaction.
    pub fn is_checkpoint_unfit(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m) if m == Self::CHECKPOINT_UNFIT)
    }

    /// Returns `true` when an append/apply failed only because journal slots are exhausted:
    /// running a checkpoint frees space and the rejected operation may be retried.
    pub fn needs_checkpoint(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(m)
            if Self::NEEDS_CHECKPOINT.contains(&m.as_ref()))
    }

    /// Opens the exact pair of lanes and derives the next order from durable state.
    /// The caller publishes the replayed view only after recovery succeeds.
    pub fn recover(
        lanes: [Shard; 2],
        mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Self> {
        if !Arc::ptr_eq(&lanes[0].store, &lanes[1].store)
            || lanes[0].identity.shard == lanes[1].identity.shard
        {
            return Err(Error::InvalidArgument(
                "approval lanes must be distinct in one Store".into(),
            ));
        }
        let snapshot = lanes[0].store.snapshot()?;
        let mut streams = durable_streams(&lanes)?;
        let key = checkpoint_key(&lanes);
        let (checkpoint_order, checkpoint_term) =
            decode_checkpoint_cursor(snapshot.get(&key)?.as_deref())?;
        if checkpoint_order == 0 && streams.iter().any(|stream| stream.cursor.sequence != 0) {
            return Err(Error::Corruption(
                "approval checkpoint is missing its order".into(),
            ));
        }
        drop(snapshot);
        let _memory = lanes[0].store.reserve_memory(lanes.len() * BUFFER_CHARGE)?;
        // Replicated records above the checkpoint are not known to be committed after a
        // restart: they stay durable but unprojected until commit is learned again.
        let (_, last_replayed, _, ends) =
            merge(&mut streams, usize::MAX, |payload, record, decision| {
                if decision.term != 0 && decision.order > checkpoint_order {
                    return Ok(false);
                }
                if decision.is_barrier() {
                    return Ok(true);
                }
                apply(payload, record, decision).map(|()| true)
            })?;
        let (last_order, last_term) = log_end(&lanes, (checkpoint_order, checkpoint_term))?;
        let projected = checkpoint_order.max(last_replayed);
        Ok(Self {
            lanes,
            active: AtomicU8::new(0),
            order: AtomicU64::new(last_order),
            term: AtomicU64::new(last_term),
            projected: AtomicU64::new(projected),
            visible: ends.map(|cut| AtomicU64::new(cut.sequence)),
            instance: NEXT_JOURNAL_INSTANCE.fetch_add(1, Ordering::Relaxed),
            truncation_generation: AtomicU64::new(0),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for journal checkpointing.
            checkpoint: Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for replication ordering.
            replication_gate: Mutex::new(()),
        })
    }

    #[cfg(test)]
    pub(in crate::journal::approval) fn checkpoint<'store>(
        &'store self,
        maximum: usize,
        mut apply: impl FnMut(
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<Transaction<'store>>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.checkpoint_prepared(
            maximum,
            |_| Ok(()),
            |_, tx, payload, record, decision| {
                apply(tx, payload, record, decision).map(|tx| (tx, true))
            },
            retire,
        )
    }

    /// Prepare against the captured lane prefixes before taking the Store writer.
    pub(in crate::journal::approval) fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        mut apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.healthy()?;
        let store = &self.lanes[0].store;
        if maximum == 0
            || maximum.saturating_add(CHECKPOINT_TAIL_COST.operations)
                > store.limits().max_write_operations
        {
            return Err(Error::InvalidArgument(
                "approval checkpoint batch outside Store limits".into(),
            ));
        }
        let _checkpoint = self
            .checkpoint
            .try_lock()
            .map_err(|_| Error::ResourceExhausted(Self::CHECKPOINT_BUSY.into()))?;
        // Each frontier is monotone. Two equal observations describe one common
        // instant, so the cut cannot contain a dependent without its predecessor.
        let read_cut = || {
            self.visible
                .each_ref()
                .map(|lane| lane.load(Ordering::SeqCst))
        };
        let visible = read_cut();
        if visible != read_cut() {
            return Err(Error::ResourceExhausted(
                Self::CHECKPOINT_CUT_CHANGED.into(),
            ));
        }
        let mut streams = [
            Replay::new(&self.lanes[0], visible[0])?,
            Replay::new(&self.lanes[1], visible[1])?,
        ];
        let starts = streams.each_ref().map(|stream| stream.cursor);
        if starts.each_ref().map(|cursor| cursor.sequence) == visible {
            return Ok(self.checkpoint_result(starts, 0));
        }
        let _memory = store.reserve_memory(self.lanes.len() * BUFFER_CHARGE)?;
        let context = prepare(visible)?;
        let tx = store.begin_write()?;
        let limit = store.limits().write_limit();
        let mut pending_heads = [
            self.lanes[0].pending_heads_through(&tx, visible[0])?,
            self.lanes[1].pending_heads_through(&tx, visible[1])?,
        ];
        let mut pending_overrides = [
            self.lanes[0].pending_overrides_through(&tx, visible[0])?,
            self.lanes[1].pending_overrides_through(&tx, visible[1])?,
        ];
        let mut retired_overrides: [Vec<u64>; 2] = [Vec::new(), Vec::new()];
        let mut writer = Some(tx);
        let (count, last_order, last_term, ends) =
            merge(&mut streams, maximum, |payload, record, decision| {
                let lane = payload.lane();
                let seq = record.sequence();
                let retire_count = pending_heads[lane]
                    .iter()
                    .take_while(|head| head.retire_at <= seq)
                    .count();
                let override_count = pending_overrides[lane]
                    .iter()
                    .take_while(|ov| ov.sequence <= seq)
                    .count();
                let retire_cost =
                    head_delete_cost(retire_count) + override_delete_cost(override_count);
                let mut tx = writer
                    .take()
                    .ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
                if !(tx.write_cost() + retire_cost + CHECKPOINT_TAIL_COST).fits(limit) {
                    writer = Some(tx);
                    return Ok(false);
                }
                let (mut tx, applied) = if decision.is_barrier() {
                    (tx, true)
                } else {
                    tx.set_reserved_write_cost(retire_cost);
                    let (mut tx, applied) = apply(&context, tx, payload, record, decision)?;
                    tx.set_reserved_write_cost(WriteCost::default());
                    (tx, applied)
                };
                if applied {
                    for _ in 0..retire_count {
                        let head = pending_heads[lane].pop_front().ok_or_else(|| {
                            Error::Corruption("missing planned batch-head override".into())
                        })?;
                        tx.delete(&head.key)?;
                    }
                    for _ in 0..override_count {
                        let ov = pending_overrides[lane].pop_front().ok_or_else(|| {
                            Error::Corruption("missing planned slot override".into())
                        })?;
                        tx.delete(&ov.key)?;
                        retired_overrides[lane].push(ov.sequence);
                    }
                }
                writer = Some(tx);
                Ok(applied)
            })?;
        if count == 0 {
            return Err(Error::ResourceExhausted(Self::CHECKPOINT_UNFIT.into()));
        }
        let mut tx = writer.ok_or_else(|| Error::Corruption("missing checkpoint writer".into()))?;
        for (index, shard) in self.lanes.iter().enumerate() {
            shard.stage_checkpoint_cursor_only(&mut tx, starts[index], ends[index])?;
            debug_assert!(
                ends[index].sequence == starts[index].sequence
                    || shard
                        .pending_heads_through(&tx, ends[index].sequence)?
                        .is_empty()
            );
        }
        let key = checkpoint_key(&self.lanes);
        if tx.has_pending_prefix(&key) {
            return Err(Error::corruption(
                "approval checkpoint cursor modified during apply",
            ));
        }
        let (previous_order, previous_term) =
            decode_checkpoint_cursor(tx.get_committed(&key)?.as_deref())?;
        let new_order = previous_order.max(last_order);
        let new_term = previous_term.max(last_term);
        if new_term == 0 {
            tx.put(&key, &new_order.to_be_bytes())?;
        } else {
            let mut value = [0u8; 16];
            value[..8].copy_from_slice(&new_order.to_be_bytes());
            value[8..].copy_from_slice(&new_term.to_be_bytes());
            tx.put(&key, &value)?;
        }
        if let Err(error) = tx.commit() {
            if store.is_fenced() || must_fence(&error, WritePhase::Staged) {
                self.fence();
            }
            return Err(error);
        }
        let cut = self.checkpoint_result(ends, count);
        // The root is durable, but neither proof ring may reuse the committed
        // slots until the caller has retired both sides of the read view.
        if let Err(error) = retire(&cut) {
            self.fence();
            return Err(Error::OutcomeUnknown(
                format!("approval checkpoint committed but projection retirement failed: {error}")
                    .into(),
            ));
        }
        for ((shard, end), retired) in self.lanes.iter().zip(ends).zip(&retired_overrides) {
            shard.clear_override_bits(retired);
            match shard.state() {
                Ok(mut state) => state.checkpointed = end,
                Err(error) => {
                    self.fence();
                    return Err(Error::OutcomeUnknown(
                        format!("approval checkpoint committed but needs recovery: {error}").into(),
                    ));
                }
            }
        }
        Ok(cut)
    }

    fn checkpoint_result(&self, ends: [Cursor; 2], count: usize) -> Checkpoint {
        Checkpoint {
            store: self.store().id(),
            lanes: std::array::from_fn(|lane| {
                (self.lanes[lane].identity.incarnation, ends[lane].sequence)
            }),
            count,
        }
    }

    pub(in crate::journal::approval) fn fence(&self) {
        for lane in &self.lanes {
            lane.fence();
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self, lane: usize) {
        self.lanes[lane].inject_proof_write_failure();
    }

    pub(in crate::journal::approval) fn healthy(&self) -> Result<()> {
        if self.store().is_fenced() {
            return Err(crate::transaction::fenced());
        }
        for shard in &self.lanes {
            shard.healthy()?;
        }
        Ok(())
    }

    pub(in crate::journal::approval) fn require_checkpointed(&self) -> Result<()> {
        self.healthy()?;
        for lane in &self.lanes {
            if lane.has_pending()? {
                return Err(Error::Conflict(
                    "shared GC requires checkpointed approval lanes".into(),
                ));
            }
        }
        Ok(())
    }

    /// Report checkpointable (visible but uncheckpointed) record occupancy for each lane.
    ///
    /// Replicated records awaiting commit are excluded: no checkpoint can retire them, so
    /// counting them would only wake the checkpoint worker into empty passes.
    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.healthy()?;
        let mut lanes = [0usize; 2];
        for ((slot, shard), visible) in lanes.iter_mut().zip(&self.lanes).zip(&self.visible) {
            let state = shard.state()?;
            let pending = visible
                .load(Ordering::Acquire)
                .checked_sub(state.checkpointed.sequence)
                .ok_or_else(|| {
                    Error::Corruption(
                        "approval checkpoint sequence exceeds committed sequence".into(),
                    )
                })?;
            *slot = usize::try_from(pending).map_err(|_| {
                Error::Corruption("approval pending count exceeds platform width".into())
            })?;
        }
        Ok(PendingStatus {
            lanes,
            total: lanes[0] + lanes[1],
            max_lane: SLOTS as usize,
        })
    }

    pub fn barrier_counts(&self) -> [BarrierCounts; 2] {
        [
            self.lanes[0].barrier_counts(),
            self.lanes[1].barrier_counts(),
        ]
    }

    /// Cumulative proof records read across both physical journal lanes.
    pub fn proof_read_count(&self) -> u64 {
        self.lanes[0].proof_read_count() + self.lanes[1].proof_read_count()
    }

    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.store(), store)
    }

    /// Highest durable global approval decision order assigned or applied in this journal.
    pub fn last_order(&self) -> u64 {
        self.order.load(Ordering::Acquire)
    }

    /// Highest durable replicated authority term assigned or applied in this journal (`0` for `GJA1`).
    pub fn last_term(&self) -> u64 {
        self.term.load(Ordering::Acquire)
    }

    /// Current contiguous visibility frontier sequences on lanes `[0, 1]`.
    pub fn visible_sequences(&self) -> [u64; 2] {
        [
            self.visible[0].load(Ordering::SeqCst),
            self.visible[1].load(Ordering::SeqCst),
        ]
    }

    pub(in crate::journal::approval) fn store(&self) -> &crate::Store {
        &self.lanes[0].store
    }
}

#[cfg(test)]
mod sentinel_tests {
    use super::*;

    #[test]
    fn checkpoint_sentinels_classify_exactly() {
        let exhausted = |text: &'static str| Error::ResourceExhausted(text.into());
        for text in [
            ApprovalJournal::CHECKPOINT_BUSY,
            ApprovalJournal::CHECKPOINT_CUT_CHANGED,
            Store::RAW_WRITER_BUSY,
            Store::RAW_WRITER_WAIT_TIMED_OUT,
            Store::RAW_WRITER_WAITER_LIMIT,
            Store::WRITER_ADMISSION_EXHAUSTED,
        ] {
            assert!(
                ApprovalJournal::is_checkpoint_contention(&exhausted(text)),
                "{text}"
            );
            assert!(
                !ApprovalJournal::needs_checkpoint(&exhausted(text)),
                "{text}"
            );
        }
        assert!(ApprovalJournal::is_checkpoint_busy(&exhausted(
            "approval checkpoint is busy"
        )));
        assert!(!ApprovalJournal::is_checkpoint_busy(&exhausted(
            ApprovalJournal::CHECKPOINT_CUT_CHANGED
        )));
        for text in [
            ApprovalJournal::LANE_NEEDS_CHECKPOINT_SPACE,
            ApprovalJournal::LANES_NEED_CHECKPOINT_SPACE,
            Shard::NEEDS_CHECKPOINT,
        ] {
            assert!(
                ApprovalJournal::needs_checkpoint(&exhausted(text)),
                "{text}"
            );
            assert!(
                !ApprovalJournal::is_checkpoint_contention(&exhausted(text)),
                "{text}"
            );
            assert_eq!(
                ApprovalJournal::checkpoint_space_exhausted(text).message(),
                Some(text)
            );
        }
        assert!(ApprovalJournal::is_checkpoint_unfit(&exhausted(
            ApprovalJournal::CHECKPOINT_UNFIT
        )));
        assert!(!ApprovalJournal::is_checkpoint_unfit(&Error::Conflict(
            ApprovalJournal::CHECKPOINT_UNFIT.into()
        )));
        assert!(!ApprovalJournal::is_checkpoint_unfit(&exhausted(
            ApprovalJournal::CHECKPOINT_BUSY
        )));
        for unrelated in [
            ApprovalJournal::CHECKPOINT_UNFIT,
            "overlay WAL checkpoint overflow",
            "Store approval lane 0 is busy",
            "disk full",
        ] {
            assert!(!ApprovalJournal::is_checkpoint_contention(&exhausted(
                unrelated
            )));
            assert!(!ApprovalJournal::needs_checkpoint(&exhausted(unrelated)));
        }
        // Kind is part of the contract: the same text under another kind is not contention.
        assert!(!ApprovalJournal::is_checkpoint_contention(
            &Error::Conflict(ApprovalJournal::CHECKPOINT_BUSY.into())
        ));
        assert!(Store::is_raw_writer_contention(
            &Store::raw_writer_contention(Store::RAW_WRITER_BUSY)
        ));
    }
}
