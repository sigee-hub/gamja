//! Bounded batched dispatch from admission through durable group commit and projection.

mod barrier;
mod dispatch;
mod publication;
#[cfg(test)]
mod tests;

pub use barrier::BarrierGuard;
pub use publication::{BatchOutcomes, BatchPublication, Work};

use super::{
    Access, ActiveSlot, ApprovalJournal, Checkpoint, Decision, LogRead, LogReadCursor, Payload,
    PendingStatus, Receipt, ReplicatedRecord, Schedule, SlotReplacement, check_footprint,
};
#[cfg(test)]
use super::{BatchRecord, MAX_BATCH};
use crate::{
    Error, Result, Transaction,
    budget::MemoryLease,
    journal::{BarrierCounts, Record},
};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fence for approval executor.
use std::{
    sync::{Condvar, Mutex, MutexGuard},
    time::Duration,
};

/// Fixed worker storage is charged to the Store. Deep footprint and payload
/// storage remains covered by the ingress request credits carried by F and D.
pub struct Executor<F, D, const SLOTS: usize> {
    journal: ApprovalJournal,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    schedule: Mutex<Schedule<F, D, SLOTS>>,
    changed: Condvar,
    barrier_changed: Condvar,
    _memory: MemoryLease,
}

impl<F, D, const SLOTS: usize> Executor<F, D, SLOTS> {
    pub fn new(journal: ApprovalJournal) -> Result<Self> {
        let schedule = Schedule::new(0)?;
        let memory = journal
            .store()
            .reserve_memory(std::mem::size_of::<Self>())?;
        Ok(Self {
            journal,
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            schedule: Mutex::new(schedule),
            changed: Condvar::new(),
            barrier_changed: Condvar::new(),
            _memory: memory,
        })
    }

    pub fn register<R: Ord>(&self, footprint: F) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        if schedule.closed || self.journal.store().is_draining() {
            return Err(Error::ResourceExhausted(
                "approval Store admission is closed".into(),
            ));
        }
        schedule.register_canonical(footprint)
    }

    pub fn prepared(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, false)
    }

    /// A barrier has a footprint and an outcome, but produces no journal record.
    pub fn barrier(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, true)
    }

    fn prepare(&self, receipt: Receipt, decision: D, barrier: bool) -> Result<()> {
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        schedule.prepare(receipt, decision, barrier)?;
        self.changed.notify_one();
        Ok(())
    }

    pub fn cancel(&self, receipt: Receipt) -> Result<(F, Option<D>)> {
        let mut schedule = self.lock()?;
        let canceled = schedule.cancel(receipt)?;
        self.notify_all();
        Ok(canceled)
    }

    /// Fence new receipts while allowing already admitted bodies to settle.
    pub fn close_admission(&self) -> Result<()> {
        let mut schedule = self.lock()?;
        schedule.closed = true;
        self.notify_all();
        Ok(())
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        let schedule = self.lock()?;
        Ok(schedule.closed && schedule.active == 0)
    }

    pub fn require_healthy(&self) -> Result<()> {
        self.journal.healthy()
    }

    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.journal.pending_status()
    }

    pub fn barrier_counts(&self) -> [BarrierCounts; 2] {
        self.journal.barrier_counts()
    }

    /// Cumulative proof records read across both physical journal lanes.
    pub fn proof_read_count(&self) -> u64 {
        self.journal.proof_read_count()
    }

    pub fn last_order(&self) -> u64 {
        self.journal.last_order()
    }

    pub fn last_term(&self) -> u64 {
        self.journal.last_term()
    }

    pub fn visible_sequences(&self) -> [u64; 2] {
        self.journal.visible_sequences()
    }

    /// Durably append a pre-ordered Tier 1 replicated batch onto lane 0 without projecting it
    /// (see [`ApprovalJournal::append_replicated`]).
    pub fn append_replicated(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        let result = self.journal.append_replicated(records);
        if result.is_ok()
            && let Ok(_schedule) = self.schedule.lock()
        {
            self.notify_all();
        }
        result
    }

    /// Durably append a leadership barrier in `term` onto lane 0, returning its order
    /// (see [`ApprovalJournal::append_barrier`]).
    pub fn append_barrier(&self, term: u64) -> Result<u64> {
        self.journal.append_barrier(term)
    }

    /// Highest order projected into read views (see [`ApprovalJournal::projected_order`]).
    pub fn projected_order(&self) -> u64 {
        self.journal.projected_order()
    }

    /// Project committed records through `order` (see [`ApprovalJournal::project_through`]).
    pub fn project_through(
        &self,
        order: u64,
        project: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        let result = self.journal.project_through(order, project);
        if result.is_ok()
            && let Ok(_schedule) = self.schedule.lock()
        {
            self.notify_all();
        }
        result
    }

    /// Read durable replicated entries after `after_order` (see [`ApprovalJournal::read_log`]).
    pub fn read_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.journal.read_log(
            after_order,
            cursor,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    /// Creation term of the held entry at `order` (see [`ApprovalJournal::term_at`]).
    pub fn term_at(&self, order: u64) -> Result<Option<u64>> {
        self.journal.term_at(order)
    }

    /// Remove the uncommitted suffix after `order` (see [`ApprovalJournal::truncate_after`]).
    pub fn truncate_after(&self, order: u64) -> Result<()> {
        self.journal.truncate_after(order)
    }

    /// Scan all uncheckpointed slots across both lanes (see [`ApprovalJournal::scan_active_slots`]).
    pub fn scan_active_slots(&self) -> Result<(u64, [u64; 2], Vec<ActiveSlot>)> {
        self.journal.scan_active_slots()
    }

    /// Inspect and atomically replace active journal slots without using any free ring slot.
    pub fn apply_slot_replacements<R>(
        &self,
        plan: impl FnOnce(u64, [u64; 2], &[ActiveSlot]) -> Result<(Vec<SlotReplacement>, R)>,
    ) -> Result<R> {
        self.journal.apply_slot_replacements(plan)
    }

    /// Run `f` under both the replication gate and checkpoint scan lock.
    pub fn with_slot_scan_gate<R>(
        &self,
        f: impl FnOnce(u64, [u64; 2], &[ActiveSlot]) -> Result<R>,
    ) -> Result<R> {
        self.journal.with_slot_scan_gate(f)
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self, lane: usize) {
        self.journal.inject_proof_write_failure(lane);
    }

    /// A fenced owner cannot execute more work. Return commands that never
    /// reached a lane so the server can complete their waiting clients.
    pub fn reject_undispatched(&self, mut reject: impl FnMut(D)) {
        let mut pending: [Option<(F, Option<D>)>; SLOTS] = std::array::from_fn(|_| None);
        {
            let Ok(mut schedule) = self.schedule.lock() else {
                self.journal.fence();
                self.notify_all();
                return;
            };
            if self.journal.healthy().is_ok() {
                return;
            }
            schedule.closed = true;
            for (index, destination) in pending.iter_mut().enumerate() {
                let Some(entry) = &schedule.entries[index] else {
                    continue;
                };
                if matches!(
                    entry.phase,
                    super::Phase::Running | super::Phase::BarrierWaiting
                ) {
                    continue;
                }
                let receipt = entry.receipt;
                if let Ok(cancelled) = schedule.cancel(receipt) {
                    *destination = Some(cancelled);
                }
            }
            self.notify_all();
        }
        for (_, decision) in pending.into_iter().flatten() {
            if let Some(decision) = decision {
                reject(decision);
            }
        }
    }

    pub fn checkpoint<'store>(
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

    /// Capture prerequisites before entering COW. Returning `false` with the
    /// unchanged transaction commits the preceding records and leaves this one pending.
    pub fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        let result = self
            .journal
            .checkpoint_prepared(maximum, prepare, apply, retire);
        let _schedule = self.lock()?;
        self.notify_all();
        result
    }

    /// An exclusively borrowed executor cannot admit work while its Store is
    /// draining. Refuse to abandon queued, preparing, or uncheckpointed work.
    pub fn drain(&mut self, timeout: Duration) -> Result<u64> {
        self.require_checkpointed_idle()?;
        self.journal.store().drain(timeout)
    }

    /// Reclaim registered shared and historical payload spaces after the GC root commits.
    pub fn reclaim_segments(
        &self,
        maintenance: &crate::Maintenance<'_>,
        keep: &mut dyn FnMut(crate::Address) -> Result<bool>,
    ) -> Result<u64> {
        self.require_checkpointed_idle()?;
        maintenance.reclaim_journal_payloads(self.journal.store(), keep)
    }

    fn require_checkpointed_idle(&self) -> Result<()> {
        if self.lock()?.active != 0 {
            return Err(Error::Conflict(
                "shared GC requires an idle approval executor".into(),
            ));
        }
        self.journal.require_checkpointed()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Schedule<F, D, SLOTS>>> {
        self.schedule.lock().map_err(|_| self.poisoned())
    }

    fn notify_all(&self) {
        self.changed.notify_all();
        self.barrier_changed.notify_all();
    }

    fn poisoned(&self) -> Error {
        self.journal.fence();
        self.notify_all();
        Error::OutcomeUnknown("approval executor lost its schedule; reopen the Store".into())
    }
}
