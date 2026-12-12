//! Request ownership and worker handoff for the shared approval Store.

mod block;
mod checkpoint;
mod dispatch;
mod handles;
mod quorum;
mod quota;
#[cfg(test)]
mod s3_migration_tests;
#[cfg(test)]
mod tests;
mod types;

pub use block::{Block, BlockWrite};
pub use handles::{Completion, FileWrite, Put};
pub use types::{DrainedShared, Outcome};

use super::Footprint;
use crate::{Files, Pool, SharedPool, block as pool_block};
use checkpoint::CheckpointSync;
#[cfg(test)]
use contracts::block::BlockAdmin;
use contracts::routing::ShardId;
#[cfg(test)]
use model::ObjectCondition;
use model::{DatasetId, Error, OrderedMutex, OrderedRwLock, Result};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
use std::{
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
pub(super) use types::Action;
pub(crate) use types::Job;
use types::{Control, QuorumMode, Reply, SLOTS};
use volume::{
    Limits,
    journal::approval::{
        ApprovalJournal, BarrierGuard, LogRead, LogReadCursor, PendingStatus, ReplicatedRecord,
    },
};

/// Decoded payload and identity of a committed `GJS1` secondary-shard decision forwarded from Shard 0.
pub struct RoutedShardEntry<'a> {
    pub epoch: u64,
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: &'a [u8],
    pub payload: &'a [u8],
}

/// Callback installed on Shard 0's [`Runtime`] to project committed `GJS1` entries onto secondary shards.
pub type ShardProjectHook = Arc<dyn Fn(u32, RoutedShardEntry<'_>) -> Result<()> + Send + Sync>;

/// Observes the committed KV operations of a replicated table mutation after they become visible.
pub type TableKvProjectObserver = Arc<dyn Fn(&[volume::KvOp<'_>]) + Send + Sync>;

/// Callback installed on Shard 0's [`Runtime`] to forward `SupersedeDescriptor` commands to secondary shards.
pub type ShardSupersedeHook = Arc<
    dyn Fn(
            u32,
            &[contracts::replication::SupersedeDescriptor],
        ) -> Result<Vec<contracts::replication::SupersedeOutcome>>
        + Send
        + Sync,
>;

/// Callback installed on Shard 0's [`Runtime`] to forward v2 descriptor format stamps to secondary shards.
pub type ShardStampHook = Arc<dyn Fn(u32) -> Result<u32> + Send + Sync>;

const QUORUM_LOCK_LEVEL: u8 = 5;
const CHECKPOINT_SIGNAL_LOCK_LEVEL: u8 = 6;

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    pub(crate) bound: SharedPool<Job, SLOTS>,
    shard_id: AtomicU32,
    shard_router: parking_lot::RwLock<Option<ShardProjectHook>>,
    shard_supersede_router: parking_lot::RwLock<Option<ShardSupersedeHook>>,
    shard_stamp_router: parking_lot::RwLock<Option<ShardStampHook>>,
    routed_apply_lock: parking_lot::Mutex<()>,
    checkpoint_signal: OrderedMutex<CHECKPOINT_SIGNAL_LOCK_LEVEL, bool>,
    checkpoint_wakeup: Condvar,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
    checkpoint_sync: Mutex<CheckpointSync>,
    checkpoint_done: Condvar,
    quorum: OrderedRwLock<QUORUM_LOCK_LEVEL, QuorumMode>,
    fenced: AtomicBool,
}

impl Runtime {
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Arc<Self>> {
        Self::from_shared_pool(Pool::open_shared(paths, limits)?)
    }

    pub(crate) fn from_shared_pool(bound: SharedPool<Job, SLOTS>) -> Result<Arc<Self>> {
        let has_recovered_pending = !bound.shared.executor.pending_status()?.is_empty();
        let runtime = Arc::new(Self {
            bound,
            shard_id: AtomicU32::new(0),
            shard_router: parking_lot::RwLock::new(None),
            shard_supersede_router: parking_lot::RwLock::new(None),
            shard_stamp_router: parking_lot::RwLock::new(None),
            routed_apply_lock: parking_lot::Mutex::new(()),
            checkpoint_signal: OrderedMutex::new(has_recovered_pending),
            checkpoint_wakeup: Condvar::new(),
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
            checkpoint_sync: Mutex::new(CheckpointSync::default()),
            checkpoint_done: Condvar::new(),
            quorum: OrderedRwLock::new(QuorumMode::Standalone),
            fenced: AtomicBool::new(false),
        });
        super::files::install_files_approval(&runtime)?;
        Ok(runtime)
    }

    pub fn set_shard_id(&self, shard_id: u32) {
        self.shard_id.store(shard_id, Ordering::Release);
    }

    pub fn shard_id(&self) -> u32 {
        self.shard_id.load(Ordering::Acquire)
    }

    pub fn set_shard_project_hook(&self, hook: ShardProjectHook) {
        *self.shard_router.write() = Some(hook);
    }

    pub fn set_shard_supersede_hooks(&self, supersede: ShardSupersedeHook, stamp: ShardStampHook) {
        *self.shard_supersede_router.write() = Some(supersede);
        *self.shard_stamp_router.write() = Some(stamp);
    }

    pub(super) fn shard_supersede_hook(&self) -> Option<ShardSupersedeHook> {
        self.shard_supersede_router.read().clone()
    }

    pub(super) fn shard_stamp_hook(&self) -> Option<ShardStampHook> {
        self.shard_stamp_router.read().clone()
    }

    pub(super) fn shard_project_hook(&self) -> Option<ShardProjectHook> {
        self.shard_router.read().clone()
    }

    /// Durably append and project one committed `GJS1` decision routed from Shard 0 onto this
    /// secondary shard's own embedded `BlockContainer` approval journal and `Store`.
    pub fn apply_routed_entry(&self, entry: RoutedShardEntry<'_>) -> Result<()> {
        let _guard = self.routed_apply_lock.lock();
        let next_order = self.last_order().saturating_add(1);
        let term = entry.term.max(self.last_term()).max(1);
        let record = ReplicatedRecord {
            order: next_order,
            epoch: entry.epoch,
            term,
            origin_incarnation: entry.origin_incarnation,
            origin_sequence: entry.origin_sequence,
            mutation: entry.mutation,
            payload: entry.payload,
        };
        let mut attempts = 0usize;
        loop {
            match self.append_replicated_batch(std::slice::from_ref(&record)) {
                Ok(_) => break,
                Err(error) if ApprovalJournal::needs_checkpoint(&error) && attempts < 8 => {
                    attempts += 1;
                    let limit = self.checkpoint_batch_limit();
                    if self.checkpoint(limit)? == 0 {
                        return Err(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        self.project_through(next_order)?;
        Ok(())
    }

    /// Initialize and register the table view's observer while replicated table KV applies
    /// are excluded, so a commit cannot be missed between the initial read and registration.
    pub fn install_table_kv_project_observer(
        &self,
        observer: TableKvProjectObserver,
        initialize: impl FnOnce(),
    ) {
        let mut slot = self.bound.shared.table_kv_observer.write();
        initialize();
        *slot = Some(observer);
    }

    fn fence_poisoned(&self, message: &'static str) -> Error {
        self.fenced.store(true, Ordering::Release);
        Error::OutcomeUnknown(message.into())
    }

    pub fn last_order(&self) -> u64 {
        self.bound.shared.executor.last_order()
    }

    pub fn last_term(&self) -> u64 {
        self.bound.shared.executor.last_term()
    }

    pub fn visible_sequences(&self) -> [u64; 2] {
        self.bound.shared.executor.visible_sequences()
    }

    /// Durably append a pre-ordered Tier 1 replicated batch onto lane 0 as uncommitted log
    /// entries. Nothing becomes visible until [`Self::project_through`] learns the commit.
    pub fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.bound.shared.executor.append_replicated(records)
    }

    /// Durably append an uncommitted leadership barrier created in `term`, returning its order.
    pub fn append_leadership_barrier(&self, term: u64) -> Result<u64> {
        self.bound.shared.executor.append_barrier(term)
    }

    /// Highest replicated order projected into Block, Files, S3, manifest and table views.
    pub fn projected_order(&self) -> u64 {
        self.bound.shared.executor.projected_order()
    }

    /// Project every committed replicated entry through `order` into Block, Files, S3, and
    /// table KV views, returning the new projected order.
    pub fn project_through(&self, order: u64) -> Result<u64> {
        self.project_through_skipping_routed(order, u64::MAX)
    }

    /// Project every committed replicated entry through `order`, skipping `GJS1` secondary-shard
    /// fan-out for entries with `decision.order >= skip_routed_from`.
    pub fn project_through_skipping_routed(
        &self,
        order: u64,
        skip_routed_from: u64,
    ) -> Result<u64> {
        let shared = &self.bound.shared;
        let router = self.shard_project_hook();
        let projected = shared
            .executor
            .project_through(order, |payload, record, decision| {
                shared.project_with_router(
                    &self.bound.pool.store,
                    payload,
                    record,
                    decision,
                    router.as_ref(),
                    skip_routed_from,
                )
            })?;
        self.notify_checkpoint_progress();
        self.notify_checkpoint_if_needed();
        Ok(projected)
    }

    /// Remove the uncommitted replicated suffix after `order`.
    pub fn truncate_replicated_after(&self, order: u64) -> Result<()> {
        self.bound.shared.executor.truncate_after(order)
    }

    /// Read held replicated log entries after `after_order`, resuming from `cursor` when valid.
    pub fn read_replicated_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.bound.shared.executor.read_log(
            after_order,
            cursor,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    /// Creation term of the held replicated entry at `order`.
    pub fn replicated_term_at(&self, order: u64) -> Result<Option<u64>> {
        self.bound.shared.executor.term_at(order)
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }

    pub fn require_healthy(&self) -> Result<()> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.bound.shared.executor.require_healthy()
    }

    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.bound.shared.executor.pending_status()
    }

    pub fn barrier_counts(&self) -> [volume::journal::BarrierCounts; 2] {
        self.bound.shared.executor.barrier_counts()
    }

    pub(crate) fn enter_barrier(
        &self,
        footprint: Footprint,
    ) -> Result<BarrierGuard<'_, Footprint, Job, SLOTS>> {
        self.bound.shared.executor.enter_barrier(footprint)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        self.require_healthy()?;
        self.bound.pool.filesystem(dataset, create)
    }

    pub fn block_owner(self: &Arc<Self>, shard: ShardId) -> Block {
        Block::new(
            self.clone(),
            Arc::new(pool_block::NativeBlockShard::new(
                self.bound.pool.store.clone(),
                shard,
                self.bound.pool.blob.slab().clone(),
            )),
        )
    }

    pub fn close_admission(&self) -> Result<()> {
        let result = self.bound.shared.executor.close_admission();
        self.notify_checkpoint();
        result
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        self.bound.shared.executor.is_closed_and_idle()
    }

    /// The server closes ingress and joins the worker set before calling drain.
    /// Keeps the drained `Pool` and journal segments open for offline maintenance.
    pub fn drain_into_maintenance(mut self, timeout: Duration) -> Result<DrainedShared> {
        if let Some(coord) = self.quorum() {
            coord.shutdown();
        }
        self.bound.shared.executor.require_healthy()?;
        if !self.is_closed_and_idle()? {
            return Err(Error::Conflict(
                "approval workers must settle before draining".into(),
            ));
        }
        let batch = self.checkpoint_batch_limit();
        while self.checkpoint(batch)? != 0 {}
        let generation = self.bound.shared.executor.drain(timeout)?;
        Ok(DrainedShared {
            bound: self.bound,
            generation,
        })
    }

    /// The server closes ingress and joins the worker set before calling drain.
    pub fn drain(self, timeout: Duration) -> Result<u64> {
        Ok(self.drain_into_maintenance(timeout)?.generation())
    }
}
