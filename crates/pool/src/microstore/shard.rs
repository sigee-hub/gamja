#![forbid(unsafe_code)]
//! Owner-scoped storage, telemetry, lifecycle, and replicated block-snapshot methods
//! on [`MicroStoreShard`] (sealing raw `volume::Store` field access).

use super::MicroStoreShard;
use crate::store_view::{ReadSnapshotPort, StoreTelemetryView};
use contracts::{
    block::{BlockVolumeInfo, BlockVolumeRestoreResp, VolumeId},
    branch::{AsOfPoint, BranchId},
    routing::ShardId,
    security_shield::WormLockRecord,
    slab::SlabPort,
    storage::KvDurabilityPort,
};
use model::Result;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use volume::{
    Limits, MemoryTelemetry, Snapshot, Store, Value, block_container::BlockContainer,
    budget::MemoryLease, device::Stats, telemetry::Counters, transaction::Activity,
};

impl MicroStoreShard {
    /// Return the underlying [`Store`] identity (`pool_id`).
    pub fn store_id(&self) -> [u8; 16] {
        ReadSnapshotPort::store_id(self)
    }

    /// Return the backing [`Store`] limits.
    pub fn store_limits(&self) -> &Limits {
        self.store.limits()
    }

    /// Return `true` if this shard's backing store is currently draining.
    pub fn is_draining(&self) -> bool {
        StoreTelemetryView::is_draining(self)
    }

    /// Drain in-flight store operations up to `timeout`, returning the settled generation.
    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        self.store.drain(timeout)
    }

    /// Return read-only store snapshot for consistent local inspection.
    pub fn snapshot(&self) -> Result<Snapshot> {
        ReadSnapshotPort::snapshot(self)
    }

    /// Borrow the shard's embedded [`BlockContainer`].
    pub fn block_container(&self) -> &Arc<BlockContainer> {
        self.store.block_container()
    }

    /// Return blocking storage device statistics.
    pub fn stats(&self) -> Result<Stats> {
        StoreTelemetryView::stats(self)
    }

    /// Return storage device statistics probed via health probe path.
    pub fn probe_stats(&self) -> Result<Stats> {
        StoreTelemetryView::probe_stats(self)
    }

    /// Return non-blocking cached storage device statistics.
    pub fn nonblocking_probe_stats(&self) -> Result<Stats> {
        StoreTelemetryView::nonblocking_probe_stats(self)
    }

    /// Return store memory telemetry.
    pub fn memory_telemetry(&self) -> MemoryTelemetry {
        StoreTelemetryView::memory_telemetry(self)
    }

    /// Return store activity counters.
    pub fn activity(&self) -> Activity {
        StoreTelemetryView::activity(self)
    }

    /// Return store I/O telemetry counters.
    pub fn telemetry(&self) -> Counters {
        StoreTelemetryView::telemetry(self)
    }

    /// Return reusable free segment count.
    pub fn reusable_free_segments(&self) -> u64 {
        StoreTelemetryView::reusable_free_segments(self)
    }

    /// Online grow of an image-backed member device.
    pub fn grow_online_image(&self, device: u32, capacity: u64) -> Result<u64> {
        self.store.grow_online_image(device, capacity)
    }

    /// Online grow of a raw block member device.
    pub fn grow_online_device(&self, device: u32) -> Result<u64> {
        self.store.grow_online_device(device)
    }

    /// Online join of a new image-backed member device.
    pub fn join_online_image(&self, path: &Path, capacity: u64) -> Result<u32> {
        self.store.join_online_image(path, capacity)
    }

    /// Online join of a blank raw block member device.
    pub fn join_online_blank_device(&self, path: &Path) -> Result<u32> {
        self.store.join_online_blank_device(path)
    }

    /// Enumerate active block shard IDs persisted on this shard.
    pub fn active_block_shards(&self) -> Result<Vec<ShardId>> {
        crate::block::active_block_shards(&self.store)
    }

    /// Enumerate real block volumes persisted on this shard.
    pub fn list_block_volumes(
        &self,
        shard: Option<ShardId>,
        limit: usize,
    ) -> Result<Vec<BlockVolumeInfo>> {
        crate::block::list_block_volumes(&self.store, shard, limit)
    }

    /// Look up a single real block volume on this shard.
    pub fn get_block_volume(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
    ) -> Result<Option<BlockVolumeInfo>> {
        crate::block::get_block_volume(&self.store, shard, volume)
    }

    /// Create an O(1) zero-copy COW block branch clone routed through this shard's
    /// Raft-replicated [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn clone_volume_cow_branch(
        &self,
        shard: ShardId,
        source_volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn SlabPort>,
    ) -> Result<crate::block::BlockBranchVolume> {
        crate::block::clone_volume_cow_branch(
            self.branch_store(),
            shard,
            source_volume,
            branch_id,
            as_of,
            slab,
        )
    }

    /// Open an existing COW block branch routed through this shard's Raft-replicated
    /// [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn open_volume_cow_branch(
        &self,
        shard: ShardId,
        volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn SlabPort>,
    ) -> Result<crate::block::BlockBranchVolume> {
        crate::block::open_volume_cow_branch(
            self.branch_store(),
            shard,
            volume,
            branch_id,
            as_of,
            slab,
        )
    }

    /// Restore a detached block volume from a COW snapshot branch through this shard's
    /// Raft-replicated [`crate::branch::BranchStore`] (`KvDurabilityPort`).
    pub fn restore_volume_cow_branch(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
        branch_id: &BranchId,
    ) -> Result<BlockVolumeRestoreResp> {
        crate::block::restore_volume_cow_branch(&self.branch_store(), shard, volume, branch_id)
    }

    /// Return `true` if this shard still has any non-retired block stripe for `volume`.
    pub fn has_live_block_volume(&self, volume: VolumeId) -> Result<bool> {
        crate::block::has_live_block_volume(&self.store, volume)
    }

    /// Read-only point lookup against this shard's backing store.
    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.store.get(key)
    }

    /// Reserve bounded memory against this shard's backing store budget.
    pub fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        StoreTelemetryView::reserve_memory(self, bytes)
    }

    /// Open a background bit-rot scrubber bound to this shard's backing store.
    pub fn bit_rot_scrubber(&self, config: crate::ScrubConfig) -> Result<crate::BitRotScrubber> {
        crate::BitRotScrubber::with_config(Arc::clone(&self.store), config)
    }

    /// Construct a P2 telemetry rollup store bound to this shard's backing store.
    pub fn telemetry_rollup_store(
        &self,
        ring: Arc<crate::TelemetryRingBuffer>,
    ) -> crate::TelemetryRollupStore {
        crate::TelemetryRollupStore::new(Arc::clone(&self.store), ring)
    }

    /// List persisted WORM locks on this shard's backing store (read-only).
    pub fn list_worm_locks(&self) -> Result<Vec<WormLockRecord>> {
        crate::WormLockStore::new(Arc::clone(&self.store)).list_worm_locks()
    }

    /// Evaluate ILM lifecycle rules against this shard, skipping when fenced or draining.
    pub fn evaluate_ilm(
        &self,
        rules: &[crate::IlmRule],
        objects: &[crate::IlmObject],
        now_ms: u64,
    ) -> Result<crate::IlmPlan> {
        crate::IlmEvaluator::evaluate_for_store(&self.store, rules, objects, now_ms)
    }

    /// Check quota admission against this shard's backing store state.
    pub fn admit_quota_write(
        &self,
        enforcer: &crate::QuotaEnforcer,
        scope: &crate::QuotaScope,
        add_logical_bytes: u64,
        add_physical_bytes: u64,
        io_bytes: u64,
        now_ms: u64,
    ) -> Result<crate::QuotaAdmission> {
        enforcer.admit_write_for_store(
            &self.store,
            scope,
            add_logical_bytes,
            add_physical_bytes,
            io_bytes,
            now_ms,
        )
    }

    /// Return the exact durable logical byte usage for `dataset` on this shard (persisted
    /// counter plus any uncheckpointed approval-journal entries at the same snapshot).
    pub fn durable_dataset_bytes(&self, dataset: model::DatasetId) -> Result<Option<u64>> {
        self.owner.runtime().durable_dataset_bytes(dataset)
    }

    /// Return the exact durable logical byte usage for all datasets tracked on this shard.
    pub fn durable_dataset_bytes_all(
        &self,
    ) -> Result<std::collections::BTreeMap<model::DatasetId, u64>> {
        self.owner.runtime().durable_dataset_bytes_all()
    }

    /// Attach the node's S3 event subscriber lookup to this shard's user `MetadataStore`.
    pub fn attach_s3_event_subscribers(
        &self,
        lookup: Arc<dyn contracts::s3_events::S3EventSubscriberLookup>,
    ) {
        self.owner
            .runtime()
            .bound
            .pool
            .metadata
            .attach_s3_event_subscribers(lookup);
    }

    /// Return this shard's monotonic S3 object-event outbox sequencer.
    pub fn s3_event_sequencer(&self) -> Arc<contracts::s3_events::S3EventSequencer> {
        self.owner
            .runtime()
            .bound
            .pool
            .metadata
            .s3_event_sequencer()
    }

    /// Construct the shard-scoped replication metadata state handle.
    pub fn repl_state(&self) -> replication::ReplState {
        replication::ReplState::with_durability(
            Arc::clone(&self.store),
            Arc::downgrade(&self.kv_durability()),
        )
    }

    /// Open the shard-scoped replication catchup log.
    pub fn open_catchup_log(
        &self,
        dir: PathBuf,
        max_bytes: u64,
    ) -> Result<replication::CatchupLog> {
        replication::CatchupLog::open(dir, Arc::clone(&self.store), max_bytes)
    }

    /// Internal L6 engine composition boundary (`TableEngine`, `RdbEngine`, `SqsEngine`).
    /// Callers are strictly allowlisted by `crates/contracts/tests/architecture/ssot_guards.rs`.
    #[doc(hidden)]
    pub fn engine_composition_store(&self) -> (Arc<Store>, Arc<dyn KvDurabilityPort>) {
        (Arc::clone(&self.store), self.kv_durability())
    }

    /// Extract the underlying [`Store`] in tests or with `test-raw-store`.
    #[cfg(any(test, feature = "test-raw-store"))]
    pub fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }
}
