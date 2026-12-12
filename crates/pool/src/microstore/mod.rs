//! Physical disk-to-Micro-Store linear scaling, shared-fabric composition, and consistent routing.
//!
//! Each physical disk maps to one or more independent [`MicroStoreShard`] instances:
//! - [`MediaClass::Hdd`] ALWAYS maps to strictly `1` Micro-Store per disk.
//! - [`MediaClass::Ssd`] and [`MediaClass::Nvme`] map to `shards_override.unwrap_or(...)`
//!   independent Micro-Stores, each backed by a self-contained 4-region block container
//!   with embedded approval lanes and zero cross-shard lock contention.
#![forbid(unsafe_code)]

mod disks;
mod health;
mod provision;
mod quorum_sync;
mod routing;
#[cfg(test)]
mod routing_tests;
mod shard;
#[cfg(test)]
mod tests;

pub use provision::open_primary_shard_store;
pub use routing::{PROJECTION_ROUTE_MIGRATION_KEY, projection_route_key, sqs_queue_route_key};

use crate::{
    Pool,
    approval::{Owner, Runtime},
};
use arc_swap::ArcSwap;
use contracts::{
    replication::ReplicaId, s3_events::S3EventSubscriberLookup, storage::KvDurabilityPort,
};
use disks::validate_disk_spec;
use model::{CachePadded, DatasetId, Error, Result};
use placement::MediaClass;
use provision::{OpenDiskMode, open_disk_shards};
use replication::slab::SlabFabric;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
use std::{
    collections::BTreeSet,
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, OnceLock, atomic::AtomicU32},
};
use volume::{
    Limits, Store, StoreRuntimeProfile, block_container::BlockSlabRegion, budget::MemoryBudget,
};

/// Parameters for binding Shard `0` directly to an already-open primary [`crate::approval::Owner`]
/// alongside optional additional independent physical disks.
pub struct PrimaryMicroStoreSpec {
    pub config: MicroStoreConfig,
    pub primary_owner: Arc<crate::approval::Owner>,
    pub primary_disk_id: String,
    pub primary_media_class: MediaClass,
    pub extra_disks: Vec<DiskSpec>,
    pub image_capacity: u64,
    pub fabric: Option<Arc<SlabFabric>>,
}

/// Parameters for opening a unified [`MicroStoreRouter`] anchored on Shard `0`'s already-open
/// [`Owner`], any remaining shards `1..count-1` on `primary_disk`, `extra_disks`, and one shared
/// node-wide [`MemoryBudget`].
pub struct PrimaryDiskMicroStoreSpec {
    pub config: MicroStoreConfig,
    pub primary_owner: Arc<crate::approval::Owner>,
    pub primary_disk: DiskSpec,
    pub primary_replica_id: Option<ReplicaId>,
    pub extra_disks: Vec<DiskSpec>,
    pub image_capacity: u64,
    pub fabric: Option<Arc<SlabFabric>>,
    pub memory_budget: Arc<MemoryBudget>,
}

/// Default image capacity (64 MiB sparse) when provisioning new Micro-Store shard images.
pub const DEFAULT_SHARD_IMAGE_CAPACITY: u64 = 64 << 20;

/// Physical disk specification registered with [`MicroStoreRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSpec {
    pub disk_id: String,
    pub control_path: PathBuf,
    pub devices: Vec<PathBuf>,
    pub media_class: MediaClass,
    pub shards_override: Option<usize>,
}

/// Configuration controlling Micro-Store provisioning per media class.
#[derive(Clone, Debug)]
pub struct MicroStoreConfig {
    pub limits: Limits,
    pub runtime_profile: StoreRuntimeProfile,
    pub nvme_shards_per_disk: usize,
    pub ssd_shards_per_disk: usize,
}

impl Default for MicroStoreConfig {
    fn default() -> Self {
        let limits = Limits::default();
        let runtime_profile = StoreRuntimeProfile::from_limits(&limits);
        Self {
            limits,
            runtime_profile,
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
        }
    }
}

impl MicroStoreConfig {
    /// Validate configuration bounds.
    pub fn validate(&self) -> Result<()> {
        self.runtime_profile.validate()?;
        if self.nvme_shards_per_disk == 0 || self.ssd_shards_per_disk == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be >= 1".into(),
            ));
        }
        Ok(())
    }

    /// Resolve the number of independent Micro-Store shards created for `disk`.
    ///
    /// [`MediaClass::Hdd`] ALWAYS yields `1` shard per disk regardless of `shards_override`.
    pub fn shard_count_for(&self, disk: &DiskSpec) -> Result<usize> {
        if disk.shards_override == Some(0) {
            return Err(Error::InvalidArgument(
                "micro-store shards_override must be >= 1".into(),
            ));
        }
        let count = match disk.media_class {
            MediaClass::Hdd => 1,
            MediaClass::Ssd => disk.shards_override.unwrap_or(self.ssd_shards_per_disk),
            MediaClass::Nvme => disk.shards_override.unwrap_or(self.nvme_shards_per_disk),
        };
        if count == 0 {
            return Err(Error::InvalidArgument(
                "micro-store shard count must be >= 1".into(),
            ));
        }
        Ok(count)
    }
}

/// One independent Micro-Store shard owning its own COW root, approval journal, and physical I/O.
pub struct MicroStoreShard {
    pub shard_id: u32,
    pub disk_id: String,
    pub media_class: MediaClass,
    pub replica_id: ReplicaId,
    pub slab_region: Arc<BlockSlabRegion>,
    pub(crate) store: Arc<Store>,
    /// First-class shared-approval serving [`Owner`] backed by this shard's embedded
    /// `BlockContainer` approval lanes (`ApprovalLane0` / `ApprovalLane1`).
    pub owner: Arc<Owner>,
    pub(crate) health: health::ShardHealthState,
}

impl MicroStoreShard {
    /// Borrow the underlying [`Pool`] owned by this shard's [`Owner`].
    pub fn pool(&self) -> &Pool {
        self.owner.pool()
    }

    /// Borrow this shard's Tier-1 [`Runtime`].
    pub fn runtime(&self) -> &Arc<Runtime> {
        self.owner.runtime()
    }

    /// Return this shard's canonical [`KvDurabilityPort`] backed by its [`Runtime`].
    pub fn kv_durability(&self) -> Arc<dyn KvDurabilityPort> {
        Arc::clone(self.owner.runtime()) as Arc<dyn KvDurabilityPort>
    }

    /// Return this shard's approved user object service.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.owner.user_objects()
    }

    /// Return a tenant-scoped protocol object service (`tenant:s3-parts`, `tenant:web-multipart-parts`).
    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.tenant_protocol_objects(scope)
    }

    /// Return a system-scoped protocol object service (`protocol:registry`).
    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        self.owner.protocol_objects(scope)
    }

    /// Open or create a POSIX filesystem on this shard through its [`Owner`].
    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<crate::Files>> {
        self.owner.filesystem(dataset, create)
    }

    /// Open or create a `FilesPort` on this shard through its [`Owner`].
    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    /// Open an approved [`crate::approval::Block`] handle on this shard.
    pub fn block_owner(&self, shard: contracts::routing::ShardId) -> crate::approval::Block {
        self.owner.runtime().block_owner(shard)
    }

    /// Open a shard-scoped [`crate::projection::ProjectionStore`] wired to this shard's [`KvDurabilityPort`].
    pub fn projection_store(&self) -> crate::projection::ProjectionStore {
        self.owner
            .pool()
            .projection_store()
            .with_durability(self.kv_durability())
    }

    /// Open a shard-scoped [`crate::branch::BranchStore`] wired to this shard's [`Runtime`].
    pub fn branch_store(&self) -> crate::branch::BranchStore {
        crate::branch::BranchStore::with_runtime(
            Arc::clone(&self.store),
            Arc::clone(self.owner.runtime()),
        )
    }

    /// Open a shard-scoped [`crate::backup::WormLockStore`] wired to this shard's [`SlabPort`]
    /// and replicated [`KvDurabilityPort`].
    pub fn worm_lock_store(&self) -> crate::backup::WormLockStore {
        crate::backup::WormLockStore::with_slab(
            Arc::clone(&self.store),
            Arc::clone(self.pool().blob().slab()),
        )
        .with_durability(self.kv_durability())
    }
}

/// Borrowed guard exposing the currently mounted [`MicroStoreShard`] slice without incrementing `Arc` refcounts.
struct ShardSliceGuard(arc_swap::Guard<Arc<routing::RouterTopology>>);

impl Deref for ShardSliceGuard {
    type Target = [Arc<MicroStoreShard>];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0.shards.as_slice()
    }
}

/// Consistent BLAKE3 router across physical-disk-backed [`MicroStoreShard`] instances with
/// live hot-disk addition, durable route pinning, single node-wide [`MemoryBudget`], and
/// per-shard health isolation.
///
/// Canonical lock order: `add_lock` -> `route_lock` -> `registered_disks`.
pub struct MicroStoreRouter {
    topology: CachePadded<ArcSwap<routing::RouterTopology>>,
    config: MicroStoreConfig,
    memory_budget: Arc<MemoryBudget>,
    image_capacity: u64,
    shared_fabric: Option<Arc<SlabFabric>>,
    next_shard_id: CachePadded<AtomicU32>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    registered_disks: Mutex<BTreeSet<String>>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
    route_lock: Mutex<()>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
    add_lock: Mutex<()>,
    s3_event_subscribers: OnceLock<Arc<dyn S3EventSubscriberLookup>>,
}

impl MicroStoreRouter {
    /// Open or provision Micro-Store shards for `disks` using [`DEFAULT_SHARD_IMAGE_CAPACITY`].
    pub fn open(config: MicroStoreConfig, disks: Vec<DiskSpec>) -> Result<Self> {
        Self::open_with_image_capacity(config, disks, DEFAULT_SHARD_IMAGE_CAPACITY)
    }

    /// Open or provision Micro-Store shards for `disks` with an explicit new-image `image_capacity`.
    pub fn open_with_image_capacity(
        config: MicroStoreConfig,
        disks: Vec<DiskSpec>,
        image_capacity: u64,
    ) -> Result<Self> {
        Self::open_with_fabric(config, disks, image_capacity, None)
    }

    /// Open or provision Micro-Store shards sharing one node-wide [`SlabFabric`] across all shards.
    pub fn open_with_fabric(
        config: MicroStoreConfig,
        disks: Vec<DiskSpec>,
        image_capacity: u64,
        fabric: Option<Arc<SlabFabric>>,
    ) -> Result<Self> {
        config.validate()?;
        if disks.is_empty() {
            return Err(Error::InvalidArgument(
                "micro-store router requires at least one DiskSpec".into(),
            ));
        }
        let memory_budget = Arc::new(MemoryBudget::new(config.limits.clone())?);
        let mut initial_shards = Vec::new();
        let mut seen_disks = BTreeSet::new();
        let mut next_id = 0u32;

        for disk in disks {
            validate_disk_spec(&disk)?;
            if !seen_disks.insert(disk.disk_id.clone()) {
                return Err(Error::InvalidArgument(
                    "duplicate disk_id in MicroStoreRouter::open".into(),
                ));
            }
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                image_capacity,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
                OpenDiskMode::default(),
            )?);
        }

        let (topology, next_id) = routing::bootstrap_topology_and_routes(initial_shards, false)?;

        Ok(Self {
            topology: CachePadded::new(ArcSwap::from_pointee(topology)),
            config,
            memory_budget,
            image_capacity,
            shared_fabric: fabric,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            registered_disks: Mutex::new(seen_disks),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
            route_lock: Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            add_lock: Mutex::new(()),
            s3_event_subscribers: OnceLock::new(),
        })
    }

    /// Open a router whose Shard `0` binds directly to an already-open primary
    /// [`crate::approval::Owner`] (zero double-opening of Disk 0), optionally accompanied by
    /// additional independent physical `extra_disks` sharing `fabric` and one node-wide [`MemoryBudget`].
    pub fn open_with_primary_and_fabric(spec: PrimaryMicroStoreSpec) -> Result<Self> {
        let memory_budget = Arc::new(MemoryBudget::new(spec.config.limits.clone())?);
        let primary_disk = DiskSpec {
            disk_id: spec.primary_disk_id,
            control_path: PathBuf::from("/"),
            devices: Vec::new(),
            media_class: spec.primary_media_class,
            shards_override: Some(1),
        };
        Self::open_with_primary_disk(PrimaryDiskMicroStoreSpec {
            config: spec.config,
            primary_owner: spec.primary_owner,
            primary_disk,
            primary_replica_id: None,
            extra_disks: spec.extra_disks,
            image_capacity: spec.image_capacity,
            fabric: spec.fabric,
            memory_budget,
        })
    }

    /// Open a unified multi-shard router anchored on Shard `0`'s already-open [`Owner`], opening
    /// any remaining shards `1..count-1` on `primary_disk` plus `extra_disks` under the shared
    /// node-wide `memory_budget` (1.0x `limits.memory_bytes` across all `K` shards).
    pub fn open_with_primary_disk(spec: PrimaryDiskMicroStoreSpec) -> Result<Self> {
        let PrimaryDiskMicroStoreSpec {
            config,
            primary_owner,
            primary_disk,
            primary_replica_id,
            extra_disks,
            image_capacity,
            fabric,
            memory_budget,
        } = spec;
        config.validate()?;
        validate_disk_spec(&primary_disk)?;
        let store = primary_owner.raw_store();
        let catalog_store = Arc::clone(&store);
        primary_owner.runtime().set_shard_id(0);
        let container = store.block_container();
        let replica_id = primary_replica_id.unwrap_or_else(|| ReplicaId(container.replica_id()));
        let slab_region = Arc::clone(container.slab_region());

        let mut seen_disks = BTreeSet::new();
        seen_disks.insert(primary_disk.disk_id.clone());
        let mut initial_shards = vec![MicroStoreShard {
            shard_id: 0,
            disk_id: primary_disk.disk_id.clone(),
            media_class: primary_disk.media_class,
            replica_id,
            slab_region,
            store,
            owner: primary_owner,
            health: health::ShardHealthState::new(),
        }];
        let mut next_id = 1u32;

        if config.shard_count_for(&primary_disk)? > 1 {
            initial_shards.extend(open_disk_shards(
                &config,
                primary_disk,
                image_capacity,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
                OpenDiskMode::anchored(&catalog_store, true),
            )?);
        }

        for disk in extra_disks {
            validate_disk_spec(&disk)?;
            if !seen_disks.insert(disk.disk_id.clone()) {
                return Err(Error::InvalidArgument(
                    "duplicate disk_id in MicroStoreRouter::open_with_primary_disk".into(),
                ));
            }
            initial_shards.extend(open_disk_shards(
                &config,
                disk,
                image_capacity,
                fabric.as_ref(),
                &memory_budget,
                &mut next_id,
                OpenDiskMode::anchored(&catalog_store, false),
            )?);
        }

        let (topology, next_id) = routing::bootstrap_topology_and_routes(initial_shards, true)?;

        Ok(Self {
            topology: CachePadded::new(ArcSwap::from_pointee(topology)),
            config,
            memory_budget,
            image_capacity,
            shared_fabric: fabric,
            next_shard_id: CachePadded::new(AtomicU32::new(next_id)),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            registered_disks: Mutex::new(seen_disks),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter route pin mutation.
            route_lock: Mutex::new(()),
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for MicroStoreRouter disk mutation.
            add_lock: Mutex::new(()),
            s3_event_subscribers: OnceLock::new(),
        })
    }

    /// Construct a single-shard router bound directly to `primary_owner` (zero double-opening).
    pub fn for_primary_owner(primary_owner: Arc<crate::approval::Owner>) -> Result<Self> {
        Self::open_with_primary_and_fabric(PrimaryMicroStoreSpec {
            config: MicroStoreConfig::default(),
            primary_owner,
            primary_disk_id: "disk-00".into(),
            primary_media_class: MediaClass::Nvme,
            extra_disks: Vec::new(),
            image_capacity: DEFAULT_SHARD_IMAGE_CAPACITY,
            fabric: None,
        })
    }

    pub fn config(&self) -> &MicroStoreConfig {
        &self.config
    }

    /// Borrow the single node-wide [`MemoryBudget`] shared across all `MicroStoreShard`s.
    pub fn memory_budget(&self) -> &Arc<MemoryBudget> {
        &self.memory_budget
    }

    /// Borrow the currently mounted [`MicroStoreShard`] slice via wait-free `ArcSwap::load()`.
    pub fn shards(&self) -> impl Deref<Target = [Arc<MicroStoreShard>]> + '_ {
        ShardSliceGuard(self.topology.load())
    }

    /// Return Shard `0` (the primary Raft-anchor shard of this node).
    pub fn primary_shard(&self) -> Arc<MicroStoreShard> {
        let topo = self.topology.load();
        debug_assert!(!topo.shards.is_empty());
        Arc::clone(&topo.shards[0])
    }

    /// Return Shard `0`'s serving [`Owner`].
    pub fn primary_owner(&self) -> Arc<Owner> {
        Arc::clone(&self.primary_shard().owner)
    }

    /// Lookup a mounted shard by its numeric `shard_id`.
    pub fn shard_by_id(&self, shard_id: u32) -> Option<Arc<MicroStoreShard>> {
        self.topology.load().shard_by_id(shard_id)
    }

    /// Deterministically route an arbitrary byte `key` via pinned assignment or BLAKE3 rendezvous hashing.
    pub fn shard_for_key(&self, key: &[u8]) -> Arc<MicroStoreShard> {
        self.topology.load().resolve_key(key)
    }

    /// Deterministically route a [`DatasetId`] via pinned assignment or BLAKE3 rendezvous hashing.
    pub fn shard_for_dataset(&self, id: DatasetId) -> Arc<MicroStoreShard> {
        self.topology.load().resolve_dataset(id)
    }

    pub(crate) fn lock_routes(&self) -> Result<MutexGuard<'_, ()>> {
        self.route_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store route lock poisoned".into()))
    }

    /// Install the hydrated lookup on every current and future shard before exposing it.
    pub fn attach_s3_event_subscribers(
        &self,
        lookup: Arc<dyn S3EventSubscriberLookup>,
    ) -> Result<()> {
        let _add_guard = self
            .add_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("micro-store add_disk lock poisoned".into()))?;
        self.s3_event_subscribers
            .set(Arc::clone(&lookup))
            .map_err(|_| {
                Error::conflict("micro-store S3 subscriber lookup is already installed")
            })?;
        for shard in &self.topology.load().shards {
            shard.attach_s3_event_subscribers(Arc::clone(&lookup));
        }
        Ok(())
    }
}
