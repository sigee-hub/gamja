use super::super::{maintenance::ActiveMaintenanceTracker, slab::SlabPlane, tree::TreeSyncState};
use crate::{
    config::{AgentConfig, StaticTlsPem, ZeroKnobRuntimeTuning, resolve_zero_knob_limits},
    lifecycle::{ApprovalWorkers, ReplicationCluster},
};
use arc_swap::ArcSwap;
use contracts::admission::Credits;
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use transport::{
    BootstrapHandle, DirectPeerPool, PkiMaterial, ServerHandle, TlsReloadCallback, bootstrap,
};

pub(super) struct StoragePlane {
    pub(super) zero_knob: ZeroKnobRuntimeTuning,
    pub(super) server_slot: Arc<Mutex<Option<ServerHandle>>>,
    pub(super) repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>>,
    pub(super) bootstrap_handle: Option<BootstrapHandle>,
    pub(super) pki_material: Option<PkiMaterial>,
    pub(super) static_tls: Option<StaticTlsPem>,
    pub(super) cluster_tls: Option<gateway_kit::http::ClusterTlsSlot>,
    pub(super) peer_pool: Arc<DirectPeerPool>,
    pub(super) slab_plane: Arc<SlabPlane>,
    pub(super) placement_policy: Arc<ArcSwap<placement::PlacementPolicy>>,
    pub(super) pool_id: [u8; 16],
    pub(super) credits: Option<Arc<Credits>>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) maintenance: Arc<ActiveMaintenanceTracker>,
    pub(super) tree_state: Arc<TreeSyncState>,
    pub(super) microstore_router: Arc<pool::MicroStoreRouter>,
    pub(super) approval_workers: ApprovalWorkers,
    pub(super) root_files: Option<Arc<pool::Files>>,
}

impl StoragePlane {
    pub(super) fn primary_owner(&self) -> Arc<pool::approval::Owner> {
        self.microstore_router.primary_owner()
    }

    pub(super) fn tls_tuple(&self) -> Option<(&[u8], &[u8], &[u8])> {
        if let Some(ref pki) = self.pki_material {
            Some((
                pki.ca_pem.as_slice(),
                pki.cert_pem.as_slice(),
                pki.key_pem.as_slice(),
            ))
        } else {
            self.static_tls
                .as_ref()
                .map(|s| (s.ca.as_slice(), s.cert.as_slice(), s.key.as_slice()))
        }
    }
}

pub(super) fn open_storage_plane(config: &AgentConfig) -> Result<StoragePlane> {
    config.validate()?;
    let limits = config.limits.build()?;
    let zero_knob = resolve_zero_knob_limits(config, &limits);
    model::log::info(
        "gamja-agent",
        "zero-knob tuning",
        &[
            model::log::Field::str("node_id", &config.identity.node_id),
            model::log::Field::u64("ram", zero_knob.hardware.effective_ram_bytes),
            model::log::Field::usize("max_conn", zero_knob.max_connections),
            model::log::Field::u64("memtable", zero_knob.memtable_budget_bytes),
            model::log::Field::usize("wal_gc", zero_knob.wal_group_commit_max),
            model::log::Field::usize("bg_threads", zero_knob.background_worker_threads),
        ],
    );

    let server_slot: Arc<Mutex<Option<ServerHandle>>> = Arc::new(Mutex::new(None));
    let repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>> = Arc::new(Mutex::new(None));
    let peer_pool_slot: Arc<Mutex<Option<Arc<DirectPeerPool>>>> = Arc::new(Mutex::new(None));
    let cluster_tls_reloader = gateway_kit::http::ClusterTlsReloader::new();
    let cluster_tls_reload = cluster_tls_reloader.callback();
    let reload_slot = server_slot.clone();
    let reload_repl = repl_slot.clone();
    let reload_pool = peer_pool_slot.clone();
    let on_tls_reload: TlsReloadCallback = Arc::new(move |cert, key, ca| {
        let guard = reload_slot.lock();
        if let Some(server) = guard.as_ref() {
            server.reload_tls(cert, key, ca)?;
        }
        if let Some(pool) = reload_pool.lock().as_ref() {
            pool.reload_mtls(ca, cert, key)?;
        }
        if let Some(repl) = reload_repl.lock().as_ref() {
            repl.update_tls(ca, cert, key);
        }
        cluster_tls_reload(cert, key, ca)?;
        Ok(())
    });

    let bootstrap_handle = match config.build_bootstrap_config()? {
        Some(boot_cfg) => Some(bootstrap(boot_cfg, Some(on_tls_reload))?),
        None => None,
    };
    let pki_material = bootstrap_handle.as_ref().and_then(BootstrapHandle::pki);
    let static_tls = config.read_static_tls()?;

    let has_explicit_microstore = !config.storage.microstore_disks.is_empty();
    let disks = if !has_explicit_microstore && config.storage.nvme_shards_per_disk <= 1 {
        let control_path = config.datasets.devices.first().cloned().ok_or_else(|| {
            Error::InvalidArgument("agent requires at least one storage disk".into())
        })?;
        vec![pool::DiskSpec {
            disk_id: "disk-00".into(),
            control_path,
            devices: config.datasets.devices.clone(),
            media_class: config.storage.media_class,
            shards_override: Some(1),
        }]
    } else {
        config
            .storage
            .resolve_microstore_disks(&config.datasets.devices)
    };
    let probe_config = config.storage.build_microstore_config(
        limits.clone(),
        volume::StoreRuntimeProfile::from_limits(&limits),
    );
    let mut planned_shards = 0usize;
    for disk in &disks {
        planned_shards = planned_shards.saturating_add(probe_config.shard_count_for(disk)?);
    }
    let planned_shards = planned_shards.max(1);
    let per_shard_memtable_budget =
        usize::try_from(zero_knob.memtable_budget_bytes / planned_shards as u64)
            .unwrap_or(usize::MAX)
            .clamp(64 * 1024, limits.memory_bytes.max(64 * 1024));

    // Single node-wide MemoryBudget (1.0x limits.memory_bytes) shared across all MicroStoreShards
    // and :7000 RPC memory admission.
    let node_memory_budget = Arc::new(volume::budget::MemoryBudget::new(limits.clone())?);
    let mut runtime_profile = volume::StoreRuntimeProfile {
        per_shard_memtable_budget,
        wal_group_commit_max: zero_knob.wal_group_commit_max,
        node_journal_admission: None,
        device_queue_limits: volume::DeviceQueueLimits::from_limits(&limits),
    };
    let mut microstore_config = config
        .storage
        .build_microstore_config(limits.clone(), runtime_profile.clone());

    let cap = pool::microstore::DEFAULT_SHARD_IMAGE_CAPACITY;
    let primary_disk = disks
        .first()
        .cloned()
        .ok_or_else(|| Error::InvalidArgument("agent requires at least one storage disk".into()))?;
    let primary_store = pool::microstore::open_primary_shard_store(
        &microstore_config,
        &primary_disk,
        cap,
        &node_memory_budget,
        has_explicit_microstore,
    )?;
    let node_journal_admission = primary_store.create_node_journal_admission(
        limits.max_write_waiters,
        Duration::from_millis(config.storage.journal_wait_ms),
    )?;
    primary_store.attach_node_journal_admission(Arc::clone(&node_journal_admission))?;
    runtime_profile.node_journal_admission = Some(node_journal_admission);
    microstore_config.runtime_profile = runtime_profile;

    let pool_id = primary_store.id();
    if let Some(expected) = config.expected_group()?
        && pool_id != expected
    {
        return Err(Error::Conflict(
            "opened Pool identity does not match expected_pool_id".into(),
        ));
    }

    let tls_pem = if let Some(ref pki) = pki_material {
        Some((
            pki.ca_pem.as_slice(),
            pki.cert_pem.as_slice(),
            pki.key_pem.as_slice(),
        ))
    } else {
        static_tls
            .as_ref()
            .map(|s| (s.ca.as_slice(), s.cert.as_slice(), s.key.as_slice()))
    };
    let cluster_tls = match tls_pem {
        Some((ca, cert, key)) => Some(cluster_tls_reloader.install_material(cert, key, ca)?),
        None => None,
    };
    let peer_pool = Arc::new(match tls_pem {
        Some((ca, cert, key)) => DirectPeerPool::new_mtls(ca, cert, key)?,
        None => DirectPeerPool::new_plaintext(),
    });
    *peer_pool_slot.lock() = Some(Arc::clone(&peer_pool));
    let placement_policy = Arc::new(ArcSwap::from_pointee(placement::PlacementPolicy::default()));
    let slab_plane = Arc::new(SlabPlane::open(
        config,
        &primary_store,
        pool_id,
        Arc::clone(&peer_pool),
        Arc::clone(&placement_policy),
    )?);

    let primary_owner = Arc::new(pool::approval::Owner::open_bound_store_with_fabric(
        primary_store,
        Some(Arc::clone(&slab_plane.fabric)),
    )?);

    let credits = Some(Credits::new(
        config.network.max_blocking_workers,
        limits.memory_bytes,
        limits.max_transfer_bytes,
        [
            config.block.is_some(),
            config.datasets.buckets_enabled,
            config.datasets.shares_enabled || config.nfs_root.is_some(),
        ],
    )?);

    let heartbeat_wake = ShutdownSignal::new();
    let maintenance = ActiveMaintenanceTracker::new();
    let tree_state = Arc::new(TreeSyncState::new(config.identity.node_id.clone()));

    let microstore_router = Arc::new(pool::MicroStoreRouter::open_with_primary_disk(
        pool::PrimaryDiskMicroStoreSpec {
            config: microstore_config,
            primary_owner,
            primary_disk,
            primary_replica_id: Some(slab_plane.local_replica()),
            extra_disks: disks[1..].to_vec(),
            image_capacity: cap,
            fabric: Some(Arc::clone(&slab_plane.fabric)),
            memory_budget: node_memory_budget,
        },
    )?);
    slab_plane.attach_microstore_router(&microstore_router);
    slab_plane.register_microstore_shards(&microstore_router);

    let approval_workers = {
        let shards = microstore_router.shards();
        let worker_specs: Vec<(&pool::approval::Owner, usize)> = shards
            .iter()
            .map(|s| (s.owner.as_ref(), config.network.max_blocking_workers))
            .collect();
        ApprovalWorkers::start_deferred_checkpoints(&worker_specs)?
    };
    let root_files = open_root_files(config, microstore_router.primary_owner().as_ref())?;

    Ok(StoragePlane {
        zero_knob,
        server_slot,
        repl_slot,
        bootstrap_handle,
        pki_material,
        static_tls,
        cluster_tls,
        peer_pool,
        slab_plane,
        placement_policy,
        pool_id,
        credits,
        heartbeat_wake,
        maintenance,
        tree_state,
        microstore_router,
        approval_workers,
        root_files,
    })
}

fn open_root_files(
    config: &AgentConfig,
    owner: &pool::approval::Owner,
) -> Result<Option<Arc<pool::Files>>> {
    let Some(nfs_cfg) = &config.nfs_root else {
        return Ok(None);
    };
    let files = owner.filesystem(DatasetId(nfs_cfg.dataset), nfs_cfg.create)?;
    files.suspend_reclamation();
    if nfs_cfg.root_mode.is_some() || nfs_cfg.root_uid.is_some() || nfs_cfg.root_gid.is_some() {
        files
            .setattr(
                files.root(),
                &contracts::files::FileSetAttributes {
                    mode: nfs_cfg.root_mode,
                    uid: nfs_cfg.root_uid,
                    gid: nfs_cfg.root_gid,
                    ..Default::default()
                },
            )
            .map_err(Error::backend)?;
    }
    Ok(Some(files))
}
