use super::super::{
    AgentLiveEventsRpc, AgentProjectionRpc, AgentShieldRpc,
    admin::AgentAdminService,
    housekeeping::{NodeHousekeeping, NodeHousekeepingParams},
    microstore_routing::{
        MicroStoreBlockRouter, MicroStoreBlockRouterConfig, MicroStoreBlockStripeAdmin,
        MicroStoreObjectRouter, MicroStoreTableRouter,
    },
    quota::AgentQuotaRuntime,
    s3_events::{HttpFunctionEventInvoker, S3EventDispatcherRuntime, S3EventSubscriberRegistry},
    shield::AgentShieldRuntime,
    telemetry::AgentTelemetryEngine,
};
use super::storage::StoragePlane;
use crate::{
    catalog::{AdmittedObjects, AgentBranchRpc, Catalog, TableUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16},
    lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster},
    table_runtime::{AgentAutoRagRpc, AutoRagBranchReader, TableRuntimeConfig},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService,
    agent::{IoCounterEpoch, NodeState},
    containers::{Directory, UploadActivity},
    files::FilesPort,
    replication::{ReplicaGroupId, ReplicaId},
    routing::ShardId,
    table::TablePort,
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    sync::{Arc, atomic::AtomicU32},
    time::Instant,
};
use transport::{
    AutoRagRpcExtension, BlockAdminPeer, BlockServices, BranchRpcExtension, CatalogServices,
    FilesServices, LiveEventsRpcExtension, MultiplexServices, ObjectServices,
    ProjectionRpcExtension, ShieldRpcExtension, TableServices,
};

pub(super) struct DataServices {
    pub(super) catalog: Arc<Catalog>,
    pub(super) branched_user: Arc<dyn ObjectService>,
    pub(super) s3_parts: Arc<dyn ObjectService>,
    pub(super) web_parts: Arc<dyn ObjectService>,
    pub(super) registry_objects: Arc<dyn ObjectService>,
    pub(super) function_objects: Arc<dyn ObjectService>,
    pub(super) block_admin: Option<Arc<MicroStoreBlockStripeAdmin>>,
    pub(super) block_router: Option<Arc<MicroStoreBlockRouter>>,
    pub(super) table_router: Arc<MicroStoreTableRouter>,
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) ilm: Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: Arc<AgentSnapshotRuntime>,
    pub(super) replica_id: ReplicaId,
    pub(super) housekeeping: Arc<NodeHousekeeping>,
    pub(super) scrub_iops_limit: Arc<AtomicU32>,
    pub(super) telemetry_engine: Arc<AgentTelemetryEngine>,
    pub(super) rdb_engine: Arc<rdb::RdbEngine>,
    pub(super) live_events_ring: Arc<contracts::events::LiveEventRing>,
    pub(super) autorag_rpc: Arc<AgentAutoRagRpc>,
    pub(super) s3_event_registry: Arc<S3EventSubscriberRegistry>,
}

pub(super) struct ReplicationAndShield {
    pub(super) replication: Option<Arc<ReplicationCluster>>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) admin: Arc<AgentAdminService>,
    pub(super) s3_event_dispatcher: Arc<S3EventDispatcherRuntime>,
}

pub(super) fn init_data_services(
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<(DataServices, MultiplexServices)> {
    let owner = storage.primary_owner();
    let router = &storage.microstore_router;
    let opened_tables = open_table_services(config, storage)?;
    let table_router = opened_tables.table_router;
    let uploads: Arc<dyn UploadActivity> = Arc::new(TableUploadActivity::new(
        Arc::clone(&opened_tables.table_port),
        Arc::clone(&opened_tables.directory_port),
    ));
    let catalog = Catalog::open(
        owner.clone(),
        Arc::clone(router),
        config,
        storage.root_files.clone(),
        uploads.clone(),
    )?;

    let platform_tables =
        contracts::table::PlatformTableClient::from_unified(Arc::clone(&table_router));
    let autorag_rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
    let controller_enabled = storage
        .bootstrap_handle
        .as_ref()
        .and_then(|handle| handle.controller())
        .is_some();
    let s3_event_registry = Arc::new(S3EventSubscriberRegistry::new(
        catalog.clone(),
        platform_tables.clone(),
        Arc::clone(&autorag_rpc),
        controller_enabled,
    ));
    s3_event_registry.refresh()?;
    router.attach_s3_event_subscribers(s3_event_registry.lookup_view())?;
    let reg_on_notif = Arc::downgrade(&s3_event_registry);
    table_router.attach_s3_notifications_hook(Arc::new(move || {
        if let Some(reg) = reg_on_notif.upgrade() {
            let _ = reg.refresh();
        }
    }));
    let reg_on_policy = Arc::downgrade(&s3_event_registry);
    autorag_rpc.attach_policy_change_hook(Arc::new(move || {
        if let Some(reg) = reg_on_policy.upgrade() {
            let _ = reg.refresh();
        }
    }));
    // Release deferred approval checkpoints only after every shard's MetadataStore has the
    // hydrated subscriber registry attached, so replayed journal entries emit outbox events.
    storage.approval_workers.enable_checkpoints();

    let quota = Arc::new(AgentQuotaRuntime::new(Arc::clone(router), catalog.clone())?);

    let branched_user = build_user_object_router(
        &storage.microstore_router,
        storage.root_files.as_ref(),
        &catalog,
        &quota,
    )?;
    let ilm = Arc::new(AgentIlmRuntime::new(
        Arc::clone(router),
        owner.runtime().clone(),
        catalog.clone(),
        branched_user.clone(),
        config.lifecycle.ilm_batch_size,
    ));
    let snapshot_scheduler = Arc::new(AgentSnapshotRuntime::new(
        Arc::clone(router),
        owner.runtime().clone(),
        catalog.clone(),
        branched_user.clone(),
    ));
    let s3_parts: Arc<dyn ObjectService> = Arc::new(MicroStoreObjectRouter::tenant_protocol(
        Arc::clone(router),
        "s3-parts",
    )?);
    let web_parts: Arc<dyn ObjectService> = Arc::new(MicroStoreObjectRouter::tenant_protocol(
        Arc::clone(router),
        "web-multipart-parts",
    )?);
    let registry_objects: Arc<dyn ObjectService> = Arc::new(MicroStoreObjectRouter::protocol(
        Arc::clone(router),
        "registry",
    )?);
    let function_objects: Arc<dyn ObjectService> = Arc::new(MicroStoreObjectRouter::protocol(
        Arc::clone(router),
        "function",
    )?);

    let files_services = build_files_services(storage, &catalog, &quota);
    let catalog_services =
        CatalogServices::new(catalog.clone()).with_upload_activity(uploads.clone());

    let replica_id = config
        .replication
        .as_ref()
        .map(|r| r.replica_id)
        .or(config.identity.replica_id)
        .unwrap_or_else(|| derive_replica_id(storage.pool_id, &config.identity.node_id));

    let housekeeping = open_housekeeping_engines(config, storage)?;

    let sqs_extension = crate::runtime::sqs::build_sqs_extension(
        Arc::clone(router),
        Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
        Arc::clone(&opened_tables.table_port),
        Arc::clone(&opened_tables.ensure_port),
    );
    let (rdb_extension, rdb_engine) =
        crate::runtime::rdb::build_rdb_extension(crate::runtime::rdb::RdbExtensionDeps {
            microstore_router: Arc::clone(router),
            slab: Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
            table: opened_tables.table_port,
            ensure: opened_tables.ensure_port,
            sqs: Arc::clone(sqs_extension.engine()) as Arc<dyn contracts::sqs::SqsPort>,
        });
    let projection_rpc = Arc::new(AgentProjectionRpc::new(Arc::clone(router), catalog.clone()));
    let live_events_rpc = Arc::new(AgentLiveEventsRpc::new());
    let live_events_ring = Arc::clone(live_events_rpc.ring());

    let services = MultiplexServices::default()
        .with_files(files_services)
        .with_catalog(catalog_services)
        .with_table(opened_tables.services)
        .with_extension(&storage.slab_plane.rpc_extension())?
        .with_extension(&sqs_extension)?
        .with_extension(&rdb_extension)?
        .with_extension(&ProjectionRpcExtension::new(projection_rpc))?
        .with_extension(&LiveEventsRpcExtension::new(live_events_rpc))?;
    let has_tls = storage.tls_tuple().is_some();
    let (block_admin, block_router, services) =
        attach_block_services(config, storage.pool_id, router, has_tls, services)?;

    Ok((
        DataServices {
            catalog,
            branched_user,
            s3_parts,
            web_parts,
            registry_objects,
            function_objects,
            table_router,
            quota,
            ilm,
            snapshot_scheduler,
            block_admin,
            block_router,
            replica_id,
            housekeeping: housekeeping.housekeeping,
            scrub_iops_limit: housekeeping.scrub_iops_limit,
            telemetry_engine: housekeeping.telemetry_engine,
            rdb_engine,
            live_events_ring,
            autorag_rpc,
            s3_event_registry,
        },
        services,
    ))
}

/// Compose the user object stack below Shield: microstore and shared-root routing, catalog
/// admission, branch routing, then quota.
pub(in crate::runtime) fn build_user_object_router(
    microstore_router: &Arc<pool::MicroStoreRouter>,
    root_files: Option<&Arc<pool::Files>>,
    catalog: &Arc<Catalog>,
    quota: &Arc<AgentQuotaRuntime>,
) -> Result<Arc<dyn ObjectService>> {
    let local_objects: Arc<dyn ObjectService> =
        Arc::new(MicroStoreObjectRouter::new(Arc::clone(microstore_router)));
    let shared_root = root_files
        .map(|files| -> Result<_> {
            let svc: Arc<dyn ObjectService> = Arc::new(objects::FileObjects::new(files.clone())?);
            Ok((files.dataset_id(), svc))
        })
        .transpose()?;
    let user_router: Arc<dyn ObjectService> = Arc::new(UserObjectRouter {
        ordinary: local_objects,
        shared: shared_root,
    });
    let admitted_user: Arc<dyn ObjectService> = Arc::new(AdmittedObjects {
        catalog: catalog.clone(),
        inner: user_router,
    });
    let branched: Arc<dyn ObjectService> =
        Arc::new(crate::catalog::BranchObjectRouter::with_microstore(
            admitted_user,
            Arc::clone(microstore_router),
        ));
    Ok(quota.wrap_objects(branched))
}

struct OpenedTableServices {
    table_router: Arc<MicroStoreTableRouter>,
    table_port: Arc<dyn TablePort>,
    directory_port: Arc<dyn contracts::table::PartitionDirectoryPort>,
    ensure_port: Arc<dyn contracts::table::PlatformTableEnsurePort>,
    services: TableServices,
}

fn load_auto_rag_providers()
-> Result<std::collections::BTreeMap<String, contracts::auto_rag::EmbedEndpointConfig>> {
    let Some(path) = std::env::var_os(model::env::AGENT_AUTO_RAG_PROVIDERS_FILE) else {
        return Ok(std::collections::BTreeMap::new());
    };
    let raw = model::fs::read_bounded(
        std::path::Path::new(&path),
        contracts::validation::MAX_CONFIG_BYTES,
    )?;
    let providers: std::collections::BTreeMap<String, contracts::auto_rag::EmbedEndpointConfig> =
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid agent Auto-RAG providers file".into()))?;
    for (id, endpoint) in &providers {
        contracts::validation::validate_identifier(
            id,
            contracts::auto_rag::MAX_AUTO_RAG_PROVIDER_ID_BYTES,
            "invalid Auto-RAG provider ID in agent configuration",
        )?;
        endpoint.validate()?;
    }
    Ok(providers)
}

fn open_table_services(
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<OpenedTableServices> {
    let table_cfg = TableRuntimeConfig {
        cdc_retention_ms: config.cdc_retention_ms,
        group_id: config
            .replication
            .as_ref()
            .map_or(ReplicaGroupId([1; 16]), |r| r.group_id),
        auto_rag_providers: Arc::new(load_auto_rag_providers()?),
        enrolled: storage.bootstrap_handle.is_some(),
        ..TableRuntimeConfig::default()
    };
    // #889: an enrolled agent takes every table id from the controller catalog and fails closed
    // without one; only a controller-less (direct mode) agent embeds the catalog.
    use contracts::table::{
        EmbeddedTableIdCatalog, TableIdAuthorityPort, TableSchemaAuthority,
        UnreachableTableIdAuthority,
    };
    let (table_ids, schema_authority): (
        Arc<dyn TableIdAuthorityPort>,
        Arc<dyn TableSchemaAuthority>,
    ) = match storage.bootstrap_handle.as_ref() {
        None => (
            Arc::new(EmbeddedTableIdCatalog),
            Arc::new(EmbeddedTableIdCatalog),
        ),
        Some(handle) => match handle.controller() {
            Some(controller) => {
                let authority = Arc::new(controller.clone());
                (authority.clone(), authority)
            }
            None => (
                Arc::new(UnreachableTableIdAuthority),
                Arc::new(UnreachableTableIdAuthority),
            ),
        },
    };
    let routed = MicroStoreTableRouter::new(
        Arc::clone(&storage.microstore_router),
        table_cfg,
        Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
        Some(storage.maintenance.clone()),
    )
    .with_table_id_authority(table_ids)
    .with_schema_authority(schema_authority)
    .open_after_startup_guards(|preflight| {
        let directory: Arc<dyn contracts::table::PartitionDirectoryPort> = preflight.clone();
        let tables: Arc<dyn TablePort> = preflight;
        super::legacy_guard::verify_no_legacy_lambda_state(
            &storage.microstore_router,
            &directory,
            &tables,
        )
    })?;
    let table_port: Arc<dyn TablePort> = routed.clone();
    let directory_port: Arc<dyn contracts::table::PartitionDirectoryPort> = routed.clone();
    let ensure_port: Arc<dyn contracts::table::PlatformTableEnsurePort> = routed.clone();
    let services =
        TableServices::from_ports(Arc::clone(&table_port), routed.clone(), routed.clone())
            .with_scan(routed.clone())
            .with_directory(Arc::clone(&directory_port))
            .with_split(routed.clone())
            .with_platform_ensure(Arc::clone(&ensure_port))
            .with_ddl(routed.clone());
    Ok(OpenedTableServices {
        table_router: routed,
        table_port,
        directory_port,
        ensure_port,
        services,
    })
}

fn build_files_services(
    storage: &StoragePlane,
    catalog: &Arc<Catalog>,
    quota: &Arc<AgentQuotaRuntime>,
) -> FilesServices {
    let files_catalog = catalog.clone();
    let files_quota = quota.clone();
    let admit_catalog = catalog.clone();
    let mut files_services = FilesServices::new()
        .with_resolver(Arc::new(move |dataset| {
            let port = files_catalog.files_port(dataset)?;
            Ok(files_quota.wrap_files(dataset, port))
        }))
        .with_admission(Arc::new(move |dataset| admit_catalog.enter(dataset)));
    if let Some(root) = &storage.root_files {
        let root_port: Arc<dyn FilesPort> = root.clone();
        files_services =
            files_services.with_default(quota.wrap_files(root.dataset_id(), root_port));
    }
    files_services
}

struct HousekeepingEngines {
    housekeeping: Arc<NodeHousekeeping>,
    scrub_iops_limit: Arc<AtomicU32>,
    telemetry_engine: Arc<AgentTelemetryEngine>,
}

fn open_housekeeping_engines(
    config: &AgentConfig,
    storage: &StoragePlane,
) -> Result<HousekeepingEngines> {
    let gc_config = config.gc.to_online_gc_config();
    let scrub_iops_limit = Arc::new(AtomicU32::new(0));
    let scrub_cfg = pool::ScrubConfig {
        source: format!("gamja-agent/{}", config.identity.node_id),
        max_extents_per_tick: (storage.zero_knob.scrub_iops_cap as usize).clamp(64, 4096),
        ..pool::ScrubConfig::default()
    };
    let housekeeping = Arc::new(NodeHousekeeping::new(NodeHousekeepingParams {
        router: Arc::clone(&storage.microstore_router),
        gc_config,
        scrub_config: scrub_cfg,
        scrub_iops_limit: Arc::clone(&scrub_iops_limit),
    }));
    let telemetry_engine = Arc::new(AgentTelemetryEngine::open(
        config,
        Arc::clone(&storage.microstore_router),
    )?);
    let _ = telemetry_engine.sample_once();
    Ok(HousekeepingEngines {
        housekeeping,
        scrub_iops_limit,
        telemetry_engine,
    })
}

type AttachedBlockServices = (
    Option<Arc<MicroStoreBlockStripeAdmin>>,
    Option<Arc<MicroStoreBlockRouter>>,
    MultiplexServices,
);

/// Mount one multi-stripe [`MicroStoreBlockRouter`] (data plane + background cold tiering for
/// every active `(MicroStoreShard, ShardId)`) and the configured stripe's admin authority.
fn attach_block_services(
    config: &AgentConfig,
    pool_id: [u8; 16],
    microstore_router: &Arc<pool::MicroStoreRouter>,
    has_tls: bool,
    mut services: MultiplexServices,
) -> Result<AttachedBlockServices> {
    let Some(block_cfg) = &config.block else {
        return Ok((None, None, services));
    };
    let cold = block_cfg.cold.as_ref().map(|c| c.resolve()).transpose()?;
    let local_writer = block_cfg
        .local_writer
        .as_deref()
        .map(parse_hex16)
        .transpose()?;
    let routed = Arc::new(MicroStoreBlockRouter::new(
        Arc::clone(microstore_router),
        MicroStoreBlockRouterConfig {
            pool_id,
            cold,
            standalone_attachment_recovery: block_cfg.standalone_attachment_recovery,
        },
    ));
    let stripe_admin = routed.stripe_admin(ShardId(block_cfg.shard));
    let block_owner: Arc<dyn contracts::block::BlockOwner> = routed.clone();
    let block_admin: Arc<dyn contracts::block::BlockAdmin> = stripe_admin.clone();
    services = services.with_block(BlockServices {
        owner: block_owner,
        local_writer: if has_tls { None } else { local_writer },
    });
    if has_tls {
        let block_admin_peer = if let Some(admin_id) = block_cfg.admin_identity.as_deref() {
            BlockAdminPeer {
                identity: parse_hex16(admin_id)?,
                owner: block_admin,
                input_reserved: true,
            }
        } else {
            BlockAdminPeer::role_authorized(block_admin, true)
        };
        services = services.with_block_admin(block_admin_peer);
    }
    Ok((Some(stripe_admin), Some(routed), services))
}

pub(super) fn init_replication_and_shield(
    config: &AgentConfig,
    storage: &StoragePlane,
    data: &DataServices,
    mut services: MultiplexServices,
) -> Result<(ReplicationAndShield, MultiplexServices)> {
    let tls_tuple = storage.tls_tuple();
    let rebalance_throttle_mbps = Arc::new(AtomicU32::new(0));
    let placement_policy = Arc::clone(&storage.placement_policy);
    let replication = config
        .replication
        .as_ref()
        .map(|repl_cfg| {
            ReplicationCluster::open(crate::lifecycle::ReplicationOpenParams {
                node_id: &config.identity.node_id,
                config: repl_cfg,
                ec: &config.ec,
                microstore_router: Arc::clone(&storage.microstore_router),
                tls: tls_tuple,
                bearer: None,
                heartbeat_wake: storage.heartbeat_wake.clone(),
                rebalance_throttle_mbps: Arc::clone(&rebalance_throttle_mbps),
                slab_fabric: Arc::clone(&storage.slab_plane.fabric),
                local_shards: Arc::clone(storage.slab_plane.local_backend())
                    as Arc<dyn replication::ShardTransport>,
            })
        })
        .transpose()?;
    if let Some(repl) = &replication {
        repl.set_maintenance_tracker(storage.maintenance.clone());
        repl.set_quota_runtime(data.quota.clone());
        *storage.repl_slot.lock() = Some(repl.clone());
        services = services.with_quorum(repl.quorum_service());
    }

    let shield = Arc::new(AgentShieldRuntime::new(
        config.identity.node_id.clone(),
        Arc::clone(&storage.microstore_router),
        data.catalog.clone(),
    ));
    let user_objects: Arc<dyn ObjectService> = shield.wrap_objects(data.branched_user.clone());
    let object_services = ObjectServices::scoped()
        .with_scope("user", user_objects.clone())
        .with_scope("tenant:s3-parts", data.s3_parts.clone())
        .with_scope("tenant:web-multipart-parts", data.web_parts.clone())
        .with_scope("protocol:registry", data.registry_objects.clone())
        .with_scope("protocol:function", data.function_objects.clone());

    data.table_router
        .attach_auto_rag_objects(data.catalog.clone(), user_objects);
    let auto_rag_rpc = Arc::clone(&data.autorag_rpc);
    let branch_rpc = Arc::new(AgentBranchRpc::new(
        Arc::clone(&storage.microstore_router),
        Arc::clone(&data.catalog),
        Arc::clone(&storage.slab_plane.fabric) as Arc<dyn contracts::slab::SlabPort>,
        Arc::clone(&data.table_router),
        Arc::clone(&auto_rag_rpc),
        data.block_router.clone(),
    ));
    if storage.bootstrap_handle.is_none() {
        let branch_reader: Arc<dyn AutoRagBranchReader> = branch_rpc.clone();
        auto_rag_rpc
            .authority_engine()?
            .auto_rag()
            .attach_branch_reader(Arc::downgrade(&branch_reader));
    }
    let http_invoker = config
        .network
        .s3_function_endpoint
        .as_deref()
        .map(|endpoint| {
            HttpFunctionEventInvoker::new(endpoint, storage.cluster_tls.clone()).map(Arc::new)
        })
        .transpose()?;
    let s3_event_dispatcher = Arc::new(S3EventDispatcherRuntime::new(
        Arc::clone(&storage.microstore_router),
        Arc::clone(&data.s3_event_registry),
        Arc::clone(&auto_rag_rpc),
        http_invoker,
        storage
            .bootstrap_handle
            .as_ref()
            .and_then(|handle| handle.controller())
            .cloned(),
    ));
    let shield_rpc = Arc::new(AgentShieldRpc::new(Arc::clone(&shield)));

    let admin = Arc::new(AgentAdminService {
        node_id: config.identity.node_id.clone(),
        rack: config.identity.rack.clone(),
        replica_id: data.replica_id,
        pool_id_hex: encode_hex(&storage.pool_id),
        zone: config.storage.zone.clone(),
        media_class: Some(config.storage.media_class_str().to_owned()),
        tier_role: config.storage.tier_role_str().map(str::to_owned),
        labels: config.storage.labels.clone(),
        primary_affinity: config.storage.primary_affinity,
        microstore_router: Arc::clone(&storage.microstore_router),
        housekeeping: data.housekeeping.clone(),
        replication: replication.clone(),
        maintenance: storage.maintenance.clone(),
        join_candidates: config.datasets.join_candidates.clone(),
        started: Instant::now(),
        io_counter_epoch: IoCounterEpoch::random()?,
        node_state: ArcSwap::from_pointee(NodeState::Active),
        node_state_lock: Mutex::new(()),
        rpc_addr: ArcSwap::from_pointee(config.network.rpc_bind.to_string()),
        metrics_addr: ArcSwapOption::new(
            config.network.metrics_bind.map(|a| Arc::new(a.to_string())),
        ),
        heartbeat_wake: storage.heartbeat_wake.clone(),
        scrub_iops_limit: Arc::clone(&data.scrub_iops_limit),
        rebalance_throttle_mbps,
        placement_policy,
        slab_fabric: Arc::clone(&storage.slab_plane.fabric),
    });

    services = services
        .with_objects(object_services)
        .with_extension(&BranchRpcExtension::new(branch_rpc))?
        .with_extension(&AutoRagRpcExtension::new(auto_rag_rpc))?
        .with_extension(&ShieldRpcExtension::new(shield_rpc))?
        .with_agent_admin(admin.clone());

    Ok((
        ReplicationAndShield {
            replication,
            shield,
            admin,
            s3_event_dispatcher,
        },
        services,
    ))
}
