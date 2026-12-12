//! Node startup orchestration: storage plane, data/replication services, RPC/metrics, and workers.

mod legacy_guard;
mod runtime;
mod services;
#[cfg(test)]
pub(in crate::runtime) use services::build_user_object_router;
mod storage;

use super::node::{AgentIdentity, AgentNode, DataPlaneHandles, RuntimeSupervision};
use crate::config::AgentConfig;
use model::Result;
use std::time::Duration;
use transport::PreboundListener;

impl AgentNode {
    /// Open local storage without implicit formatting, enroll/load mTLS credentials, mount all
    /// owner services onto a single `:7000` multiplexed listener, and start `:9090` probes/metrics.
    pub fn start(config: AgentConfig) -> Result<Self> {
        Self::start_internal(config, None)
    }

    /// Start an agent using a pre-bound RPC listener so callers can register peer addresses
    /// before startup without a bind-drop-rebind TOCTOU race.
    pub fn start_with_listener(
        mut config: AgentConfig,
        listener: PreboundListener,
    ) -> Result<Self> {
        config.network.rpc_bind = listener.addr();
        Self::start_internal(config, Some(listener))
    }

    fn start_internal(
        config: AgentConfig,
        prebound_listener: Option<PreboundListener>,
    ) -> Result<Self> {
        let mut storage = storage::open_storage_plane(&config)?;
        let id_vault_client = config
            .network
            .id_vault_url
            .as_deref()
            .map(|url| gateway_kit::http::IdVaultStsClient::new(url, storage.cluster_tls.clone()))
            .transpose()?;
        let (data, mux_services) = services::init_data_services(&config, &storage)?;
        let (repl_shield, mux_services) =
            services::init_replication_and_shield(&config, &storage, &data, mux_services)?;
        let rpc_metrics = runtime::start_rpc_and_metrics(
            &config,
            &mut storage,
            &data,
            &repl_shield,
            mux_services,
            prebound_listener,
        )?;
        let workers = runtime::spawn_background_workers(&config, &storage, &data, &repl_shield)?;

        Ok(Self {
            identity: AgentIdentity {
                node_id: config.identity.node_id,
                pool_id: storage.pool_id,
                replica_id: data.replica_id,
                rpc_addr: rpc_metrics.rpc_addr,
                metrics_addr: rpc_metrics.metrics_addr,
            },
            data: DataPlaneHandles {
                microstore: storage.microstore_router,
                catalog: Some(data.catalog),
                root_files: storage.root_files,
                id_vault_client,
                block_admin: data.block_admin,
                block_router: data.block_router,
                table_router: Some(data.table_router),
                quota: data.quota,
                ilm: data.ilm,
                snapshot_scheduler: data.snapshot_scheduler,
                shield: repl_shield.shield,
                s3_event_dispatcher: Some(repl_shield.s3_event_dispatcher),
                replication: repl_shield.replication,
                peer_pool: storage.peer_pool,
                slab_plane: storage.slab_plane,
            },
            runtime: RuntimeSupervision {
                drain_timeout: Duration::from_secs(config.network.drain_timeout_seconds),
                housekeeping: data.housekeeping,
                maintenance: storage.maintenance,
                tree_state: storage.tree_state,
                telemetry_engine: Some(data.telemetry_engine),
                admin: repl_shield.admin,
                approval_workers: Some(storage.approval_workers),
                server_slot: storage.server_slot,
                metrics: rpc_metrics.metrics,
                bootstrap: storage.bootstrap_handle,
                workers,
                shut_down: false,
            },
        })
    }
}
