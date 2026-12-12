#![forbid(unsafe_code)]
//! Authenticated, bounded `GJRPC01` QUIC TLS 1.3 + TCP Mux adapters (`:7000`),
//! `:7443` HTTPS mTLS controller API, and `:9090` zero-dep Prometheus metrics.

pub mod bootstrap;
pub mod client;
pub mod control;
pub mod ext_rpc;
pub mod http_client;

/// Authorize the S3-event route using the existing peer RPC grant evaluator.
pub fn authorize_function_s3_event(peer: Option<&pki::PeerPrincipal>) -> model::Result<()> {
    let caller = peer.ok_or(model::Error::Unauthorized)?;
    server::rbac::authorize_peer_rpc_invoke(
        caller,
        contracts::s3_events::FUNCTION_S3_EVENT_INVOKE_PATH,
    )
}
pub mod http_server;
pub mod id_vault_rpc;
pub mod metrics;
pub mod public_client;
pub mod replication;
pub(crate) mod rpc;
pub mod server;
#[path = "server/dispatch/slab.rs"]
pub mod slab_rpc;
pub mod table_2pc;
mod wire;

pub use bootstrap::{
    ActiveBootstrapMode, BootstrapConfig, BootstrapHandle, BootstrapMode, BootstrapSettings,
    ClusterMapState, DEFAULT_K8S_SA_TOKEN_FILE, DEFAULT_PKI_DIR, PinnedCaVerifier, PkiMaterial,
    SharedClusterMap, TlsReloadCallback, agents_to_endpoints, bootstrap, pinned_tls_client_config,
    write_pki_files_atomic,
};
pub use client::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, BlockAdminClient, BlockClient,
    CatalogClient, ClientConfig, CloneCapabilities, DirectPeerPool, DirectoryFetcher, FilesClient,
    ObjectClient, PooledAgentClient, PooledCatalogClient, PooledFilesClient, PooledObjectClient,
    PooledTableClient, RdbPeerClient, SlabAppendItem, SlabClient, SqsRpcClient, TableClient,
};
pub use control::{
    ADOPT_PLATFORM_TABLES_PATH, AdoptPlatformTablesReply, AdoptPlatformTablesRequest,
    CREATE_GENERATION_TABLE_PATH, ConsensusPeerClient, ControllerClient,
    CreateGenerationTableRequest, CreateTableReply, CreateTableRequest, DROP_GENERATION_TABLE_PATH,
    DeleteTableReply, DeleteTableRequest, DeleteWormRequest, DescribeTableReply,
    DescribeTableRequest, DropGenerationTableReply, DropGenerationTableRequest,
    ENSURE_PLATFORM_TABLE_PATH, EnsurePlatformTableRequest, ListTablesReply, ListTablesRequest,
    ListTablesScope, QuarantineRequest, RestoreWormReply, RestoreWormRequest,
    SWAP_TABLE_GENERATION_PATH, SealWormRequest, SplitPartitionReply, SplitPartitionRequest,
    SwapTableGenerationReply, SwapTableGenerationRequest, TableDirectoryRequest, UnquarantineReply,
    UnquarantineRequest,
};
pub use ext_rpc::{
    AsyncLiveEventPublisher, AutoRagClient, BranchClient, BranchTableClient, LiveEventsClient,
    LiveEventsRpcExtension, LiveEventsRpcHandler, PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH,
    ProjectionClient, ShieldClient, ShieldRpcReq, ShieldRpcResp,
    handlers::{
        AutoRagRpcExtension, AutoRagRpcHandler, BranchRpcExtension, BranchRpcHandler,
        ProjectionRpcExtension, ProjectionRpcHandler, ShieldRpcExtension, ShieldRpcHandler,
    },
    rdb::RdbRpcExtension,
    unexpected_rpc_reply,
};
pub use http_server::{
    COMPACT_HTTP1_MAX_BUF_SIZE, COMPACT_HTTP1_MAX_HEADERS, DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
    DEFAULT_HTTP1_MAX_BUF_SIZE, DEFAULT_HTTP1_MAX_HEADERS, hardened_http1_api_builder,
    hardened_http1_builder, wait_for_shutdown_signal,
};
pub use metrics::{
    MAX_METRICS_REPLY_BYTES, MetricsServerHandle, MetricsSnapshot, MetricsSource,
    PROMETHEUS_CONTENT_TYPE, PrometheusEncoder, RpcMetrics, RpcMetricsSnapshot, RpcRouteSnapshot,
    TableRpcMetrics, TableTelemetryMetrics, probe_loopback, render_prometheus,
    start_metrics_server,
};
pub use replication::{ReplicationClient, start_replication, start_replication_tls};
pub use rpc::http_json::{
    self, BoxHttpBody, JSON_CONTENT_TYPE, apply_default_security_headers, encode_json_bytes,
    json_response, parse_json_body, parse_optional_json_body, read_bounded_body, read_bounded_json,
};
pub use rpc::quic::{QuicMemoryBudget, QuicProfile};
pub use rpc::runtime::scope_rpc_lifetime;
pub use server::{
    AuthMode, BlockAdminPeer, BlockServices, CatalogServices, ControlPlaneServices,
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse, CustomRouteFuture,
    CustomRouteHandler, DataPlaneServices, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
    FilesAdmissionHook, FilesDatasetResolver, FilesServices, MAX_EXTENSION_PATH_LEN, MemoryReserve,
    MultiplexRouter, MultiplexServices, MultiplexServicesBuilder, ObjectScopeResolver,
    ObjectServices, PreboundListener, QosTier, ReplicationPlaneServices, RpcServiceExtension,
    ServerConfig, ServerHandle, TableServices, TableSplitPort, authorize_platform_table_peer,
    start_block, start_block_tls, start_controller_tls, start_multiplex, start_multiplex_tls,
    start_objects, start_objects_tls,
};
pub use slab_rpc::{SlabRpcExtension, SlabRpcHandler};

#[cfg(test)]
mod tests;
