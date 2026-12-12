//! HTTP/1.1 JSON-over-mTLS & SSE handlers for outbox events, hooks, DLQ, telemetry,
//! doctor/preflight, quotas, ILM, backup schedules, topology planning, and upgrade gates.

mod lifecycle;
mod limits;
mod mutations;
mod shield;

use crate::{
    api::{error_json, error_response, propose_error_response, require_roles},
    consensus::{ConsensusEngine, ReadConsistency},
};
use contracts::controller::PeerRole;
use pki::PeerPrincipal;
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse};

const OPS_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::CsiController,
];

const OPS_ADMIN_ROLES: &[PeerRole] = &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin];
const OPS_CONSOLE_ONLY_ROLES: &[PeerRole] = &[PeerRole::Console];
const OPS_EVENT_INGEST_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayTable,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::GatewaySqs,
    PeerRole::GatewayRdb,
    PeerRole::GatewayKvstore,
    PeerRole::CsiController,
];

pub(crate) async fn handle_request(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let (route_path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
        None => (req.path.clone(), None),
    };
    let path = route_path.as_str();
    match path {
        "/v1/ctrl/events/outbox"
        | contracts::events::OUTBOX_INGEST_PATH
        | "/v1/ctrl/events/replay"
        | "/v1/events/stream"
        | "/v1/ctrl/events/stream" => {
            lifecycle::handle_events_routes(consensus, path, query.as_deref(), req).await
        }
        "/v1/ctrl/hooks/list"
        | "/v1/ctrl/hooks/upsert"
        | "/v1/ctrl/hooks/delete"
        | "/v1/ctrl/hooks/dlq/list"
        | "/v1/ctrl/hooks/dlq/replay"
        | "/v1/ctrl/hooks/test" => lifecycle::handle_hooks_routes(consensus, path, req).await,
        "/v1/ctrl/ops/telemetry"
        | "/v1/ctrl/ops/doctor"
        | "/v1/ctrl/ops/preflight"
        | "/v1/ctrl/ops/topology/plan"
        | "/v1/ctrl/ops/upgrade/plan"
        | "/v1/ctrl/ops/upgrade/verify"
        | "/v1/ctrl/ops/runtime-limits" => {
            limits::handle_ops_diagnostics_routes(consensus, path, req).await
        }
        "/v1/ctrl/ops/quotas/upsert"
        | "/v1/ctrl/ops/quotas/list"
        | "/v1/ctrl/ops/ilm/upsert"
        | "/v1/ctrl/ops/ilm/list"
        | "/v1/ctrl/ops/backups/schedule/upsert"
        | "/v1/ctrl/ops/backups/schedule/list" => {
            limits::handle_ops_policy_routes(consensus, path, req).await
        }
        "/v1/ctrl/ops/auth/get"
        | "/v1/ctrl/ops/auth/runtime"
        | "/v1/ctrl/ops/auth/upsert"
        | "/v1/ctrl/ops/auth/scim/rotate" => {
            limits::handle_ops_auth_routes(consensus, path, req).await
        }
        p if p.starts_with("/v1/ctrl/ops/shield/") => {
            shield::handle_shield_request(consensus, p, req).await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

async fn require_readable(
    consensus: &Arc<ConsensusEngine>,
    req: &ControllerHttpRequest,
    roles: &[PeerRole],
) -> Result<(), ControllerHttpResponse> {
    require_roles(req.peer.as_ref(), roles)?;
    require_read(consensus, ReadConsistency::Linearizable).await
}

/// Gate ops reads through the canonical [`ConsensusEngine`] admission and read-index path.
async fn require_read(
    consensus: &Arc<ConsensusEngine>,
    consistency: ReadConsistency,
) -> Result<(), ControllerHttpResponse> {
    consensus
        .require_read_async(consistency)
        .await
        .map(|_| ())
        .map_err(propose_error_response)
}

pub(super) fn authenticate_peer(
    req: &ControllerHttpRequest,
    allowed_roles: &[PeerRole],
) -> Result<PeerPrincipal, ControllerHttpResponse> {
    let Some(peer) = req.peer.as_ref() else {
        return Err(error_response(model::Error::Unauthorized));
    };
    require_roles(Some(peer), allowed_roles)?;
    Ok(peer.clone())
}
