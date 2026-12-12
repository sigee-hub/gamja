use super::super::{
    ResponseBody, ServerState, agent, block, catalog, files, objects, rbac,
    registry::{ExtensionContext, ExtensionRoute},
    routes::{
        self, AgentRoute, BlockRoute, FilesRoute, ObjectRoute, ReplicationRoute, RouteId,
        TableRoute,
    },
    table, work,
};
use super::framing::{
    RpcRequest, dispatch_controller_json, extract_peer_identity, is_controller_json_path,
    reject_pre_body, reply_error, response, validate_rpc_envelope,
};
use crate::metrics::RpcRoute as MetricsRpcRoute;
use hyper::Response;
use model::{Error, io::Class};
use std::sync::Arc;

pub(crate) async fn handle_rpc(
    request: RpcRequest,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let route = MetricsRpcRoute::from_path(request.path());
    let guard = state.rpc_metrics.enter(route);
    let resp = dispatch_request(request, &state).await;
    guard.finish_status(resp.status().as_u16());
    resp
}

async fn dispatch_request(request: RpcRequest, state: &Arc<ServerState>) -> Response<ResponseBody> {
    if let Err(error) = validate_rpc_envelope(&request, state) {
        return reject_pre_body(request.into_body(), reply_error(error)).await;
    }
    if is_controller_json_path(request.path())
        && let Some(controller_api) = &state.services.control.controller_api
    {
        return dispatch_controller_json(request, state, controller_api.as_ref()).await;
    }
    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("invalid RPC content type".into())),
        )
        .await;
    }

    let principal = request.peer().map(|p| &p.principal);
    if let Some(route) = routes::lookup_by_path(request.path()) {
        let authorized = match rbac::authorize_resolved_route(
            route,
            request.headers(),
            state.config.enforces_role_rbac(),
            principal,
            state.config.allow_console_admin,
        ) {
            Ok(scope) => scope,
            Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
        };
        return dispatch_authorized_route(route.id, request, authorized, state).await;
    }

    if let Some(extension_route) = state.services.extensions.get(request.path()) {
        if let Err(error) = rbac::authorize_extension_route(
            extension_route.rbac(),
            state.config.enforces_role_rbac(),
            principal,
        ) {
            return reject_pre_body(request.into_body(), reply_error(error)).await;
        }
        return dispatch_extension_route(extension_route, request, state).await;
    }

    reject_pre_body(
        request.into_body(),
        reply_error(Error::InvalidArgument("unknown RPC service path".into())),
    )
    .await
}

async fn dispatch_extension_route(
    route: &ExtensionRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let RpcRequest {
        path,
        headers,
        peer,
        remote_addr: _,
        body,
    } = request;
    let (mut prepared, payload) =
        match work::prepare_message_bytes(body, state, route.io_class(), route.max_body_bytes())
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => return reply_error(error),
        };
    let (peer, fingerprint) = extract_peer_identity(peer);
    let trace = prepared.trace().cloned();
    prepared.observe_worker_start();
    let ctx = ExtensionContext {
        path,
        headers,
        peer,
        fingerprint,
        body: payload,
    };
    let outcome =
        tokio::time::timeout(state.config.request_timeout, route.handler().handle(ctx)).await;
    prepared.observe_worker_done();
    drop(prepared);

    let resp = match outcome {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(error)) => reply_error(error),
        Err(_) => reply_error(Error::OutcomeUnknown(
            "RPC extension handler timed out".into(),
        )),
    };
    work::observed_reply(resp, trace.as_ref())
}

async fn dispatch_authorized_route(
    route_id: RouteId,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    match route_id {
        RouteId::Control => dispatch_control(request, state).await,
        RouteId::ObjectsCall => {
            dispatch_objects(ObjectRoute::Call, request, authorized, state).await
        }
        RouteId::ObjectsRead => {
            dispatch_objects(ObjectRoute::Read, request, authorized, state).await
        }
        RouteId::ObjectsWrite => {
            dispatch_objects(ObjectRoute::Write, request, authorized, state).await
        }
        RouteId::ObjectsActivation => {
            dispatch_objects(ObjectRoute::Activation, request, authorized, state).await
        }
        RouteId::ObjectsClone => {
            dispatch_objects(ObjectRoute::Clone, request, authorized, state).await
        }
        RouteId::FilesCall => dispatch_files(FilesRoute::Call, request, authorized, state).await,
        RouteId::FilesRead => dispatch_files(FilesRoute::Read, request, authorized, state).await,
        RouteId::FilesWrite => dispatch_files(FilesRoute::Write, request, authorized, state).await,
        RouteId::Catalog => dispatch_catalog(request, authorized, state).await,
        RouteId::BlockCall => dispatch_block(BlockRoute::Call, request, authorized, state).await,
        RouteId::BlockRead => dispatch_block(BlockRoute::Read, request, authorized, state).await,
        RouteId::BlockAdmin => dispatch_block(BlockRoute::Admin, request, authorized, state).await,
        RouteId::Replication(repl_route) => dispatch_replication(repl_route, request, state).await,
        RouteId::AgentStatus | RouteId::AgentTelemetry => {
            dispatch_agent(AgentRoute::ReadOnly, request, state).await
        }
        RouteId::AgentAdmin => dispatch_agent(AgentRoute::Admin, request, state).await,
        RouteId::TableOp => dispatch_table(TableRoute::Op, request, authorized, state).await,
        RouteId::TableSplit => dispatch_table(TableRoute::Split, request, authorized, state).await,
        RouteId::TableAdmin => dispatch_table(TableRoute::Admin, request, authorized, state).await,
        RouteId::PlatformTableOp => {
            dispatch_table(TableRoute::PlatformOp, request, authorized, state).await
        }
        RouteId::PlatformTableEnsure => {
            dispatch_table(TableRoute::PlatformEnsure, request, authorized, state).await
        }
    }
}

async fn dispatch_control(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(handler) = state.services.control.control.clone() else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    work::message_class(request.into_body(), state, Class::Other, move |bytes| {
        crate::control::dispatch(bytes, handler.as_ref())
    })
    .await
}

async fn dispatch_catalog(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.catalog.is_none() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    let rbac::AuthorizedScope::Catalog { role } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    catalog::handle(request, role, state).await
}

async fn dispatch_block(
    route: BlockRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    if matches!(route, BlockRoute::Admin) {
        if state.block_admin().is_none() {
            return reject_pre_body(
                request.into_body(),
                reply_error(Error::InvalidArgument("unknown RPC service path".into())),
            )
            .await;
        }
        let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
            return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
        };
        return block::admin(request, role, state).await;
    }
    let Some(block_cfg) = &state.services.data.block else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    let owner = block_cfg.owner.clone();
    match route {
        BlockRoute::Call => block::call(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Read => block::read(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Admin => unreachable!(),
    }
}

async fn dispatch_replication(
    route: ReplicationRoute,
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.replication.is_empty() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    let principal = request.peer().map(|p| &p.principal);
    if state.services.control.controller_api.is_some()
        && state.config.enforces_role_rbac()
        && principal.is_none_or(|p| p.role != pki::PeerRole::Controller)
    {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    }
    crate::replication::server::handle(route, request, state).await
}

async fn dispatch_agent(
    route: AgentRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(agent) = state.services.control.agent_admin.clone() else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    match route {
        AgentRoute::Admin => agent::admin(request, agent, state).await,
        AgentRoute::ReadOnly => agent::read_only(request, agent, state).await,
    }
}

async fn dispatch_table(
    route: TableRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.table.is_none() {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    }
    match route {
        TableRoute::Op => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::op(request, role, state).await
        }
        TableRoute::PlatformOp => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::platform_op(request, role, state).await
        }
        TableRoute::PlatformEnsure => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized))
                    .await;
            };
            table::platform_ensure(request, role, state).await
        }
        TableRoute::Admin => table::admin(request, state).await,
        TableRoute::Split => table::split(request, state).await,
    }
}

async fn dispatch_objects(
    route: ObjectRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(objects_cfg) = &state.services.data.objects else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    if let Some(expected_epoch) = objects_cfg.epoch
        && let Err(error) = objects::check_epoch(request.headers(), expected_epoch)
    {
        return reject_pre_body(request.into_body(), reply_error(error)).await;
    }
    let rbac::AuthorizedScope::Object { scope } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    let owner = match objects::publication_owner(&request) {
        Ok(owner) => owner,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    if matches!(route, ObjectRoute::Activation) {
        return objects::activation(request.body(), state.config.object_activation_digest);
    }
    let service = match objects_cfg.resolve(&scope) {
        Ok(service) => service,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    match route {
        ObjectRoute::Call => objects::call(request, service, state, owner).await,
        ObjectRoute::Read => objects::read(request, service, state).await,
        ObjectRoute::Write => objects::write(request, service, state, owner).await,
        ObjectRoute::Clone => objects::clone_op(request, service, state, owner).await,
        ObjectRoute::Activation => unreachable!(),
    }
}

async fn dispatch_files(
    route: FilesRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(files_cfg) = &state.services.data.files else {
        return reject_pre_body(
            request.into_body(),
            reply_error(Error::InvalidArgument("unknown RPC service path".into())),
        )
        .await;
    };
    let rbac::AuthorizedScope::Files { dataset } = authorized else {
        return reject_pre_body(request.into_body(), reply_error(Error::Unauthorized)).await;
    };
    let (port, lease) = match files_cfg.resolve(dataset) {
        Ok(resolved) => resolved,
        Err(error) => return reject_pre_body(request.into_body(), reply_error(error)).await,
    };
    match route {
        FilesRoute::Call => files::call(request, port, lease, state).await,
        FilesRoute::Read => files::read(request, port, lease, state).await,
        FilesRoute::Write => files::write(request, port, lease, state).await,
    }
}
