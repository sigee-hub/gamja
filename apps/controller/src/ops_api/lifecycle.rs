//! Event outbox, SSE stream, webhook configuration, and DLQ lifecycle routes.

use super::{
    OPS_ADMIN_ROLES, OPS_EVENT_INGEST_ROLES,
    mutations::{
        handle_delete_hook, handle_events_sse, handle_ingest_outbox_event, handle_upsert_hook,
    },
    require_read, require_readable,
};
use crate::{
    api::{
        dispatch_with_roles, error_json, error_response, ok_json, ok_json_arcs,
        propose_error_response, require_roles,
    },
    consensus::{ConsensusEngine, ReadConsistency},
};
use contracts::events::{CloudEvent, HookUpsertRequest, OutboxReplayRequest};
use serde::Deserialize;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    control::{HookDlqReplayRequest, HookIdRequest, OutboxListRequest},
};

#[derive(Debug, Default, Deserialize)]
struct HookTestRequest {
    hook_id: String,
    #[serde(default)]
    event: Option<CloudEvent>,
}

pub(super) async fn handle_events_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    query: Option<&str>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/events/outbox" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxListRequest =
                match transport::http_json::parse_optional_json_body(&req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(resp) = require_read(consensus, ReadConsistency::Linearizable).await {
                return resp;
            }
            let store = consensus.store();
            if body.newest {
                return ok_json_arcs(&store.list_newest_outbox_events(body.since_seq, body.limit));
            }
            match store.list_outbox_events(body.since_seq, body.limit) {
                Ok(events) => ok_json_arcs(&events),
                Err(err) => error_response(err),
            }
        }
        contracts::events::OUTBOX_INGEST_PATH => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_EVENT_INGEST_ROLES,
                "ingest event worker failed",
                move |peer, event: CloudEvent| handle_ingest_outbox_event(&consensus, peer, event),
            )
            .await
        }
        "/v1/ctrl/events/replay" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: OutboxReplayRequest =
                match transport::http_json::parse_optional_json_body(&req.body) {
                    Ok(v) => v,
                    Err(err) => return error_response(err),
                };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            // A dispatching replay is a leader-only side effect: resolve the
            // authorizing term up front so a follower redirects instead of
            // reporting success without a delivery attempt.
            let authority = match body.hook_id {
                Some(_) => match consensus.require_leader() {
                    Ok(term) => Some(term),
                    Err(err) => return propose_error_response(err),
                },
                None => match require_read(consensus, ReadConsistency::Linearizable).await {
                    Ok(()) => None,
                    Err(resp) => return resp,
                },
            };
            let records =
                match consensus
                    .store()
                    .replay_outbox_events(body.from_seq, body.to_seq, body.limit)
                {
                    Ok(recs) => recs,
                    Err(err) => return error_response(err),
                };
            if let Some(authority) = authority
                && let Err(err) = consensus
                    .ephemeral()
                    .hooks()
                    .dispatch_outbox_records(
                        consensus,
                        authority,
                        &records,
                        body.hook_id.as_deref(),
                    )
                    .await
            {
                return error_response(err);
            }
            ok_json_arcs(&records)
        }
        "/v1/events/stream" | "/v1/ctrl/events/stream" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            handle_events_sse(consensus, query, &req.body).await
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}

pub(super) async fn handle_hooks_routes(
    consensus: &Arc<ConsensusEngine>,
    path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match path {
        "/v1/ctrl/hooks/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            match consensus.store().list_hooks() {
                Ok(hooks) => ok_json(&hooks),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/upsert" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "hook upsert worker failed",
                move |peer, body: HookUpsertRequest| handle_upsert_hook(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/hooks/delete" => {
            let consensus = consensus.clone();
            dispatch_with_roles(
                req,
                OPS_ADMIN_ROLES,
                "hook delete worker failed",
                move |peer, body: HookIdRequest| handle_delete_hook(&consensus, peer, body),
            )
            .await
        }
        "/v1/ctrl/hooks/dlq/list" => {
            if let Err(resp) = require_readable(consensus, &req, OPS_ADMIN_ROLES).await {
                return resp;
            }
            match consensus.store().list_hook_dlq() {
                Ok(entries) => ok_json_arcs(&entries),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/dlq/replay" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let body: HookDlqReplayRequest = match transport::http_json::parse_json_body(&req.body)
            {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            match consensus
                .ephemeral()
                .hooks()
                .replay_dlq(consensus, &body.entry_id)
                .await
            {
                Ok(record) => ok_json(&record),
                Err(err) => error_response(err),
            }
        }
        "/v1/ctrl/hooks/test" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), OPS_ADMIN_ROLES) {
                return resp;
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let body: HookTestRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let check = HookIdRequest {
                hook_id: body.hook_id.clone(),
            };
            if let Err(err) = check.validate() {
                return error_response(err);
            }
            match consensus
                .ephemeral()
                .hooks()
                .test_hook(consensus, &body.hook_id, body.event)
                .await
            {
                Ok(record) => ok_json(&record),
                Err(err) => error_response(err),
            }
        }
        _ => error_json(404, "unknown controller ops API path"),
    }
}
