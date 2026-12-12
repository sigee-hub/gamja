//! Canonical CloudEvents 1.0 audit and control-plane event envelope (`unsafe_code` forbidden).

pub mod cloudevent;
pub mod live_ring;
mod types;
mod validate;

pub use crate::secret::mask_secret;
pub use cloudevent::{
    MAX_TRACE_ERROR_TYPE_BYTES, MAX_TRACE_FIELD_BYTES, NoopTraceEventPublisher, SHA256_HEX_LEN,
    TRACE_CLOUDEVENT_DATA_CONTENT_TYPE, TraceCloudEvent, TraceEventData, TraceEventPublisher,
    TraceEventType, generate_trace_event_id, payload_digest_sha256,
};
pub use live_ring::{
    DEFAULT_LIVE_EVENT_RING_CAPACITY, EVENTS_RING_DROPPED_TOTAL_METRIC, LiveEventRing,
    LiveEventsCursor, LiveEventsPollRequest, LiveEventsPollResponse, LiveEventsRpcReq,
    LiveEventsRpcResp, MAX_LIVE_EVENTS_POLL_LIMIT, MAX_LIVE_EVENTS_PUBLISH_BATCH,
    SequencedTraceEvent, decode_live_events_req, decode_live_events_resp, encode_live_events_req,
    encode_live_events_resp,
};
pub use types::{
    ADMIN_RESERVED_SUBJECT_PREFIXES, CLOUD_EVENT_SPEC_VERSION, CloudEvent, EventSeverity,
    HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry, HookEventFilter,
    HookTargetPreset, HookUpsertRequest, MAX_EVENT_DATA_BYTES, MAX_EVENT_FIELD_BYTES,
    MAX_HOOK_DEDUP_WINDOW_SECS, MAX_HOOK_FILTER_PATTERNS, MAX_OUTBOX_REPLAY_LIMIT,
    OutboxEventRecord, OutboxReplayRequest, USER_ALLOWED_EVENT_PREFIXES, USER_HOOK_ID_PREFIX,
    data_plane_events, is_user_scoped_hook_id, scope_user_hook_id, user_hook_prefix,
};
pub use validate::{
    is_user_allowed_event_type, validate_hook_scope_binding, validate_hook_url,
    validate_hook_url_with_loopback, validate_tenant_scoped_filter,
    validate_tenant_subject_pattern,
};

/// Controller RPC for ingesting a data-plane or security CloudEvent.
pub const OUTBOX_INGEST_PATH: &str = "/v1/ctrl/events/ingest";

#[cfg(test)]
mod tests;
