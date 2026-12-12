//! Canonical S3 bucket notification configuration types, rule matching, and AWS S3 v2.1
//! `Records[]` event JSON builders shared between `crates/s3`, `apps/gw-s3`, and `apps/agent`.
#![forbid(unsafe_code)]

use crate::authz::Arn;
use model::{
    encoding::uri_encode,
    time::{format_rfc3339_utc, now_ms, now_secs},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static PAYLOAD_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Originating S3 request/response metadata propagated into AWS v2.1 Function event payloads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventRequestContext {
    pub principal_id: String,
    pub source_ip: String,
    pub request_id: String,
    pub host_id: String,
}

impl EventRequestContext {
    /// Allocate a deterministic request/host ID pair for commit-time or gateway event payloads.
    pub fn generated(principal_id: String, source_ip: String, seq: u64, at_ms: u64) -> Self {
        Self {
            principal_id,
            source_ip,
            request_id: format!("{at_ms:016X}{seq:08X}"),
            host_id: format!("gamja-s3-{at_ms:016x}-{seq:08x}"),
        }
    }

    /// Next monotonic local sequence for gateway-generated SQS/request IDs.
    pub fn next_seq() -> u64 {
        PAYLOAD_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
    }
}

/// Single S3 -> SQS bucket notification rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub queue_arn: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// Single S3 -> Function bucket notification rule (mapped at the AWS S3 wire boundary to/from
/// `LambdaFunctionConfigurations`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionNotificationRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub function_arn: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Internal bucket instance generation binding (never accepted from or serialized to S3 XML).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_generation: Option<String>,
}

/// Persisted bucket notification configuration (`SQS` queue rules and `Function` trigger rules).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketNotificationConfig {
    #[serde(default)]
    pub queue_configurations: Vec<BucketNotificationRule>,
    #[serde(default)]
    pub function_configurations: Vec<FunctionNotificationRule>,
}

/// Match an S3 event (`s3:ObjectCreated:Put`, etc.) and key against an SQS rule.
pub fn rule_matches(rule: &BucketNotificationRule, emitted_event: &str, key: &str) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

/// Match an S3 event and key against a Function notification rule's event list and filters.
pub fn function_rule_matches(
    rule: &FunctionNotificationRule,
    emitted_event: &str,
    key: &str,
) -> bool {
    matches_event_and_key(
        rule.prefix.as_deref(),
        rule.suffix.as_deref(),
        &rule.events,
        emitted_event,
        key,
    )
}

fn matches_event_and_key(
    prefix: Option<&str>,
    suffix: Option<&str>,
    events: &[String],
    emitted_event: &str,
    key: &str,
) -> bool {
    if let Some(p) = prefix
        && !key.starts_with(p)
    {
        return false;
    }
    if let Some(s) = suffix
        && !key.ends_with(s)
    {
        return false;
    }
    let emitted_norm = emitted_event.strip_prefix("s3:").unwrap_or(emitted_event);
    events.iter().any(|sub| {
        let sub_norm = sub.strip_prefix("s3:").unwrap_or(sub.as_str());
        if sub_norm == "*" || sub_norm == emitted_norm {
            return true;
        }
        if let Some(prefix_pat) = sub_norm.strip_suffix('*') {
            return emitted_norm.starts_with(prefix_pat);
        }
        false
    })
}

fn build_object_json(
    key: &str,
    size: Option<i64>,
    e_tag: Option<&str>,
    version_id: Option<&str>,
    sequencer: String,
) -> serde_json::Value {
    let mut obj = json!({
        "key": uri_encode(key.as_bytes()),
        "sequencer": sequencer,
    });
    if let Some(obj_map) = obj.as_object_mut() {
        if let Some(sz) = size {
            obj_map.insert("size".into(), json!(sz));
        }
        if let Some(tag) = e_tag {
            obj_map.insert("eTag".into(), json!(tag));
        }
        if let Some(vid) = version_id {
            obj_map.insert("versionId".into(), json!(vid));
        }
    }
    obj
}

/// Build the official AWS S3 Event Notification v2.1 `Records[]` JSON payload (SQS path).
pub fn build_s3_event_record_json(
    region: &str,
    bucket: &str,
    key: &str,
    event_name: &str,
    config_id: &str,
    size: Option<i64>,
    e_tag: Option<&str>,
) -> String {
    let event_short = event_name.strip_prefix("s3:").unwrap_or(event_name);
    let ts = format_rfc3339_utc(now_secs());
    let seq = format!("{:016x}{:08x}", now_ms(), EventRequestContext::next_seq());
    let obj = build_object_json(key, size, e_tag, None, seq);
    json!({
        "Records": [{
            "eventVersion": "2.1",
            "eventSource": "aws:s3",
            "awsRegion": region,
            "eventTime": ts,
            "eventName": event_short,
            "userIdentity": { "principalId": "gamja:s3" },
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": config_id,
                "bucket": {
                    "name": bucket,
                    "arn": Arn::s3_bucket(bucket).to_aws_arn()
                },
                "object": obj
            }
        }]
    })
    .to_string()
}

/// Inputs for rendering an AWS S3 Event Notification v2.1 Function trigger payload.
#[derive(Clone, Copy, Debug)]
pub struct FunctionS3EventInput<'a> {
    pub region: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub event_name: &'a str,
    pub config_id: &'a str,
    pub size: Option<i64>,
    pub e_tag: Option<&'a str>,
    pub version_id: Option<&'a str>,
    pub owner_principal_id: &'a str,
    pub ctx: &'a EventRequestContext,
    pub at_ms: u64,
    pub seq: u64,
}

/// Build the documented AWS S3 Event Notification v2.1 `Records[]` JSON payload for Function
/// triggers, including `requestParameters`, `responseElements`, and `s3.bucket.ownerIdentity`.
pub fn build_function_s3_event_record_json(
    region: &str,
    bucket: &str,
    key: &str,
    event_name: &str,
    config_id: &str,
    object_meta: (Option<i64>, Option<&str>),
    owner_and_ctx: (&str, &EventRequestContext),
) -> String {
    build_function_s3_event_record_json_from(&FunctionS3EventInput {
        region,
        bucket,
        key,
        event_name,
        config_id,
        size: object_meta.0,
        e_tag: object_meta.1,
        version_id: None,
        owner_principal_id: owner_and_ctx.0,
        ctx: owner_and_ctx.1,
        at_ms: now_ms(),
        seq: EventRequestContext::next_seq(),
    })
}

/// Build the AWS S3 Event Notification v2.1 `Records[]` JSON payload from explicit commit metadata.
pub fn build_function_s3_event_record_json_from(input: &FunctionS3EventInput<'_>) -> String {
    let event_short = input
        .event_name
        .strip_prefix("s3:")
        .unwrap_or(input.event_name);
    let ts = format_rfc3339_utc(input.at_ms / 1000);
    let sequencer = format!("{:016x}{:08x}", input.at_ms, input.seq);
    let obj = build_object_json(
        input.key,
        input.size,
        input.e_tag,
        input.version_id,
        sequencer,
    );
    let principal_id = if input.ctx.principal_id.is_empty() {
        "gamja:s3"
    } else {
        input.ctx.principal_id.as_str()
    };
    json!({
        "Records": [{
            "eventVersion": "2.1",
            "eventSource": "aws:s3",
            "awsRegion": input.region,
            "eventTime": ts,
            "eventName": event_short,
            "userIdentity": { "principalId": principal_id },
            "requestParameters": {
                "sourceIPAddress": input.ctx.source_ip
            },
            "responseElements": {
                "x-amz-request-id": input.ctx.request_id,
                "x-amz-id-2": input.ctx.host_id
            },
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": input.config_id,
                "bucket": {
                    "name": input.bucket,
                    "ownerIdentity": { "principalId": input.owner_principal_id },
                    "arn": Arn::s3_bucket(input.bucket).to_aws_arn()
                },
                "object": obj
            }
        }]
    })
    .to_string()
}
