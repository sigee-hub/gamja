//! S3 -> SQS & Function bucket notification configuration (`PutBucketNotificationConfiguration` /
//! `GetBucketNotificationConfiguration`) and official `aws:s3` `Records[]` v2.1 event dispatch.

mod wire;

pub use contracts::s3_events::{
    BucketNotificationConfig, BucketNotificationRule, EventRequestContext,
    FunctionNotificationRule, build_function_s3_event_record_json, build_s3_event_record_json,
    function_rule_matches, rule_matches,
};
pub(crate) use wire::extract_etag;

use crate::{Gateway, authentication::authorize};
use async_trait::async_trait;
use contracts::events::{TraceCloudEvent, TraceEventData, TraceEventType};
use model::Result;
use s3s::{S3Request, S3Response, S3Result, dto::*};
use std::{future::Future, pin::Pin};

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedBucket {
    owner_namespace: String,
    bucket_generation: String,
}

pub type NotificationFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Port for reading and persisting per-bucket notification rules (`_gamja.s3.notifications`).
pub trait NotificationConfigStore: Send + Sync {
    fn get_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
    ) -> NotificationFuture<'a, Option<BucketNotificationConfig>>;

    fn put_bucket_notification<'a>(
        &'a self,
        bucket: &'a str,
        cfg: &'a BucketNotificationConfig,
    ) -> NotificationFuture<'a, ()>;
}

/// Port for delivering `aws:s3` `Records[]` JSON payloads directly into `gamja-sqs`.
pub trait SqsEventDispatcher: Send + Sync {
    fn dispatch_event(
        &self,
        queue_arn: String,
        bucket: String,
        body_json: String,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send>>;
}

/// Hexagonal port for validating Gamja V8 Function destination permissions on
/// `PutBucketNotificationConfiguration`. Runtime S3 -> Function event delivery is owned by
/// `gamja-agent`'s durable commit-time outbox dispatcher (`\x82s3evt/`).
#[async_trait]
pub trait FunctionEventDispatcher: Send + Sync {
    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> std::result::Result<(), String>;
}

pub(crate) async fn get_bucket_notification_configuration(
    gateway: &Gateway,
    req: S3Request<GetBucketNotificationConfigurationInput>,
) -> S3Result<S3Response<GetBucketNotificationConfigurationOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let mut cfg = match &gateway.state.config.security.notification_store {
        Some(store) => store
            .get_bucket_notification(&req.input.bucket)
            .await
            .map_err(crate::object::storage_error)?
            .unwrap_or_default(),
        None => BucketNotificationConfig::default(),
    };
    if !cfg.function_configurations.is_empty() {
        let current_gen = resolve_verified_bucket(gateway, &req.input.bucket)
            .await
            .ok()
            .map(|v| v.bucket_generation);
        cfg.function_configurations
            .retain(|r| r.bucket_generation.is_some() && r.bucket_generation == current_gen);
    }
    Ok(S3Response::new(wire::to_s3s_output(&cfg)?))
}

pub(crate) async fn put_bucket_notification_configuration(
    gateway: &Gateway,
    req: S3Request<PutBucketNotificationConfigurationInput>,
) -> S3Result<S3Response<PutBucketNotificationConfigurationOutput>> {
    authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let Some(store) = &gateway.state.config.security.notification_store else {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Bucket notification configuration store is not configured"
        ));
    };
    // Destination ARNs are canonicalized (or rejected) by `wire::from_s3s_input`.
    let mut cfg = wire::from_s3s_input(&req.input.notification_configuration)?;
    if !cfg.function_configurations.is_empty() {
        let Some(dispatcher) = &gateway.state.config.security.function_dispatcher else {
            return Err(s3s::S3Error::with_message(
                s3s::S3ErrorCode::InvalidArgument,
                "Unable to validate the following destination configurations",
            ));
        };
        let verified = match resolve_verified_bucket(gateway, &req.input.bucket).await {
            Ok(v) => v,
            Err(reason) => {
                model::log::warn(
                    "s3",
                    "rejecting function notification configuration: unverified bucket owner",
                    &[
                        model::log::Field::str("bucket", &req.input.bucket),
                        model::log::Field::str("reason", &reason),
                    ],
                );
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "Unable to validate the following destination configurations",
                ));
            }
        };
        let bucket_arn = contracts::authz::Arn::s3_bucket(&req.input.bucket).to_gamja_arn();
        for rule in &mut cfg.function_configurations {
            if dispatcher
                .validate_s3_trigger(&rule.function_arn, &bucket_arn, &verified.owner_namespace)
                .await
                .is_err()
            {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "Unable to validate the following destination configurations",
                ));
            }
            rule.bucket_generation = Some(verified.bucket_generation.clone());
        }
    }
    store
        .put_bucket_notification(&req.input.bucket, &cfg)
        .await
        .map_err(crate::object::storage_error)?;
    Ok(S3Response::new(
        PutBucketNotificationConfigurationOutput::default(),
    ))
}

async fn resolve_verified_bucket(
    gateway: &Gateway,
    bucket: &str,
) -> std::result::Result<VerifiedBucket, String> {
    let dir = std::sync::Arc::clone(&gateway.state.config.security.bucket_directory);
    let authorizer = gateway.state.config.security.authorizer.clone();
    let bucket_owned = bucket.to_owned();
    tokio::task::spawn_blocking(move || {
        let containers = dir
            .containers(contracts::containers::Kind::Bucket)
            .map_err(|e| format!("bucket directory lookup failed: {e}"))?;
        let live = containers
            .into_iter()
            .find(|c| c.name == bucket_owned)
            .ok_or_else(|| format!("live bucket '{bucket_owned}' not found"))?;
        let live_id = format!("{}:{}", live.dataset, live.revision);
        let Some(authz) = authorizer else {
            return Ok(VerifiedBucket {
                owner_namespace: "root".to_owned(),
                bucket_generation: live_id,
            });
        };
        let rec = authz
            .store()
            .get_bucket_owner(&bucket_owned)
            .map_err(|e| format!("bucket ownership lookup failed: {e}"))?
            .ok_or_else(|| format!("bucket '{bucket_owned}' has no active owner record"))?;
        if rec.bucket_id.as_deref() != Some(live_id.as_str()) {
            return Err(format!(
                "bucket '{bucket_owned}' owner record does not match live instance '{live_id}'"
            ));
        }
        Ok(VerifiedBucket {
            owner_namespace: rec.owner_namespace,
            bucket_generation: format!("{live_id}:{}", rec.generation),
        })
    })
    .await
    .map_err(|e| format!("bucket ownership verification task failed: {e}"))?
}

pub(crate) async fn emit_object_event(
    gateway: &Gateway,
    bucket: &str,
    key: &str,
    event_name: &str,
    size: Option<i64>,
    e_tag: Option<String>,
) {
    let Some(store) = &gateway.state.config.security.notification_store else {
        return;
    };
    let Some(sink) = &gateway.state.config.security.notification_sink else {
        return;
    };
    let Ok(Some(cfg)) = store.get_bucket_notification(bucket).await else {
        return;
    };
    for rule in cfg.queue_configurations {
        if !rule_matches(&rule, event_name, key) {
            continue;
        }
        let body = build_s3_event_record_json(
            "us-east-1",
            bucket,
            key,
            event_name,
            rule.id.as_deref().unwrap_or(""),
            size,
            e_tag.as_deref(),
        );
        let _ = sink
            .dispatch_event(rule.queue_arn, bucket.to_owned(), body)
            .await;
    }
}

/// Trace metadata prepared for a queued S3 notification.
pub struct S3DispatchTrace(TraceEventData);

impl S3DispatchTrace {
    pub fn new(
        owner_namespace: &str,
        bucket: &str,
        s3_event_name: &str,
        function_arn: &str,
        request_id: &str,
        payload_digest: String,
    ) -> Option<Self> {
        let arn = contracts::authz::parse_arn(function_arn).ok()?;
        let function_name = arn.resource.strip_prefix("function:")?.split(':').next()?;
        if function_name.is_empty() {
            return None;
        }
        let mut data = TraceEventData::for_function(
            owner_namespace,
            owner_namespace,
            function_name,
            TraceEventType::S3EventDispatched.default_status(),
        );
        data.function_arn = Some(arn.to_gamja_arn());
        data.region = Some(arn.region);
        data.bucket = Some(bucket.to_owned());
        data.s3_event_name = Some(s3_event_name.to_owned());
        if !request_id.is_empty() {
            data.invocation_id = Some(request_id.to_owned());
        }
        data.payload_digest = Some(payload_digest);
        Some(Self(data))
    }

    /// Stamp the event when the Function gateway accepts the dispatch.
    pub fn accepted(self) -> TraceCloudEvent {
        let subject = format!("{}/function/{}", self.0.namespace, self.0.function_name);
        TraceCloudEvent::new(
            "/gamja/s3/events",
            TraceEventType::S3EventDispatched,
            subject,
            self.0,
        )
    }
}

#[cfg(test)]
mod trace_event_tests {
    use super::*;
    use contracts::events::payload_digest_sha256;

    #[test]
    fn s3_dispatched_event_omits_object_bytes_and_secrets() {
        let digest = payload_digest_sha256(b"secret-object-body");
        let ev = S3DispatchTrace::new(
            "acct-a",
            "photos",
            "s3:ObjectCreated:Put",
            "arn:aws:lambda:us-east-1:acct-a:function:thumb:v1",
            "req-1",
            digest.clone(),
        )
        .unwrap()
        .accepted();
        ev.validate().expect("valid cloudevent");
        assert_eq!(ev.event_type, TraceEventType::S3EventDispatched);
        assert_eq!(ev.data.account, "acct-a");
        assert_eq!(ev.data.namespace, "acct-a");
        assert_eq!(ev.data.function_name, "thumb");
        assert_eq!(ev.data.bucket.as_deref(), Some("photos"));
        assert_eq!(
            ev.data.s3_event_name.as_deref(),
            Some("s3:ObjectCreated:Put")
        );
        assert_eq!(ev.data.payload_digest.as_deref(), Some(digest.as_str()));
        let raw = serde_json::to_string(&ev).unwrap();
        assert!(!raw.contains("secret-object-body"));
    }
}
