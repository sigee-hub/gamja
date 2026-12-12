//! S3 notification XML DTO conversion.

use super::{BucketNotificationConfig, BucketNotificationRule, FunctionNotificationRule};
use contracts::{
    authz::parse_arn,
    sqs::{canonical_queue_arn, wire_queue_arn},
};
use s3s::{S3Result, dto::*};

pub(crate) fn extract_etag(etag: Option<&ETag>) -> Option<String> {
    etag.map(|e| match e {
        ETag::Strong(s) | ETag::Weak(s) => s.trim_matches('"').to_owned(),
    })
}

fn extract_key_filter(
    filter: Option<&NotificationConfigurationFilter>,
) -> (Option<String>, Option<String>) {
    let mut prefix = None;
    let mut suffix = None;
    if let Some(f) = filter
        && let Some(ref k) = f.key
        && let Some(ref frs) = k.filter_rules
    {
        for r in frs {
            let name = r.name.as_ref().map(|n| n.as_str().to_ascii_lowercase());
            let val = r.value.clone();
            match name.as_deref() {
                Some("prefix") => prefix = val,
                Some("suffix") => suffix = val,
                _ => {}
            }
        }
    }
    (prefix, suffix)
}

fn build_key_filter(
    prefix: Option<&String>,
    suffix: Option<&String>,
) -> Option<NotificationConfigurationFilter> {
    let mut filter_rules = Vec::new();
    if let Some(p) = prefix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::PREFIX.to_owned())),
            value: Some(p.clone()),
        });
    }
    if let Some(s) = suffix {
        filter_rules.push(FilterRule {
            name: Some(FilterRuleName::from(FilterRuleName::SUFFIX.to_owned())),
            value: Some(s.clone()),
        });
    }
    if filter_rules.is_empty() {
        None
    } else {
        Some(NotificationConfigurationFilter {
            key: Some(S3KeyFilter {
                filter_rules: Some(filter_rules),
            }),
        })
    }
}

fn invalid_destination(message: &str) -> s3s::S3Error {
    s3s::S3Error::with_message(s3s::S3ErrorCode::InvalidArgument, message.to_owned())
}

fn corrupt_stored_destination() -> s3s::S3Error {
    s3s::S3Error::with_message(
        s3s::S3ErrorCode::InternalError,
        "Stored bucket notification destination is invalid",
    )
}

/// Canonical (`arn:gamja:function:`) form of a function notification target accepted in either
/// partition by `parse_arn`; malformed, non-function, or ESM ARNs fail closed.
fn canonical_function_target(raw: &str) -> Option<String> {
    let parsed = parse_arn(raw).ok()?;
    (parsed.canonical_service() == "function" && parsed.resource.starts_with("function:"))
        .then(|| parsed.to_gamja_arn())
}

/// AWS wire (`arn:aws:lambda:`) rendering of a stored function target in either partition.
fn wire_function_target(stored: &str) -> S3Result<String> {
    let canonical = canonical_function_target(stored).ok_or_else(corrupt_stored_destination)?;
    parse_arn(&canonical)
        .map(|arn| arn.to_aws_arn())
        .map_err(|_| corrupt_stored_destination())
}

/// Parse a notification configuration, canonicalizing every destination ARN to `arn:gamja:`.
pub(super) fn from_s3s_input(
    cfg: &NotificationConfiguration,
) -> S3Result<BucketNotificationConfig> {
    let mut rules = Vec::new();
    if let Some(ref list) = cfg.queue_configurations {
        for q in list {
            let (prefix, suffix) = extract_key_filter(q.filter.as_ref());
            let events = q
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "QueueConfiguration requires at least one Event",
                ));
            }
            rules.push(BucketNotificationRule {
                id: q.id.clone(),
                queue_arn: canonical_queue_arn(&q.queue_arn)
                    .map_err(|e| invalid_destination(&e.message))?,
                events,
                prefix,
                suffix,
            });
        }
    }
    let mut fn_rules = Vec::new();
    if let Some(ref list) = cfg.lambda_function_configurations {
        for f in list {
            let (prefix, suffix) = extract_key_filter(f.filter.as_ref());
            let events = f
                .events
                .iter()
                .map(|e| e.as_ref().to_owned())
                .collect::<Vec<_>>();
            if events.is_empty() {
                return Err(s3s::S3Error::with_message(
                    s3s::S3ErrorCode::InvalidArgument,
                    "LambdaFunctionConfiguration requires at least one Event",
                ));
            }
            fn_rules.push(FunctionNotificationRule {
                id: f.id.clone(),
                function_arn: canonical_function_target(&f.lambda_function_arn).ok_or_else(
                    || {
                        invalid_destination(
                            "Unable to validate the following destination configurations",
                        )
                    },
                )?,
                events,
                prefix,
                suffix,
                bucket_generation: None,
            });
        }
    }
    Ok(BucketNotificationConfig {
        queue_configurations: rules,
        function_configurations: fn_rules,
    })
}

/// Render a stored notification configuration with AWS wire (`arn:aws:`) destination ARNs.
pub(super) fn to_s3s_output(
    cfg: &BucketNotificationConfig,
) -> S3Result<GetBucketNotificationConfigurationOutput> {
    let queue_configurations = if cfg.queue_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.queue_configurations
                .iter()
                .map(|r| {
                    Ok(QueueConfiguration {
                        events: r.events.iter().cloned().map(Event::from).collect(),
                        filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                        id: r.id.clone(),
                        queue_arn: wire_queue_arn(&r.queue_arn)
                            .map_err(|_| corrupt_stored_destination())?,
                    })
                })
                .collect::<S3Result<Vec<_>>>()?,
        )
    };
    let lambda_function_configurations = if cfg.function_configurations.is_empty() {
        None
    } else {
        Some(
            cfg.function_configurations
                .iter()
                .map(|r| {
                    Ok(LambdaFunctionConfiguration {
                        events: r.events.iter().cloned().map(Event::from).collect(),
                        filter: build_key_filter(r.prefix.as_ref(), r.suffix.as_ref()),
                        id: r.id.clone(),
                        lambda_function_arn: wire_function_target(&r.function_arn)?,
                    })
                })
                .collect::<S3Result<Vec<_>>>()?,
        )
    };
    Ok(GetBucketNotificationConfigurationOutput {
        queue_configurations,
        lambda_function_configurations,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification::{build_s3_event_record_json, function_rule_matches, rule_matches};

    #[test]
    fn event_matching_and_records_json_format() {
        let rule = BucketNotificationRule {
            id: Some("uploads-to-sqs".into()),
            queue_arn: "arn:aws:sqs:us-east-1:root:s3-events".into(),
            events: vec!["s3:ObjectCreated:*".into()],
            prefix: Some("logs/".into()),
            suffix: Some(".json".into()),
        };
        assert!(rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.json"));
        assert!(!rule_matches(
            &rule,
            "s3:ObjectRemoved:Delete",
            "logs/a.json"
        ));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "other/a.json"));
        assert!(!rule_matches(&rule, "s3:ObjectCreated:Put", "logs/a.txt"));

        let payload = build_s3_event_record_json(
            "us-east-1",
            "my-bucket",
            "logs/a.json",
            "s3:ObjectCreated:Put",
            "uploads-to-sqs",
            Some(42),
            Some("abc123"),
        );
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let rec = &parsed["Records"][0];
        assert_eq!(rec["eventSource"], "aws:s3");
        assert_eq!(rec["eventName"], "ObjectCreated:Put");
        assert_eq!(rec["s3"]["bucket"]["name"], "my-bucket");
        assert_eq!(rec["s3"]["object"]["size"], 42);
        assert_eq!(rec["s3"]["object"]["eTag"], "abc123");
    }

    #[test]
    fn s3s_dto_roundtrip_and_event_emission() {
        let cfg = BucketNotificationConfig {
            queue_configurations: vec![BucketNotificationRule {
                id: Some("rule-1".into()),
                queue_arn: "arn:aws:sqs:us-east-1:root:events".into(),
                events: vec!["s3:ObjectCreated:*".into()],
                prefix: Some("in/".into()),
                suffix: Some(".csv".into()),
            }],
            function_configurations: vec![FunctionNotificationRule {
                id: Some("fn-rule-1".into()),
                function_arn: "arn:aws:lambda:us-east-1:team-a:function:resize".into(),
                events: vec!["s3:ObjectCreated:Put".into(), "s3:ObjectRemoved:*".into()],
                prefix: Some("uploads/".into()),
                suffix: Some(".jpg".into()),
                bucket_generation: None,
            }],
        };
        // `cfg` is a record stored before #634 (AWS spellings): the wire output stays AWS and the
        // round trip stores canonical `arn:gamja:` destinations.
        let out = to_s3s_output(&cfg).unwrap();
        let back = from_s3s_input(&NotificationConfiguration {
            queue_configurations: out.queue_configurations,
            lambda_function_configurations: out.lambda_function_configurations,
            ..Default::default()
        })
        .unwrap();
        let mut canonical = cfg.clone();
        canonical.queue_configurations[0].queue_arn = "arn:gamja:sqs:us-east-1:root:events".into();
        canonical.function_configurations[0].function_arn =
            "arn:gamja:function:us-east-1:team-a:function:resize".into();
        assert_eq!(back, canonical);

        let fn_rule = &cfg.function_configurations[0];
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.jpg"
        ));
        assert!(function_rule_matches(
            fn_rule,
            "s3:ObjectRemoved:Delete",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Copy",
            "uploads/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "other/cat.jpg"
        ));
        assert!(!function_rule_matches(
            fn_rule,
            "s3:ObjectCreated:Put",
            "uploads/cat.png"
        ));
    }
}

#[cfg(test)]
#[path = "wire_arn_tests.rs"]
mod arn_tests;
