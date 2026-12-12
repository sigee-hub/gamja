//! #634: notification destinations accept both partitions, store canonically, and render AWS wire.

use super::*;

fn queue_rule(queue_arn: &str) -> QueueConfiguration {
    QueueConfiguration {
        events: vec![Event::from("s3:ObjectCreated:*".to_owned())],
        filter: None,
        id: None,
        queue_arn: queue_arn.to_owned(),
    }
}

fn function_rule(function_arn: &str) -> LambdaFunctionConfiguration {
    LambdaFunctionConfiguration {
        events: vec![Event::from("s3:ObjectCreated:*".to_owned())],
        filter: None,
        id: None,
        lambda_function_arn: function_arn.to_owned(),
    }
}

fn parse(
    queues: Vec<QueueConfiguration>,
    functions: Vec<LambdaFunctionConfiguration>,
) -> S3Result<BucketNotificationConfig> {
    from_s3s_input(&NotificationConfiguration {
        queue_configurations: Some(queues),
        lambda_function_configurations: Some(functions),
        ..Default::default()
    })
}

#[test]
fn destinations_in_either_partition_are_stored_canonically_and_rendered_as_aws_wire() {
    for (queue, function) in [
        (
            "arn:aws:sqs:us-east-1:000000000000:events",
            "arn:aws:lambda:us-east-1:000000000000:function:resize:prod",
        ),
        (
            "arn:gamja:sqs:us-east-1:root:events",
            "arn:gamja:function:us-east-1:root:function:resize:prod",
        ),
    ] {
        let cfg = parse(vec![queue_rule(queue)], vec![function_rule(function)]).unwrap();
        assert_eq!(
            cfg.queue_configurations[0].queue_arn,
            "arn:gamja:sqs:us-east-1:root:events"
        );
        assert_eq!(
            cfg.function_configurations[0].function_arn,
            "arn:gamja:function:us-east-1:root:function:resize:prod"
        );
        let out = to_s3s_output(&cfg).unwrap();
        assert_eq!(
            out.queue_configurations.unwrap()[0].queue_arn,
            "arn:aws:sqs:us-east-1:000000000000:events"
        );
        assert_eq!(
            out.lambda_function_configurations.unwrap()[0].lambda_function_arn,
            "arn:aws:lambda:us-east-1:000000000000:function:resize:prod"
        );
    }
}

#[test]
fn malformed_wrong_service_and_foreign_partition_destinations_fail_closed() {
    for function in [
        "resize",
        "arn:other:lambda:us-east-1:root:function:resize",
        "arn:aws:sqs:us-east-1:root:resize",
        "arn:aws:lambda:us-east-1:root:event-source-mapping:abc",
        "arn:aws:lambda:us-east-1:root:function:",
        "arn:aws:lambda:us-east-1:BAD NS:function:resize",
    ] {
        assert!(
            parse(vec![], vec![function_rule(function)]).is_err(),
            "{function}"
        );
    }
    for queue in [
        "events",
        "arn:other:sqs:us-east-1:root:events",
        "arn:aws:lambda:us-east-1:root:function:events",
        "arn:aws:sqs:us-east-1:root:",
    ] {
        assert!(parse(vec![queue_rule(queue)], vec![]).is_err(), "{queue}");
    }
    // A corrupt stored destination is never echoed on the wire.
    let mut cfg = parse(
        vec![],
        vec![function_rule(
            "arn:gamja:function:us-east-1:root:function:resize",
        )],
    )
    .unwrap();
    cfg.function_configurations[0].function_arn = "resize".into();
    assert!(to_s3s_output(&cfg).is_err());
}

#[test]
fn outbound_event_json_carries_aws_wire_bucket_arn() {
    let payload = contracts::s3_events::build_s3_event_record_json(
        "us-east-1",
        "my-bucket",
        "logs/a.json",
        "s3:ObjectCreated:Put",
        "cfg",
        Some(1),
        None,
    );
    let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(
        parsed["Records"][0]["s3"]["bucket"]["arn"],
        "arn:aws:s3:::my-bucket"
    );
}
