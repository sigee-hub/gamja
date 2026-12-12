//! gw-function over cluster HTTP/2 mTLS: the shared listener contract, and the async-invocation
//! SQS destination hop dialed through `ClusterHttpClient` as `PeerRole::GatewayFunction` against
//! the gw-sqs allowlist.

use crate::support::{
    ALLOWED_DEST_ARN, EVENT_INVOKE_FUNCTIONS, FUNCTIONS, Fixture, ROLE, assert_status,
};
use gateway_kit::http::PeerRole;
use gateway_kit::http::test_support::{SignedCall, assert_cluster_api_contract, signed_h2_request};
use http::{Method, StatusCode};
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let fixture = Fixture::start_clustered().await;
    let pki = fixture.cluster.clone().unwrap();
    let (ak, sk) = fixture.credentials();
    let addr = fixture.addr();
    let call = SignedCall {
        method: Method::GET,
        path: FUNCTIONS,
        service: "lambda",
        region: "us-east-1",
        headers: &[],
        body: b"",
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayTable,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| resp.status() == StatusCode::OK,
    )
    .await;
}

#[tokio::test]
async fn denied_request_preserves_edge_id_at_detached_authorizer() {
    use gateway_kit::http::test_support::{
        assert_authorizer_request_id, attach_edge_request_id, h2_send,
    };

    let fixture = Fixture::start_clustered().await;
    let pki = fixture.cluster.as_ref().unwrap();
    let key = fixture
        .create_scoped_key(
            "request-id-denied",
            json!({
                "Version":"2012-10-17",
                "Statement":[{"Effect":"Deny","Action":"lambda:ListFunctions","Resource":"*"}]
            }),
        )
        .await;
    let addr = fixture.addr();
    let call = SignedCall {
        method: Method::GET,
        path: FUNCTIONS,
        service: "lambda",
        region: "us-east-1",
        headers: &[],
        body: b"",
    };
    let mut request = signed_h2_request(
        addr.port(),
        &key.access_key,
        key.secret_access_key.expose_secret(),
        &call,
    );
    let id = attach_edge_request_id(&mut request);
    let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
    let response = h2_send(&pki.slot(PeerRole::Edge, "request-id-edge"), addr, request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{response:?}");
    assert_eq!(response.headers()["x-amzn-requestid"], id.as_str());
    assert_eq!(
        response.headers()["x-amzn-errortype"],
        "AccessDeniedException"
    );
    let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["RequestId"], id);
    assert_authorizer_request_id(&capture, &id, "lambda:ListFunctions", None);
}

#[tokio::test]
async fn async_destination_reaches_gw_sqs_over_cluster_mtls_as_gateway_function() {
    let fixture = Fixture::start_clustered().await;
    assert_status(
        &fixture
            .create(
                "async-mtls",
                ROLE,
                5,
                &[("index.js", "exports.handler = async (e) => ({ ok: e.n });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-mtls/event-invoke-config");
    let put = fixture
        .request(
            Method::PUT,
            &cfg_path,
            Some(json!({
                "MaximumRetryAttempts": 0,
                "DestinationConfig": { "OnSuccess": { "Destination": ALLOWED_DEST_ARN } }
            })),
            &[],
        )
        .await;
    assert_status(&put, StatusCode::OK);
    let invoke = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/async-mtls/invocations"),
            Some(json!({"n": 7})),
            &[("x-amz-invocation-type", "Event")],
        )
        .await;
    assert_status(&invoke, StatusCode::ACCEPTED);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while fixture.sqs_deliveries.lock().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "no SQS delivery");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        fixture.sqs_deliveries.lock()[0].0,
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    let roles = fixture.sqs_peer_roles.lock().clone();
    assert!(!roles.is_empty());
    assert!(
        roles.iter().all(|r| *r == PeerRole::GatewayFunction),
        "{roles:?}"
    );
}

#[tokio::test]
async fn s3_event_route_requires_agent_peer_and_verified_owner() {
    use contracts::s3_events::{FUNCTION_S3_EVENT_INVOKE_PATH, FunctionS3EventInvocation};
    use gateway_kit::http::test_support::h2_send;

    let fixture = Fixture::start_clustered().await;
    let pki = fixture.cluster.as_ref().unwrap();
    let addr = fixture.addr();
    let send = |role, path: &str, source_account: Option<&str>| {
        let client = pki.slot(role, "s3-event-test");
        let request = http::Request::post(format!("https://localhost:{}{path}", addr.port()))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                serde_json::to_vec(&FunctionS3EventInvocation {
                    function_arn: "arn:aws:lambda:us-east-1:root:function:s3-peer-target".into(),
                    bucket: "allowed-bucket".into(),
                    source_account: source_account.map(str::to_owned),
                    payload_json: "{}".into(),
                })
                .unwrap(),
            )))
            .unwrap();
        async move { h2_send(&client, addr, request).await }
    };
    assert_eq!(
        send(
            PeerRole::GatewayS3,
            FUNCTION_S3_EVENT_INVOKE_PATH,
            Some("root")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
    );
    assert_eq!(
        send(
            PeerRole::Agent,
            "/2015-03-31/functions/s3-peer-target/invocations",
            Some("root")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
    );
    let missing_owner = send(PeerRole::Agent, FUNCTION_S3_EVENT_INVOKE_PATH, None).await;
    assert_eq!(missing_owner.status(), StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(missing_owner.body()).contains("OwnerUnverified"));

    assert_status(
        &fixture
            .create(
                "s3-peer-target",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => true;")],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(
        &fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/s3-peer-target/policy"),
                Some(json!({
                    "StatementId": "allow-s3-peer",
                    "Action": "lambda:InvokeFunction",
                    "Principal": "s3.amazonaws.com",
                    "SourceArn": "arn:aws:s3:::allowed-bucket",
                    "SourceAccount": "root"
                })),
                &[],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_eq!(
        send(
            PeerRole::Agent,
            FUNCTION_S3_EVENT_INVOKE_PATH,
            Some("different-account")
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
    );
    assert_eq!(
        send(PeerRole::Agent, FUNCTION_S3_EVENT_INVOKE_PATH, Some("root"))
            .await
            .status(),
        StatusCode::ACCEPTED,
    );
}

#[tokio::test]
async fn verified_agent_s3_events_require_authority_and_never_write_sessions() {
    use contracts::table::{PlatformTableClient, platform_specs::auth_sessions_spec};
    use gamja_agent::runtime::s3_events::{
        FunctionEventInvoker, FunctionInvocation, HttpFunctionEventInvoker,
    };
    use gamja_gw_function::{
        FunctionGatewayConfig,
        gateway::{FunctionGatewayApp, serve_http},
    };
    use gateway_kit::sigv4::GatewaySigV4Authorizer;
    use std::net::Ipv4Addr;

    let mut fixture = Fixture::start_clustered().await;
    fixture
        .take_workers()
        .unwrap()
        .shutdown(Duration::from_secs(2))
        .await;
    let pki = fixture.cluster.as_ref().unwrap();
    let name = "s3-authority-test";
    assert_status(
        &fixture
            .create(
                name,
                ROLE,
                3,
                &[("index.js", "exports.handler = () => true;")],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(
        &fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/{name}/policy"),
                Some(json!({
                    "StatementId": "allow-s3-bucket",
                    "Action": "lambda:InvokeFunction",
                    "Principal": "s3.amazonaws.com",
                    "SourceArn": "arn:aws:s3:::allowed-bucket",
                    "SourceAccount": "root"
                })),
                &[],
            )
            .await,
        StatusCode::CREATED,
    );
    let sessions = PlatformTableClient::from_unified(fixture.table().clone())
        .resolve_readonly(&auth_sessions_spec().name)
        .unwrap()
        .unwrap();
    let session_writes = || fixture.table().row_write_count(sessions);
    let before = session_writes();
    assert!(before > 0, "fixture login must register a session write");

    let no_authority_app = FunctionGatewayApp::new(
        fixture.service.clone(),
        GatewaySigV4Authorizer::new("us-east-1", &["lambda"], 300, None),
        &FunctionGatewayConfig::default(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let no_authority_addr = listener.local_addr().unwrap();
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(serve_http(
        listener,
        Some(pki.slot(PeerRole::GatewayFunction, "no-authority")),
        no_authority_app,
        4,
        Duration::from_secs(5),
        Duration::from_secs(5),
        stopping,
    ));

    let invoke = |addr: std::net::SocketAddr| {
        let invoker = HttpFunctionEventInvoker::new(
            &format!("https://localhost:{}", addr.port()),
            Some(pki.slot(PeerRole::Agent, "s3-event-agent")),
        )
        .unwrap();
        invoker.attach_tokio_handle(tokio::runtime::Handle::current());
        tokio::task::spawn_blocking(move || {
            invoker.invoke(FunctionInvocation {
                function_arn: format!("arn:aws:lambda:us-east-1:root:function:{name}"),
                bucket: "allowed-bucket".into(),
                source_account: Some("root".into()),
                payload_json: r#"{"Records":[]}"#.into(),
            })
        })
    };

    let denied = invoke(no_authority_addr).await.unwrap().unwrap_err();
    assert!(denied.to_string().contains("HTTP 403"), "{denied}");
    assert!(fixture.async_queue.poll(1, 0, 30).await.unwrap().is_empty());
    assert_eq!(session_writes(), before);
    stop.send_replace(true);
    task.await.unwrap().unwrap();

    invoke(fixture.addr()).await.unwrap().unwrap();
    let deliveries = fixture.async_queue.poll(2, 0, 30).await.unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(session_writes(), before);
}
