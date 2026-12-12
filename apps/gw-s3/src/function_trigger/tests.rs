use super::*;
use contracts::test_support::MemTable;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn test_authority() -> Arc<Authority> {
    let client = contracts::table::PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    Authority::new(
        client,
        auth::Config::new("https://auth.example.test").unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn unreachable_endpoint_fails_closed_on_validation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let auth = test_authority().await;
    let dispatcher =
        HttpFunctionEventDispatcher::new(&format!("http://{addr}"), auth, None).unwrap();

    assert!(
        dispatcher
            .validate_s3_trigger(
                "arn:aws:lambda:us-east-1:root:function:fn1",
                "arn:aws:s3:::bucket1",
                "root",
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dry_run_validation_succeeds_on_204_and_sends_signed_headers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        raw
    });

    let auth = test_authority().await;
    let dispatcher =
        HttpFunctionEventDispatcher::new(&format!("http://{addr}"), auth, None).unwrap();
    dispatcher
        .validate_s3_trigger(
            "arn:gamja:function:us-east-1:root:function:fn1",
            "arn:gamja:s3:::bucket1",
            "root",
        )
        .await
        .unwrap();

    let captured = server.await.unwrap();
    let lower = captured.to_ascii_lowercase();
    assert!(lower.contains("x-amz-invocation-type: dryrun"));
    assert!(lower.contains("/2015-03-31/functions/"));
}
