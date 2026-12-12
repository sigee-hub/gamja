//! Live multi-pod (`K >= 4`) RESP session regressions: ordered mixed pipelines,
//! output-bounded large replies, cross-tenant SCAN isolation, version-aware subscribed
//! mode, subscriber release and write deadlines, partial unsubscribe under concurrent
//! delivery, and strict pre-auth buffer accounting.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{
    LiveKvStoreStack, PresignTokenParams, generate_kvstore_auth_token, mint_akia_key_in_ns,
};
use gamja_gw_kvstore::{KvGatewayNode, PREAUTH_MIN_CONN_CHARGE};
use kvstore::RespValue;
use pki::now_secs;
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

async fn tenant_token(stack: &LiveKvStoreStack, ns: &str, pod: &KvGatewayNode) -> String {
    let policy = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"kvstore:Connect","Resource":"arn:gamja:kvstore:us-east-1:{ns}:user:default/*"}}]}}"#
    );
    let (ak, sk) =
        mint_akia_key_in_ns(&stack.id_authority, ns, &format!("{ns}-user"), &policy).await;
    stack.sync_all_pods_authz();
    let host = format!("127.0.0.1:{}", pod.resp_addr().port());
    generate_kvstore_auth_token(&PresignTokenParams {
        host_port: &host,
        region: "us-east-1",
        service: "kvstore",
        user: "u",
        access_key: &ak,
        secret_key: &sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 900,
    })
}

async fn wait_until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn is_error(v: &RespValue) -> bool {
    matches!(v, RespValue::SimpleError(_) | RespValue::BulkError(_))
}

#[tokio::test]
async fn e2e_ordered_mixed_pipeline_large_replies_and_cross_tenant_scan() {
    let stack = LiveKvStoreStack::start().await;
    let tok_a = tenant_token(&stack, "tenant-scan-a", &stack.pod_a).await;
    let tok_b = tenant_token(&stack, "tenant-scan-b", &stack.pod_a).await;
    let mut a = stack.connect_pod_a_tls().await;
    let mut b = stack.connect_pod_a_tls().await;
    assert_eq!(a.cmd(&["AUTH", "u", &tok_a]).await, RespValue::ok());
    assert_eq!(b.cmd(&["AUTH", "u", &tok_b]).await, RespValue::ok());

    // 1. Invalid command frames reply in their pipeline position.
    a.write_raw(
        b"*1\r\n$4\r\nPING\r\n*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n:7\r\n\
          *2\r\n$3\r\nGET\r\n$1\r\nk\r\n*0\r\n*1\r\n$4\r\nPING\r\n",
    )
    .await;
    let replies: Vec<RespValue> = {
        let mut out = Vec::new();
        for _ in 0..6 {
            out.push(a.read_frame().await.unwrap());
        }
        out
    };
    assert_eq!(replies[0], RespValue::pong());
    assert_eq!(replies[1], RespValue::ok());
    assert!(is_error(&replies[2]), "{:?}", replies[2]);
    assert_eq!(replies[3], RespValue::bulk("v"));
    assert!(is_error(&replies[4]), "{:?}", replies[4]);
    assert_eq!(replies[5], RespValue::pong());

    // 2. Large valid replies (far above the 256 KiB output mark) stream back in order.
    let values: Vec<String> = (0..4)
        .map(|i| char::from(b'a' + i).to_string().repeat(300 * 1024))
        .collect();
    for (i, v) in values.iter().enumerate() {
        assert_eq!(
            a.cmd(&["SET", &format!("big:{i}"), v]).await,
            RespValue::ok()
        );
    }
    let keys: Vec<String> = (0..24).map(|i| format!("big:{}", i % 4)).collect();
    let mut pipeline: Vec<Vec<&str>> = keys.iter().map(|k| vec!["GET", k.as_str()]).collect();
    pipeline.push(vec!["PING", "tail"]);
    a.write_pipeline(&pipeline).await;
    for i in 0..24 {
        assert_eq!(
            a.read_frame().await.unwrap(),
            RespValue::bulk(values[i % 4].clone()),
            "reply {i} out of order"
        );
    }
    assert_eq!(a.read_frame().await.unwrap(), RespValue::bulk("tail"));

    // 3. Cross-tenant SCAN over the live K >= 4 keyspace: same key names, disjoint views.
    let mut expected_a = BTreeSet::new();
    let mut expected_b = BTreeSet::new();
    for i in 0..40 {
        for (client, own, expected) in [
            (&mut a, "only-a", &mut expected_a),
            (&mut b, "only-b", &mut expected_b),
        ] {
            let shared = format!("shared:{i}");
            let unique = format!("{own}:{i}");
            assert_eq!(client.cmd(&["SET", &shared, own]).await, RespValue::ok());
            assert_eq!(client.cmd(&["SET", &unique, "1"]).await, RespValue::ok());
            expected.insert(shared);
            expected.insert(unique);
        }
    }
    expected_a.extend((0..4).map(|i| format!("big:{i}")));
    expected_a.insert("k".to_owned());
    for (client, expected) in [(&mut a, &expected_a), (&mut b, &expected_b)] {
        let mut seen = BTreeSet::new();
        let mut cursor = "0".to_owned();
        for _ in 0..1_000 {
            let RespValue::Array(parts) = client.cmd(&["SCAN", &cursor, "COUNT", "7"]).await else {
                panic!("SCAN must return an array");
            };
            let [RespValue::BulkString(next), RespValue::Array(keys)] = parts.as_slice() else {
                panic!("unexpected SCAN shape {parts:?}");
            };
            for key in keys {
                let RespValue::BulkString(k) = key else {
                    panic!("non-bulk key {key:?}");
                };
                seen.insert(String::from_utf8(k.to_vec()).unwrap());
            }
            cursor = String::from_utf8(next.to_vec()).unwrap();
            if cursor == "0" {
                break;
            }
        }
        assert_eq!(cursor, "0", "SCAN must terminate");
        assert_eq!(&seen, expected, "SCAN must see exactly its own tenant keys");
    }
    assert_eq!(b.cmd(&["GET", "shared:3"]).await, RespValue::bulk("only-b"));
    assert_eq!(b.cmd(&["GET", "k"]).await, RespValue::Null);
    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_version_aware_subscribed_mode_release_and_stalled_write_deadline() {
    let stack = LiveKvStoreStack::start_with(|cfg| cfg.idle_timeout_seconds = 1).await;
    let tok = tenant_token(&stack, "tenant-subs", &stack.pod_a).await;
    let broker = Arc::clone(stack.pod_a.pubsub());
    let mut r2 = stack.connect_pod_a_tls().await;
    let mut r3 = stack.connect_pod_a_tls().await;
    let mut publisher = stack.connect_pod_a_tls().await;
    for c in [&mut r2, &mut r3, &mut publisher] {
        assert_eq!(c.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
    }

    // RESP2 subscribed context: restricted command set, `["pong", arg]` PING shape.
    let ack = r2.cmd(&["SUBSCRIBE", "news"]).await;
    assert_eq!(
        ack,
        RespValue::Array(vec![
            RespValue::bulk("subscribe"),
            RespValue::bulk("news"),
            RespValue::integer(1)
        ])
    );
    assert_eq!(broker.subscriber_count().await, 1);
    assert_eq!(
        r2.cmd(&["PING"]).await,
        RespValue::Array(vec![RespValue::bulk("pong"), RespValue::bulk("")])
    );
    assert_eq!(
        r2.cmd(&["PING", "hi"]).await,
        RespValue::Array(vec![RespValue::bulk("pong"), RespValue::bulk("hi")])
    );
    assert!(is_error(&r2.cmd(&["GET", "x"]).await));

    // Last unsubscribe releases the broker registration; normal mode resumes.
    let unack = r2.cmd(&["UNSUBSCRIBE"]).await;
    assert_eq!(
        unack,
        RespValue::Array(vec![
            RespValue::bulk("unsubscribe"),
            RespValue::bulk("news"),
            RespValue::integer(0)
        ])
    );
    assert_eq!(
        broker.subscriber_count().await,
        0,
        "idle handle must be released"
    );
    assert_eq!(r2.cmd(&["PING"]).await, RespValue::pong());

    // RESP3: ordinary commands interleave with pushes while subscribed.
    assert!(matches!(r3.cmd(&["HELLO", "3"]).await, RespValue::Map(_)));
    assert!(matches!(
        r3.cmd(&["SUBSCRIBE", "news"]).await,
        RespValue::Push(_)
    ));
    assert_eq!(
        publisher.cmd(&["PUBLISH", "news", "m1"]).await,
        RespValue::integer(1)
    );
    r3.write_pipeline(&[vec!["SET", "a", "1"], vec!["GET", "a"], vec!["PING"]])
        .await;
    let (mut pushes, mut replies) = (Vec::new(), Vec::new());
    while replies.len() < 3 {
        match r3.read_frame().await.unwrap() {
            RespValue::Push(p) => pushes.push(p),
            other => replies.push(other),
        }
    }
    assert_eq!(
        replies,
        vec![RespValue::ok(), RespValue::bulk("1"), RespValue::pong()]
    );
    if pushes.is_empty() {
        let RespValue::Push(p) = r3.read_frame().await.unwrap() else {
            panic!("expected message push");
        };
        pushes.push(p);
    }
    assert_eq!(pushes[0][2], RespValue::bulk("m1"));

    // Stalled subscribed reader: the write deadline still closes the session.
    let big = "z".repeat(256 * 1024);
    assert_eq!(r3.cmd(&["SET", "big", &big]).await, RespValue::ok());
    let flood: Vec<Vec<&str>> = (0..128).map(|_| vec!["GET", "big"]).collect();
    r3.write_pipeline(&flood).await;
    wait_until("stalled subscriber closed by write deadline", async || {
        broker.subscriber_count().await == 0
    })
    .await;
    drop(r3);
    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_preauth_budget_accounts_live_buffers_until_auth() {
    let budget_bytes = 3 * PREAUTH_MIN_CONN_CHARGE;
    let stack = LiveKvStoreStack::start_with(|cfg| {
        cfg.preauth_memory_budget_bytes = budget_bytes;
        cfg.handshake_timeout_seconds = 3;
    })
    .await;
    let tok = tenant_token(&stack, "tenant-preauth", &stack.pod_a).await;
    let budget = Arc::clone(stack.pod_a.preauth_budget());
    assert_eq!(budget.used(), 0);

    let mut c1 = stack.connect_pod_a_tls().await;
    let mut c2 = stack.connect_pod_a_tls().await;
    let mut c3 = stack.connect_pod_a_tls().await;
    for c in [&mut c1, &mut c2, &mut c3] {
        assert_eq!(c.cmd(&["PING"]).await, RespValue::pong());
    }
    assert_eq!(
        budget.used(),
        budget_bytes,
        "every live pre-auth buffer is charged"
    );

    // A fourth unauthenticated session cannot obtain buffers and is refused.
    let mut c4 = stack.connect_pod_a_tls().await;
    let refused = c4.read_frame().await.unwrap();
    assert!(is_error(&refused), "{refused:?}");
    assert!(c4.wait_eof(Duration::from_secs(2)).await);

    // A partial frame that needs a larger request buffer must be charged before growth.
    let mut partial = b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$15000\r\n".to_vec();
    partial.extend(std::iter::repeat_n(b'a', 6_000));
    c3.write_raw(&partial).await;
    let denied = c3.read_frame().await.unwrap();
    assert!(is_error(&denied), "{denied:?}");
    assert!(c3.wait_eof(Duration::from_secs(2)).await);
    wait_until("closed session released", async || {
        budget.used() == 2 * PREAUTH_MIN_CONN_CHARGE
    })
    .await;
    assert!(budget.used() <= budget.limit());

    // Authentication releases the whole pre-auth charge.
    assert_eq!(c1.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
    assert_eq!(budget.used(), PREAUTH_MIN_CONN_CHARGE);
    assert_eq!(c1.cmd(&["SET", "after-auth", "1"]).await, RespValue::ok());

    // The auth deadline is absolute: activity does not extend an unauthenticated session.
    let mut closed = false;
    for _ in 0..40 {
        c2.write_cmd(&["PING"]).await;
        if c2
            .read_frame_timeout(Duration::from_millis(200))
            .await
            .is_none()
        {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(closed, "pre-auth session must close at the auth deadline");
    wait_until("all pre-auth charges released", async || budget.used() == 0).await;
    assert_eq!(c1.cmd(&["GET", "after-auth"]).await, RespValue::bulk("1"));
    stack.shutdown().await;
}

#[tokio::test]
async fn e2e_partial_unsubscribe_during_concurrent_delivery_is_ordered_and_bounded() {
    let stack = LiveKvStoreStack::start().await;
    let tok = tenant_token(&stack, "tenant-unsub", &stack.pod_a).await;
    let broker = Arc::clone(stack.pod_a.pubsub());
    let mut sub = stack.connect_pod_a_tls().await;
    let mut publisher = stack.connect_pod_a_tls().await;
    for c in [&mut sub, &mut publisher] {
        assert_eq!(c.cmd(&["AUTH", "u", &tok]).await, RespValue::ok());
    }
    assert!(matches!(sub.cmd(&["HELLO", "3"]).await, RespValue::Map(_)));
    sub.write_cmd(&["SUBSCRIBE", "alpha", "beta"]).await;
    for _ in 0..2 {
        assert!(matches!(sub.read_frame().await, Some(RespValue::Push(_))));
    }

    // Flood both channels from another connection for the whole test.
    let stop = Arc::new(AtomicBool::new(false));
    let flood = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            let mut i = 0u64;
            while !stop.load(Ordering::SeqCst) {
                let batch: Vec<(String, String)> = (0..8)
                    .flat_map(|_| {
                        i += 1;
                        [("alpha", i), ("beta", i)].map(|(c, n)| (c.to_owned(), n.to_string()))
                    })
                    .collect();
                let cmds: Vec<Vec<&str>> = batch
                    .iter()
                    .map(|(c, n)| vec!["PUBLISH", c.as_str(), n.as_str()])
                    .collect();
                publisher.write_pipeline(&cmds).await;
                for _ in 0..cmds.len() {
                    assert!(matches!(
                        publisher.read_frame().await,
                        Some(RespValue::Integer(_))
                    ));
                }
                tokio::task::yield_now().await;
            }
            publisher
        })
    };

    let channel_of = |frame: &RespValue| -> (String, String) {
        let RespValue::Push(items) = frame else {
            panic!("unexpected frame {frame:?}");
        };
        let text = |v: &RespValue| match v {
            RespValue::BulkString(b) => String::from_utf8_lossy(b).into_owned(),
            RespValue::Integer(n) => n.to_string(),
            other => panic!("unexpected item {other:?}"),
        };
        (text(&items[0]), text(&items[1]))
    };
    let mut alpha_before = 0;
    while alpha_before < 32 {
        let frame = sub.read_frame().await.unwrap();
        if channel_of(&frame) == ("message".to_owned(), "alpha".to_owned()) {
            alpha_before += 1;
        }
    }

    // The ack must arrive promptly behind the already-queued messages, while the flood
    // continues, and nothing for `alpha` may follow it.
    sub.write_cmd(&["UNSUBSCRIBE", "alpha"]).await;
    let ack = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = sub.read_frame().await.expect("connection closed");
            if channel_of(&frame).0 == "unsubscribe" {
                return frame;
            }
        }
    })
    .await
    .expect("unsubscribe ack starved by concurrent delivery");
    assert_eq!(
        ack,
        RespValue::Push(vec![
            RespValue::bulk("unsubscribe"),
            RespValue::bulk("alpha"),
            RespValue::integer(1)
        ])
    );
    let mut beta_after = 0;
    while beta_after < 64 {
        let frame = sub.read_frame().await.expect("connection closed");
        assert_eq!(
            channel_of(&frame),
            ("message".to_owned(), "beta".to_owned()),
            "no alpha delivery may follow its unsubscribe ack"
        );
        beta_after += 1;
    }

    stop.store(true, Ordering::SeqCst);
    let mut publisher = flood.await.unwrap();
    assert_eq!(
        publisher.cmd(&["PUBLISH", "alpha", "late"]).await,
        RespValue::integer(0)
    );
    sub.write_cmd(&["PING"]).await;
    loop {
        match sub.read_frame().await.expect("connection closed") {
            RespValue::Push(_) => {}
            other => {
                assert_eq!(other, RespValue::pong());
                break;
            }
        }
    }
    assert_eq!(broker.subscriber_count().await, 1);
    assert_eq!(broker.counters().slow_consumer_evictions, 0);
    drop(sub);
    stack.shutdown().await;
}

#[tokio::test]
async fn pipeline_collection_respects_buffered_and_same_chunk_replies() {
    use kvstore::{RespVersion, encoded_len};
    let stack = LiveKvStoreStack::start().await;
    let token = tenant_token(&stack, "tenant-budget", &stack.pod_a).await;
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        let mut client = stack.connect_pod_a_tls().await;
        assert_eq!(client.cmd(&["AUTH", "u", &token]).await, RespValue::ok());
        if version == RespVersion::Resp3 {
            assert!(matches!(
                client.cmd(&["HELLO", "3"]).await,
                RespValue::Map(_)
            ));
        }
        assert_eq!(client.cmd(&["SET", "prior", "lead"]).await, RespValue::ok());
        // PING is already buffered when the GET/MGET/GET chunk starts.
        // Size the six-digit bulk payload against the default output mark.
        let prefix = [RespValue::pong(), RespValue::bulk("lead")];
        let collection =
            |len| RespValue::Array(vec![RespValue::bulk("x".repeat(len)), RespValue::Null]);
        let overhead = prefix
            .iter()
            .map(|v| encoded_len(v, version))
            .sum::<usize>()
            + encoded_len(&collection(100_000), version)
            - 100_000;
        for extra in [0, 1] {
            let size = 256 * 1024 - overhead + extra;
            assert_eq!(
                client.cmd(&["SET", "payload", &"x".repeat(size)]).await,
                RespValue::ok()
            );
            client
                .write_pipeline(&[
                    vec!["PING"],
                    vec!["GET", "prior"],
                    vec!["MGET", "payload", "absent"],
                    vec!["GET", "prior"],
                ])
                .await;
            for reply in &prefix {
                assert_eq!(client.read_frame().await.as_ref(), Some(reply));
            }
            let expected = if extra == 0 {
                collection(size)
            } else {
                RespValue::error("ERR collection exceeds response frame limit")
            };
            assert!(
                client.read_frame().await == Some(expected),
                "unexpected collection for {version:?}, extra={extra}"
            );
            assert_eq!(client.read_frame().await, Some(RespValue::bulk("lead")));
            assert_eq!(client.cmd(&["PING", "done"]).await, RespValue::bulk("done"));
        }
    }
}
