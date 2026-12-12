//! Deterministic regressions for the hybrid Pub/Sub broker: late-visible cross-pod rows,
//! concurrent multi-pod publishers, bounded clock skew, validate-before-deliver publishes,
//! exact queued-frame byte charges, compact payload ownership, eviction visibility, and
//! stripe-lifecycle-bounded poll queries.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use bytes::Bytes;
use common::{InMemoryTablePort, MockClock, publish_on_test_worker};
use contracts::table::{MAX_ITEM_BYTES, TableId};
use kvstore::pubsub::{
    DisconnectReason, PubSubBroker, PubSubConfig, PubSubRow, PubSubScope, SubscriberHandle,
    queued_frame_charge,
};
use kvstore::resp::{RespValue, RespVersion, encode_to_bytes};

const TABLE_ID: TableId = TableId(9003);
const T0: u64 = 1_700_000_000_000;

fn broker_with(
    pod_id: &str,
    table: &Arc<InMemoryTablePort>,
    clock: &Arc<MockClock>,
    tune: impl FnOnce(&mut PubSubConfig),
) -> Arc<PubSubBroker> {
    let mut cfg = PubSubConfig::new(pod_id, TABLE_ID);
    cfg.poll_interval = Duration::from_millis(10);
    cfg.poll_jitter_bps = 0;
    tune(&mut cfg);
    PubSubBroker::new(cfg, Arc::clone(table) as _, Arc::clone(clock) as _)
}

async fn wait_until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Subscribe; the confirmation is returned only after the stripe baseline completed, so
/// publishing right after it needs no extra waiting.
async fn subscriber(broker: &Arc<PubSubBroker>, channel: &'static [u8]) -> SubscriberHandle {
    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope).await.unwrap();
    broker
        .subscribe(sub.id(), &[Bytes::from_static(channel)])
        .await
        .unwrap();
    sub
}

fn payload_of(frame: &RespValue) -> Bytes {
    match frame {
        RespValue::Push(items) => match items.last() {
            Some(RespValue::BulkString(b)) => b.clone(),
            other => panic!("unexpected payload {other:?}"),
        },
        other => panic!("unexpected frame {other:?}"),
    }
}

async fn collect(sub: &mut SubscriberHandle, n: usize) -> Vec<Bytes> {
    let mut out = Vec::new();
    while out.len() < n {
        let frame = tokio::time::timeout(Duration::from_secs(5), sub.recv())
            .await
            .expect("timed out waiting for cross-pod delivery")
            .expect("subscriber closed");
        out.push(payload_of(&frame));
    }
    out
}

async fn assert_quiet(sub: &mut SubscriberHandle) {
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(sub.try_recv().is_err(), "unexpected duplicate delivery");
}

#[tokio::test]
async fn late_visible_lower_sort_key_row_is_still_delivered() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker_with("pod-b", &table, &clock, |_| {});
    let writer = broker_with("pod-a", &table, &clock, |_| {});
    let mut sub = subscriber(&reader, b"orders").await;
    let scope = PubSubScope::new("tenant-a", "default");

    // Row "late" was stamped first (lower sk) but its write completes after a higher row
    // from another publisher is already visible and consumed.
    clock.advance_ms(100);
    let late = PubSubRow::build(&scope, "orders", b"late", T0 + 50, 7, "pod-c").unwrap();
    publish_on_test_worker(&writer, &scope, b"orders", b"early-visible")
        .await
        .unwrap();
    assert_eq!(
        collect(&mut sub, 1).await,
        vec![Bytes::from_static(b"early-visible")]
    );
    late.put(table.as_ref(), TABLE_ID).unwrap();

    assert_eq!(
        collect(&mut sub, 1).await,
        vec![Bytes::from_static(b"late")]
    );
    assert_quiet(&mut sub).await;
    reader.shutdown().await;
    writer.shutdown().await;
}

#[tokio::test]
async fn concurrent_publishes_from_two_pods_are_delivered_exactly_once() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let reader = broker_with("pod-b", &table, &clock, |_| {});
    let pod_a = broker_with("pod-a", &table, &clock, |_| {});
    let pod_c = broker_with("pod-c", &table, &clock, |_| {});
    let mut sub = subscriber(&reader, b"orders").await;
    let scope = PubSubScope::new("tenant-a", "default");

    // Same millisecond on both pods: sort keys interleave across publishers.
    let mut expected = BTreeSet::new();
    let mut tasks = Vec::new();
    for (pod, tag) in [(Arc::clone(&pod_a), "a"), (Arc::clone(&pod_c), "c")] {
        for i in 0..20 {
            let payload = Bytes::from(format!("{tag}-{i}"));
            expected.insert(payload.clone());
            let (pod, scope) = (Arc::clone(&pod), scope.clone());
            tasks.push(tokio::spawn(async move {
                publish_on_test_worker(&pod, &scope, b"orders", &payload)
                    .await
                    .unwrap();
            }));
        }
    }
    for t in tasks {
        t.await.unwrap();
    }

    let got: Vec<Bytes> = collect(&mut sub, expected.len()).await;
    assert_eq!(got.iter().cloned().collect::<BTreeSet<_>>(), expected);
    assert_eq!(got.len(), expected.len());
    assert_quiet(&mut sub).await;
    for b in [reader, pod_a, pod_c] {
        b.shutdown().await;
    }
}

#[tokio::test]
async fn publisher_clock_skew_within_bound_is_delivered_once() {
    let table = Arc::new(InMemoryTablePort::new());
    let reader_clock = Arc::new(MockClock::new(T0));
    let behind_clock = Arc::new(MockClock::new(T0 - 1_500));
    let ahead_clock = Arc::new(MockClock::new(T0 + 3_000));
    let reader = broker_with("pod-b", &table, &reader_clock, |_| {});
    let behind = broker_with("pod-behind", &table, &behind_clock, |_| {});
    let ahead = broker_with("pod-ahead", &table, &ahead_clock, |_| {});
    let mut sub = subscriber(&reader, b"orders").await;
    let scope = PubSubScope::new("tenant-a", "default");

    publish_on_test_worker(&ahead, &scope, b"orders", b"ahead")
        .await
        .unwrap();
    publish_on_test_worker(&behind, &scope, b"orders", b"behind")
        .await
        .unwrap();
    let got: BTreeSet<Bytes> = collect(&mut sub, 2).await.into_iter().collect();
    assert_eq!(
        got,
        BTreeSet::from([Bytes::from_static(b"ahead"), Bytes::from_static(b"behind")])
    );
    // The reader's own clock regressing must not re-deliver anything.
    reader_clock.set_ms(T0 - 1_000);
    assert_quiet(&mut sub).await;
    for b in [reader, behind, ahead] {
        b.shutdown().await;
    }
}

#[tokio::test]
async fn rejected_publish_never_touches_or_evicts_subscribers() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with("pod-a", &table, &clock, |cfg| {
        cfg.max_subscriber_queue_bytes = 64 * 1024;
    });
    let scope = PubSubScope::new("tenant-a", "default");
    let mut sub = broker.register_subscriber(scope.clone()).await.unwrap();
    broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap();

    let oversized = Bytes::from(vec![b'x'; MAX_ITEM_BYTES + 1]);
    let err = publish_on_test_worker(&broker, &scope, b"orders", &oversized)
        .await
        .unwrap_err();
    assert!(matches!(err, RespValue::SimpleError(_)), "{err:?}");
    assert!(!sub.is_disconnected(), "rejected publish must not evict");
    assert_eq!(sub.queued_bytes(), 0);
    assert!(sub.try_recv().is_err());
    assert_eq!(table.row_count(), 0);

    let delivered = publish_on_test_worker(&broker, &scope, b"orders", b"ok")
        .await
        .unwrap();
    assert_eq!(delivered, 1);
    assert_eq!(
        payload_of(&sub.recv().await.unwrap()),
        Bytes::from_static(b"ok")
    );
    broker.shutdown().await;
}

async fn charge_boundary(pattern: bool, cap_delta: isize) -> (bool, bool) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let payload = Bytes::from(vec![b'p'; 1_000]);
    let frame = if pattern {
        RespValue::Push(vec![
            RespValue::bulk("pmessage"),
            RespValue::bulk("ord*"),
            RespValue::bulk("orders"),
            RespValue::BulkString(payload.clone()),
        ])
    } else {
        RespValue::Push(vec![
            RespValue::bulk("message"),
            RespValue::bulk("orders"),
            RespValue::BulkString(payload.clone()),
        ])
    };
    let charge = queued_frame_charge(&frame);
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        assert!(charge >= encode_to_bytes(&frame, version).len());
    }
    let cap = charge.checked_add_signed(cap_delta).unwrap();
    let broker = broker_with("pod-a", &table, &clock, |cfg| {
        cfg.max_subscriber_queue_bytes = cap;
    });
    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope.clone()).await.unwrap();
    let target = if pattern {
        &b"ord*"[..]
    } else {
        &b"orders"[..]
    };
    let target = [Bytes::copy_from_slice(target)];
    if pattern {
        broker.psubscribe(sub.id(), &target).await.unwrap();
    } else {
        broker.subscribe(sub.id(), &target).await.unwrap();
    }
    let delivered = publish_on_test_worker(&broker, &scope, b"orders", &payload)
        .await
        .unwrap();
    let fits = delivered == 1 && !sub.is_disconnected();
    if fits {
        assert_eq!(sub.queued_bytes(), charge, "charge must be exact");
    }
    let second = publish_on_test_worker(&broker, &scope, b"orders", b"x")
        .await
        .unwrap();
    broker.shutdown().await;
    (fits, second == 1)
}

#[tokio::test]
async fn exact_and_pattern_frame_charges_are_exact_at_the_cap_boundary() {
    for pattern in [false, true] {
        assert_eq!(charge_boundary(pattern, 0).await, (true, false));
        assert!(!charge_boundary(pattern, -1).await.0);
    }
}

#[tokio::test]
async fn stopped_stripes_never_admit_queries_beyond_the_inflight_cap() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with("pod-b", &table, &clock, |cfg| {
        cfg.max_inflight_polls = 1;
        cfg.activation_timeout = Duration::from_millis(100);
    });
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    table.set_before_query_hook(Box::new(move || {
        entered_tx.send(()).unwrap();
        release_rx.recv().unwrap();
    }));

    // The first baseline query blocks: the subscribe times out and rolls back, stopping
    // the stripe while its query is still executing.
    let scope = PubSubScope::new("tenant-a", "default");
    let sub = broker.register_subscriber(scope.clone()).await.unwrap();
    let err = broker
        .subscribe(sub.id(), &[Bytes::from_static(b"orders")])
        .await
        .unwrap_err();
    assert!(format!("{err:?}").contains("timed out"), "{err:?}");
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("first poll query never started");
    assert_eq!(broker.inflight_poll_queries(), 1);
    assert_eq!(broker.subscription_count(sub.id()).await, Some(0));

    // Churn more stripes: each activation is starved of the single permit and rolls back.
    for ch in ["a", "b", "c", "orders"] {
        assert!(
            broker
                .subscribe(sub.id(), &[Bytes::from(ch)])
                .await
                .is_err()
        );
    }
    assert_eq!(broker.active_poller_count().await, 0);
    assert_eq!(
        broker.inflight_poll_queries(),
        1,
        "pending work must stay bounded"
    );
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 0);

    broker.shutdown().await;
    release_tx.send(()).unwrap();
    wait_until("blocked query drained", async || {
        broker.inflight_poll_queries() == 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        table.query_calls.load(Ordering::SeqCst),
        1,
        "no query may start after its stripe stopped"
    );
    assert_eq!(broker.inflight_poll_queries(), 0);
}

#[tokio::test]
async fn queued_payloads_never_retain_the_callers_request_buffer() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with("pod-a", &table, &clock, |_| {});
    let scope = PubSubScope::new("tenant-a", "default");
    let unmatched = subscriber(&broker, b"citrine.x").await;
    assert_eq!(
        publish_on_test_worker(&broker, &scope, b"orders", b"none")
            .await
            .unwrap(),
        0
    );
    broker.disconnect(unmatched.id()).await;
    assert_eq!(
        publish_on_test_worker(&broker, &scope, b"orders", b"empty")
            .await
            .unwrap(),
        0
    );
    #[cfg(debug_assertions)]
    assert_eq!(broker.routing_work().0, 0);
    let mut exact = subscriber(&broker, b"orders").await;
    let mut pattern = broker.register_subscriber(scope.clone()).await.unwrap();
    broker
        .psubscribe(pattern.id(), &[Bytes::from_static(b"ord*")])
        .await
        .unwrap();

    // A 1 MiB decoder buffer whose visible argument is only 16 bytes.
    let request = Bytes::from(vec![b'r'; 1 << 20]);
    let arg = request.slice(4_096..4_112);
    let backing = request.as_ptr_range();
    assert_eq!(
        publish_on_test_worker(&broker, &scope, b"orders", &arg)
            .await
            .unwrap(),
        2
    );
    drop(request);

    #[cfg(debug_assertions)]
    assert_eq!(broker.routing_work().0, 1);
    let mut shared = None;
    for sub in [&mut exact, &mut pattern] {
        let frame = sub.recv().await.unwrap();
        let RespValue::Push(items) = &frame else {
            panic!("unexpected frame {frame:?}");
        };
        for item in items {
            if let RespValue::BulkString(b) = item {
                assert!(
                    !backing.contains(&b.as_ptr()),
                    "queued frame retains the request buffer"
                );
            }
        }
        let payload = payload_of(&frame);
        assert_eq!(payload, arg);
        let first = shared.get_or_insert_with(|| payload.clone());
        assert_eq!(first.as_ptr(), payload.as_ptr());
        assert_eq!(sub.queued_bytes(), 0);
    }
    broker.shutdown().await;
}

#[tokio::test]
async fn eviction_stays_visible_after_a_concurrent_idle_release() {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(T0));
    let broker = broker_with("pod-a", &table, &clock, |cfg| {
        cfg.max_subscriber_queue_msgs = 1;
    });
    let scope = PubSubScope::new("tenant-a", "default");
    let sub = subscriber(&broker, b"orders").await;

    // Overflow the 1-message queue: the slow-consumer eviction races the connection's
    // own unsubscribe + idle release, which observes `None` instead of an idle `Some(0)`.
    publish_on_test_worker(&broker, &scope, b"orders", b"1")
        .await
        .unwrap();
    publish_on_test_worker(&broker, &scope, b"orders", b"2")
        .await
        .unwrap();
    assert_eq!(broker.subscription_count(sub.id()).await, None);
    assert!(broker.unsubscribe(sub.id(), &[]).await.is_err());
    broker.disconnect(sub.id()).await;
    assert_eq!(
        sub.disconnect_reason(),
        Some(DisconnectReason::SlowConsumer)
    );
    assert_eq!(broker.counters().slow_consumer_evictions, 1);

    // A legitimately idle registration is distinguishable: `Some(0)` and no reason.
    let idle = subscriber(&broker, b"other").await;
    broker.unsubscribe(idle.id(), &[]).await.unwrap();
    assert_eq!(broker.subscription_count(idle.id()).await, Some(0));
    broker.disconnect(idle.id()).await;
    assert!(!idle.is_disconnected());
    assert_eq!(broker.subscriber_count().await, 0);
    broker.shutdown().await;
}

#[tokio::test]
async fn item_limit_includes_variable_fanout_metadata() {
    use contracts::table::validated_item_bytes;
    use kvstore::pubsub::{channel_stripe, pubsub_pk};
    for (pod, channel) in [("a", "x"), ("pod-927", "botanical.myrtle.82")] {
        let scope = PubSubScope::new("tenant-a", "default");
        let probe = InMemoryTablePort::new();
        PubSubRow::build(&scope, channel, &[], T0, 1, pod)
            .unwrap()
            .put(&probe, TABLE_ID)
            .unwrap();
        let pk = pubsub_pk(
            &scope.namespace,
            &scope.cluster,
            channel_stripe(channel.as_bytes()),
        );
        let metadata = validated_item_bytes(&probe.rows_for_pk(&pk)[0].1, MAX_ITEM_BYTES).unwrap();
        let table = Arc::new(InMemoryTablePort::new());
        let broker = broker_with(pod, &table, &Arc::new(MockClock::new(T0)), |cfg| {
            cfg.max_subscriber_queue_bytes = 2 * MAX_ITEM_BYTES
        });
        let mut sub = subscriber(&broker, channel.as_bytes()).await;
        let mut payload = vec![0xfe; MAX_ITEM_BYTES - metadata + 1];
        assert!(
            publish_on_test_worker(&broker, &scope, channel.as_bytes(), &payload)
                .await
                .is_err()
        );
        assert_eq!(sub.queued_bytes(), 0);
        assert_eq!(table.row_count(), 0);
        payload.pop();
        assert_eq!(
            publish_on_test_worker(&broker, &scope, channel.as_bytes(), &payload)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            validated_item_bytes(&table.rows_for_pk(&pk)[0].1, MAX_ITEM_BYTES).unwrap(),
            MAX_ITEM_BYTES
        );
        let charge = sub.queued_bytes();
        let frame = sub.try_recv().unwrap();
        assert_eq!(charge, queued_frame_charge(&frame));
        assert_eq!(payload_of(&frame), payload);
        assert_eq!(sub.queued_bytes(), 0);
        broker.shutdown().await;
    }
}

#[test]
fn owned_query_buffers_transfer_and_compact() {
    use contracts::table::AttributeValue;
    use kvstore::pubsub::{ATTR_PAYLOAD, channel_stripe, poll_pubsub_stripe, pubsub_pk};
    let table = InMemoryTablePort::new();
    let scope = PubSubScope::new("canopy", "west");
    let pk = pubsub_pk(&scope.namespace, &scope.cluster, channel_stripe(b"fir"));
    for seq in 1..=3 {
        PubSubRow::build(&scope, "fir", &[], T0, seq, "peer")
            .unwrap()
            .put(&table, TABLE_ID)
            .unwrap();
    }
    let compact = vec![0xff; 8192];
    let ptr = compact.as_ptr() as usize;
    let mut buffers = vec![compact, Vec::new(), Vec::with_capacity(1 << 20)];
    buffers[2].push(0x80);
    let page = parking_lot::Mutex::new(Some(buffers));
    *table.query_page.lock() = Some(Box::new(move |_, response| {
        for (item, bytes) in response.items.iter_mut().zip(page.lock().take().unwrap()) {
            item.insert(ATTR_PAYLOAD.to_owned(), AttributeValue::B(bytes));
        }
        Ok(())
    }));
    let rows = poll_pubsub_stripe(&table, TABLE_ID, &pk, "", 3).unwrap();
    assert_eq!(rows[0].payload.as_ptr() as usize, ptr);
    assert_eq!(rows[0].payload, vec![0xff; 8192]);
    assert!(rows[1].payload.is_empty());
    assert_eq!(rows[2].payload.as_ref(), &[0x80]);
    let compact = Vec::from(rows.into_iter().last().unwrap().payload);
    assert_eq!(compact.capacity(), 1);
}
