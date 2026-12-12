use super::*;
use contracts::s3_events::{
    ObjectCreatedKind, ObjectRemovedKind, S3_EVENT_KEY_PREFIX, S3EventSubscriberLookup,
    S3ObjectEvent, S3ObjectEventKind, decode_s3_event_key, decode_s3_object_event,
    encode_s3_event_cursor_key, encode_s3_event_cursor_value,
};
use std::collections::BTreeMap;
use volume::device::{FaultAction, FaultInjection};

struct StaticSubscribers {
    buckets: BTreeMap<DatasetId, Arc<str>>,
    principal: Option<String>,
}

impl StaticSubscribers {
    fn single(dataset: DatasetId, bucket: &str, principal: Option<&str>) -> Arc<Self> {
        let mut buckets = BTreeMap::new();
        buckets.insert(dataset, Arc::from(bucket));
        Arc::new(Self {
            buckets,
            principal: principal.map(ToOwned::to_owned),
        })
    }
}

impl S3EventSubscriberLookup for StaticSubscribers {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        Ok(self.buckets.get(&dataset).cloned())
    }

    fn current_principal(&self) -> Option<String> {
        self.principal.clone()
    }
}

fn collect_s3_events(store: &volume::Store) -> Result<Vec<(u64, S3ObjectEvent)>> {
    let snap = store.snapshot()?;
    let mut out = Vec::new();
    for entry in snap.scan_prefix_iter(S3_EVENT_KEY_PREFIX, 256) {
        let (k, v) = entry?;
        let seq = decode_s3_event_key(&k).expect("valid s3evt key");
        let evt = decode_s3_object_event(v.as_slice())?;
        assert_eq!(evt.seq, seq);
        out.push((seq, evt));
    }
    Ok(out)
}

fn pub_req(
    dataset: DatasetId,
    key: &str,
    req_byte: u8,
    cond: ObjectCondition,
) -> PublicationRequest {
    PublicationRequest {
        dataset_id: dataset,
        request_id: ChunkId::from_bytes(&[req_byte; 8]),
        signature: ChunkId::from_bytes(b"s3-events-test-sig"),
        key: key.to_owned(),
        condition: cond,
        application_metadata: contracts::object_meta::encode(&contracts::object_meta::ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: format!("etag-{req_byte:02x}"),
            content_type: "text/plain".into(),
            content_encoding: None,
            metadata: BTreeMap::new(),
            modified: 1_700_000_000,
            sse_kms: None,
            checksums: BTreeMap::new(),
        })
        .unwrap(),
    }
}

#[test]
fn unsubscribed_bucket_writes_zero_s3_event_keys() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("unsub.img");
    let grp = volume::device::Group::create_image(&path, 64 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    // Subscribe dataset 99 only; dataset 7 is unsubscribed.
    meta.attach_s3_event_subscribers(StaticSubscribers::single(
        DatasetId(99),
        "subscribed-bucket",
        Some("static:AKIA0000000000000001"),
    ));

    let p = pub_req(DatasetId(7), "a.txt", 1, ObjectCondition::Any);
    let up = meta.reserve_publication(&p)?;
    let receipt = rcpt(&up, b"hello");
    meta.commit_publication(&p, &up, &receipt)?;
    meta.delete_object(DatasetId(7), "a.txt", ObjectCondition::Any)?;

    assert!(
        collect_s3_events(&raw)?.is_empty(),
        "unsubscribed bucket must write zero \\x82s3evt/ keys"
    );
    Ok(())
}

#[test]
fn subscribed_publication_replay_rejection_and_delete_emit_exact_events() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sub.img");
    let grp = volume::device::Group::create_image(&path, 64 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    meta.attach_s3_event_subscribers(StaticSubscribers::single(
        DatasetId(7),
        "photos",
        Some("static:AKIA0000000000000007"),
    ));

    // 1. Put via commit_publication -> emits seq 1.
    let p1 = pub_req(DatasetId(7), "in/a.jpg", 1, ObjectCondition::Any);
    let up1 = meta.reserve_publication(&p1)?;
    let r1 = rcpt(&up1, b"hello");
    let c1 = meta.commit_publication(&p1, &up1, &r1)?;
    assert_eq!(c1.mutation, ObjectMutation::Created);

    // 2. Replay exact same publication -> idempotent, emits NO duplicate event.
    let c1_replay = meta.commit_publication(&p1, &up1, &r1)?;
    assert_eq!(c1_replay.mutation, ObjectMutation::Replayed);

    // 3. Precondition rejection -> aborts pending, emits NO event.
    let p2 = pub_req(DatasetId(7), "in/a.jpg", 2, ObjectCondition::Missing);
    assert!(meta.reserve_publication(&p2).is_err());

    // 4. Delete existing key -> emits seq 2.
    meta.delete_object(DatasetId(7), "in/a.jpg", ObjectCondition::Any)?;

    // 5. Delete already-absent key -> emits NO event.
    meta.delete_object(DatasetId(7), "in/a.jpg", ObjectCondition::Any)?;

    let events = collect_s3_events(&raw)?;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].0, 1);
    assert_eq!(events[0].1.bucket, "photos");
    assert_eq!(events[0].1.key, "in/a.jpg");
    assert_eq!(events[0].1.etag.as_deref(), Some("etag-01"));
    assert_eq!(events[0].1.size, 5);
    assert_eq!(
        events[0].1.event,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put)
    );
    assert_eq!(events[0].1.principal, "static:AKIA0000000000000007");

    assert_eq!(events[1].0, 2);
    assert_eq!(events[1].1.bucket, "photos");
    assert_eq!(events[1].1.key, "in/a.jpg");
    assert_eq!(
        events[1].1.event,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete)
    );
    Ok(())
}

#[test]
fn crash_before_and_after_commit_publication_yields_both_object_and_event_or_neither() -> Result<()>
{
    // Case 1: Crash before `commit_checked()` (staged in WriteTransaction, dropped before commit)
    // -> reopen from disk yields NEITHER object NOR `\x82s3evt/` event.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("crash-before.img");
        {
            let grp = volume::device::Group::create_image(&path, 64 << 20)?;
            let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
            let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
            meta.attach_s3_event_subscribers(StaticSubscribers::single(
                DatasetId(7),
                "crash-bucket",
                Some("static:AKIA0000000000000099"),
            ));
            let p = pub_req(DatasetId(7), "before-commit.bin", 8, ObjectCondition::Any);
            let up = meta.reserve_publication(&p)?;
            let receipt = rcpt(&up, b"uncommitted");
            let tx = meta.database.begin_write_for(p.dataset_id.0)?;
            let crate::operation::CommitRecordOutcome::Committed(committed) = meta
                .commit_object_record_in(
                    &tx,
                    &up,
                    &receipt,
                    p.condition,
                    &p.application_metadata,
                    crate::operation::PreconditionRejectionPolicy::AbortPending,
                )?
            else {
                panic!("expected staged commit");
            };
            let _guard = meta.stage_s3_created_event_in(
                &tx,
                &committed.object,
                &p.application_metadata,
                ObjectCreatedKind::Put,
            )?;
            // Simulate process crash right before `tx.commit_checked()` executes.
            drop(tx);
            drop(_guard);
            drop(meta);
            drop(raw);
        }
        let grp = volume::device::Group::open(&[path])?;
        let reopened_raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
        let reopened =
            MetadataStore::open_database(Database::raw(Arc::clone(&reopened_raw), b"metadata")?)?;
        assert!(reopened.head(DatasetId(7), "before-commit.bin").is_err());
        assert!(collect_s3_events(&reopened_raw)?.is_empty());
    }

    // Case 2: Abrupt crash immediately after `commit_publication` returns (no graceful drain)
    // -> WAL replay on reopen yields BOTH object AND `\x82s3evt/` event together.
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("crash-after.img");
        {
            let grp = volume::device::Group::create_image(&path, 64 << 20)?;
            let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
            let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
            meta.attach_s3_event_subscribers(StaticSubscribers::single(
                DatasetId(7),
                "crash-bucket",
                Some("static:AKIA0000000000000099"),
            ));
            let p = pub_req(DatasetId(7), "after-commit.bin", 9, ObjectCondition::Any);
            let up = meta.reserve_publication(&p)?;
            let receipt = rcpt(&up, b"payload-bytes");
            meta.commit_publication(&p, &up, &receipt)?;
            // Abrupt drop without `raw.drain()` — forces WAL recovery on reopen.
            drop(meta);
            drop(raw);
        }
        let grp = volume::device::Group::open(&[path])?;
        let reopened_raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
        let reopened =
            MetadataStore::open_database(Database::raw(Arc::clone(&reopened_raw), b"metadata")?)?;
        assert_eq!(
            reopened
                .head(DatasetId(7), "after-commit.bin")?
                .receipt
                .logical_bytes,
            13
        );
        let events = collect_s3_events(&reopened_raw)?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1.bucket, "crash-bucket");
        assert_eq!(events[0].1.key, "after-commit.bin");
        assert_eq!(events[0].1.size, 13);
    }

    // Case 3: Deterministic device I/O faults (FailBefore & FailAfter) across native page-commit
    // events on `commit_native_publication` -> every fault point yields BOTH or NEITHER.
    let mut saw_both = false;
    let mut saw_neither = false;
    for action in [FaultAction::FailBefore, FaultAction::FailAfter] {
        for event in 1usize..=6 {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("crash-io.img");
            {
                let grp = volume::device::Group::create_image(&path, 64 << 20)?;
                let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
                // Insert a branch pin key so `commit_native_publication` takes the native page-commit path.
                raw.commit_kv_ops(
                    &[volume::KvOp::Put(b"\x82branch_pin/test", b"1")],
                    std::time::Duration::from_secs(5),
                )?;
                let meta =
                    MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
                meta.attach_s3_event_subscribers(StaticSubscribers::single(
                    DatasetId(7),
                    "crash-bucket",
                    Some("static:AKIA0000000000000099"),
                ));

                let p = pub_req(DatasetId(7), "atomic.bin", 10, ObjectCondition::Any);
                let owner = raw.id();
                let receipt = PreparedReceipt {
                    dataset_id: p.dataset_id,
                    operation_id: OperationId(77),
                    content_hash: ChunkId::from_bytes(b"payload-bytes"),
                    logical_bytes: 13,
                };
                {
                    let mut tx = raw.begin_write()?;
                    tx.inject_fault(Some(FaultInjection { event, action }))?;
                    drop(tx);
                }
                let _ = meta.commit_native_publication(owner, &p, |_| Ok(receipt.clone()));
                drop(meta);
                drop(raw);
            }

            let grp = volume::device::Group::open(&[path])?;
            let reopened_raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
            let reopened = MetadataStore::open_database(Database::raw(
                Arc::clone(&reopened_raw),
                b"metadata",
            )?)?;
            let obj_present = reopened.head(DatasetId(7), "atomic.bin").is_ok();
            let events = collect_s3_events(&reopened_raw)?;

            assert_eq!(
                obj_present,
                !events.is_empty(),
                "atomicity violated for action={action:?} event={event}: obj_present={obj_present}, events={events:?}"
            );
            if obj_present {
                saw_both = true;
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].1.bucket, "crash-bucket");
                assert_eq!(events[0].1.key, "atomic.bin");
                assert_eq!(events[0].1.size, 13);
            } else {
                saw_neither = true;
            }
        }
    }

    assert!(
        saw_both,
        "expected at least one post-commit crash yielding both"
    );
    assert!(
        saw_neither,
        "expected at least one pre-commit crash yielding neither"
    );
    Ok(())
}

#[test]
fn reopen_recovers_monotonic_sequence_past_events_and_cursors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reopen_seq.img");
    {
        let grp = volume::device::Group::create_image(&path, 64 << 20)?;
        let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
        let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
        // Persist a cursor at seq 50 even if all events <= 50 were pruned.
        let cursor_key = encode_s3_event_cursor_key("function-trigger");
        let cursor_val = encode_s3_event_cursor_value(50);
        raw.commit_kv_ops(
            &[volume::KvOp::Put(&cursor_key, &cursor_val)],
            std::time::Duration::from_secs(5),
        )?;
        drop(meta);
        drop(raw);
    }

    let grp = volume::device::Group::open(&[path])?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::open_database(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    meta.attach_s3_event_subscribers(StaticSubscribers::single(DatasetId(7), "docs", None));

    let p = pub_req(DatasetId(7), "after-reopen.txt", 3, ObjectCondition::Any);
    let up = meta.reserve_publication(&p)?;
    let r = rcpt(&up, b"ok");
    meta.commit_publication(&p, &up, &r)?;

    let events = collect_s3_events(&raw)?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].0, 51,
        "sequence must continue strictly past persisted cursor"
    );
    Ok(())
}

/// On-demand micro-benchmark interleaving `commit_publication` PUTs across an unsubscribed
/// bucket (`DatasetId(8)`) and a subscribed bucket (`DatasetId(7)`) on the same store so OS
/// fsync jitter affects both equally.
#[test]
#[ignore = "on-demand micro-benchmark; not for fast CI shards"]
fn bench_subscribed_vs_unsubscribed_put_latency() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let grp = volume::device::Group::create_image(dir.path().join("bench.img"), 128 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    meta.attach_s3_event_subscribers(StaticSubscribers::single(
        DatasetId(7),
        "bench-bucket",
        Some("static:AKIA0000000000000001"),
    ));

    let warmup = 32usize;
    let iters = 400usize;
    let mut unsub = Vec::with_capacity(iters);
    let mut sub = Vec::with_capacity(iters);

    for i in 0..(iters + warmup) {
        let key = format!("obj-{i:06}.bin");
        let req_byte = (i % 250) as u8;

        let mut p_unsub = pub_req(DatasetId(8), &key, req_byte, ObjectCondition::Any);
        p_unsub.request_id = ChunkId::from_bytes(&((i as u64) * 2).to_le_bytes());
        let up_unsub = meta.reserve_publication(&p_unsub)?;
        let r_unsub = rcpt(&up_unsub, b"payload-4096");
        let t0 = std::time::Instant::now();
        meta.commit_publication(&p_unsub, &up_unsub, &r_unsub)?;
        let d_unsub = t0.elapsed().as_nanos();

        let mut p_sub = pub_req(DatasetId(7), &key, req_byte, ObjectCondition::Any);
        p_sub.request_id = ChunkId::from_bytes(&((i as u64) * 2 + 1).to_le_bytes());
        let up_sub = meta.reserve_publication(&p_sub)?;
        let r_sub = rcpt(&up_sub, b"payload-4096");
        let t1 = std::time::Instant::now();
        meta.commit_publication(&p_sub, &up_sub, &r_sub)?;
        let d_sub = t1.elapsed().as_nanos();

        if i >= warmup {
            unsub.push(d_unsub);
            sub.push(d_sub);
        }
    }

    unsub.sort_unstable();
    sub.sort_unstable();
    let pct = |xs: &[u128], q: f64| xs[((xs.len() as f64 - 1.0) * q) as usize] as f64 / 1_000.0;
    let unsub_p50 = pct(&unsub, 0.50);
    let sub_p50 = pct(&sub, 0.50);
    let unsub_p95 = pct(&unsub, 0.95);
    let sub_p95 = pct(&sub, 0.95);
    let unsub_p99 = pct(&unsub, 0.99);
    let sub_p99 = pct(&sub, 0.99);
    eprintln!(
        "commit_publication interleaved ({iters} iters each): unsub p50={unsub_p50:.1}us p95={unsub_p95:.1}us p99={unsub_p99:.1}us | \
         sub p50={sub_p50:.1}us ({:+.2}%) p95={sub_p95:.1}us ({:+.2}%) p99={sub_p99:.1}us ({:+.2}%)",
        (sub_p50 - unsub_p50) / unsub_p50 * 100.0,
        (sub_p95 - unsub_p95) / unsub_p95 * 100.0,
        (sub_p99 - unsub_p99) / unsub_p99 * 100.0,
    );
    Ok(())
}
