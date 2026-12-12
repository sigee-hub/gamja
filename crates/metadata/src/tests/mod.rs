mod native_publication;
mod publication_rejection;
mod s3_events;

use crate::{MetadataStore, format::*};
use contracts::*;
use kv::{Database, TableDefinition};
use model::*;
use std::{path::Path, sync::Arc};

fn raw_db(path: &Path, create: bool) -> Result<Database> {
    let grp = if create {
        volume::device::Group::create_image(path, 64 << 20)?
    } else {
        volume::device::Group::open(&[path.to_path_buf()])?
    };
    Database::raw(
        Arc::new(volume::Store::new(grp, volume::Limits::default())?),
        b"metadata",
    )
}
fn create_store(p: &Path) -> Result<MetadataStore> {
    MetadataStore::initialize(raw_db(p, true)?)
}
fn open_store(p: &Path) -> Result<MetadataStore> {
    MetadataStore::open_database(raw_db(p, false)?)
}
fn req(ds: u64, op: u128, key: &str, expected_generation: u64) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(ds),
        operation_id: OperationId(op),
        key: key.into(),
        expected_generation,
    }
}
fn rcpt(r: &UploadRequest, content: &[u8]) -> PreparedReceipt {
    PreparedReceipt {
        dataset_id: r.dataset_id,
        operation_id: r.operation_id,
        content_hash: ChunkId::from_bytes(content),
        logical_bytes: content.len() as u64,
    }
}

#[test]
fn publishes_atomically_and_preserves_retry_identity_after_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("metadata.img");
    let up = req(7, 11, "hello", 0);
    let prep = rcpt(&up, b"one");
    let expected = {
        let s = create_store(&path)?;
        s.begin_upload(&up)?;
        assert!(matches!(
            s.head(DatasetId(7), "hello"),
            Err(Error::NotFound)
        ));
        assert_eq!(
            s.decision(DatasetId(7), OperationId(11))?,
            OperationDecision::Pending(up.clone())
        );
        let exp = s.commit_upload(&up, &prep)?;
        assert_eq!(exp.mutation, ObjectMutation::Created);
        assert_eq!(exp.object.generation, 1);
        exp.object
    };
    let s = open_store(&path)?;
    s.begin_upload(&up)?;
    assert_eq!(
        s.commit_upload(&up, &prep)?,
        ObjectCommit::replayed(expected.clone())
    );
    assert_eq!(s.head(DatasetId(7), "hello")?, expected);
    assert_eq!(
        s.abort_upload(DatasetId(7), OperationId(11))?,
        OperationDecision::Committed(expected)
    );
    let mut bad = up.clone();
    bad.expected_generation = 1;
    assert!(matches!(s.begin_upload(&bad), Err(Error::Conflict(_))));
    assert!(matches!(
        s.commit_upload(&bad, &prep),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        s.commit_upload(&up, &rcpt(&up, b"different")),
        Err(Error::Conflict(_))
    ));

    let (first, comp) = (req(1, 1, "same", 0), req(1, 2, "same", 0));
    s.begin_upload(&first)?;
    s.begin_upload(&comp)?;
    let init = s.commit_upload(&first, &rcpt(&first, b"old"))?.object;
    assert!(matches!(
        s.commit_upload(&comp, &rcpt(&comp, b"new")),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        s.decision(DatasetId(1), OperationId(2))?,
        OperationDecision::Pending(comp.clone())
    );
    assert_eq!(s.head(DatasetId(1), "same")?, init);
    assert_eq!(
        s.abort_upload(DatasetId(1), OperationId(2))?,
        OperationDecision::Aborted(comp.clone())
    );
    drop(s);

    let s = open_store(&path)?;
    assert!(matches!(s.begin_upload(&comp), Err(Error::Conflict(_))));
    let ds2 = req(2, 2, "same", 0);
    s.begin_upload(&ds2)?;
    s.commit_upload(&ds2, &rcpt(&ds2, b"y"))?;
    assert_eq!(s.head(DatasetId(2), "same")?.receipt.logical_bytes, 1);
    Ok(())
}

#[test]
fn decoders_schema_and_corrupt_records_fail_closed() -> Result<()> {
    let rec = OperationRecord::pending(req(1, 1, "key", 0))
        .encode()
        .unwrap();
    for sz in 0..rec.len() {
        assert!(matches!(
            OperationRecord::decode(&rec[..sz]),
            Err(Error::Corruption(_))
        ));
    }
    let mut trail = rec.clone();
    trail.push(0);
    let mut unk = rec.clone();
    unk[1] = 255;
    assert!(OperationRecord::decode(&trail).is_err() && OperationRecord::decode(&unk).is_err());
    assert!(OperationRecord::decode(&vec![0; MAX_RECORD_BYTES + 1]).is_err());
    assert!(decode_operation(&rec, DatasetId(2), OperationId(1)).is_err());

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db.img");
    assert!(open_store(&path).is_err() && !path.exists());
    let s = create_store(&path)?;
    assert!(create_store(&path).is_err() && s.schema_version()? == SCHEMA_VERSION);

    let pub_req = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "key".into(),
        request_id: ChunkId([5; 32]),
        signature: ChunkId([6; 32]),
        condition: ObjectCondition::Any,
        application_metadata: vec![],
    };
    let mut key = [0; 40];
    key[..8].copy_from_slice(&7u64.to_be_bytes());
    key[8..].copy_from_slice(&pub_req.request_id.0);
    let tbl = TableDefinition::<&[u8], &[u8]>::new("object_publications");
    for val in [vec![0; 48], vec![2; 49], vec![0; 65_536]] {
        let tx = s.database.begin_write()?;
        tx.open_table(tbl)?.insert(key.as_slice(), val.as_slice())?;
        tx.commit()?;
        assert!(matches!(
            s.lookup_publication(&pub_req),
            Err(Error::Corruption(_))
        ));
    }
    drop(s);

    for m in 0..3 {
        let db = raw_db(&path, false)?;
        let tx = db.begin_write()?;
        let mut sys = tx.open_table(SYSTEM)?;
        match m {
            0 => {
                sys.remove("object_publication_version")?;
            }
            1 => {
                sys.insert("object_publication_version", 99)?;
            }
            _ => {
                sys.insert("schema_version", 1)?;
            }
        }
        drop(sys);
        tx.commit()?;
        drop(db);
        assert!(matches!(open_store(&path), Err(Error::Corruption(_))));
    }

    let missing = dir.path().join("missing.img");
    let db = raw_db(&missing, true)?;
    let tx = db.begin_write()?;
    tx.open_table(SYSTEM)?
        .insert("schema_version", SCHEMA_VERSION)?;
    tx.commit()?;
    drop(db);
    assert!(matches!(open_store(&missing), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn publication_replay_and_terminal_outbox_bounds() -> Result<()> {
    use crate::outbox::OUTBOX;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pub.img");
    let pub_req = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "key".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"immutable input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"original attrs".to_vec(),
    };
    let orig = {
        let s = create_store(&path)?;
        assert!(s.lookup_publication(&pub_req)?.is_none());
        let u = s.reserve_publication(&pub_req)?;
        assert_eq!(s.reserve_publication(&pub_req)?, u);
        assert!(matches!(
            s.decision(DatasetId(7), u.operation_id)?,
            OperationDecision::Pending(_)
        ));
        let first = s.commit_publication(&pub_req, &u, &rcpt(&u, b"original"))?;
        assert_eq!(first.mutation, ObjectMutation::Created);
        assert_eq!(
            s.commit_publication(&pub_req, &u, &rcpt(&u, b"original"))?,
            ObjectCommit::replayed(first.object)
        );
        let o = s.lookup_publication(&pub_req)?.unwrap();
        assert_eq!(o.application_metadata, b"original attrs");
        s.delete_object(DatasetId(7), "key", ObjectCondition::Any)?;
        let repl = req(7, 100, "key", 0);
        s.begin_upload(&repl)?;
        s.commit_upload(&repl, &rcpt(&repl, b"replacement"))?;
        assert_ne!(
            s.head(DatasetId(7), "key")?.receipt.content_hash,
            o.content_hash.unwrap()
        );
        o
    };
    let s = open_store(&path)?;
    assert_eq!(s.lookup_publication(&pub_req)?, Some(orig));
    for m in 0..4 {
        let mut ch = pub_req.clone();
        match m {
            0 => ch.key = "elsewhere".into(),
            1 => ch.signature = ChunkId::from_bytes(b"changed"),
            2 => ch.application_metadata.push(1),
            _ => ch.condition = ObjectCondition::Any,
        }
        assert!(matches!(s.lookup_publication(&ch), Err(Error::Conflict(_))));
        assert!(matches!(
            s.reserve_publication(&ch),
            Err(Error::Conflict(_))
        ));
    }
    drop(s);

    // Terminal outbox bounds, ack, retry re-enqueue, corruption fail-closed.
    let opath = dir.path().join("outbox.img");
    let s = create_store(&opath)?;
    let target = req(7, 10_000, "target", 0);
    let prep = rcpt(&target, b"target");
    s.begin_upload(&target)?;
    let ids: Vec<usize> = (1..=MAX_DECISION_OUTBOX).collect();
    for chunk in ids.chunks(64) {
        let tx = s.database.begin_write()?;
        let (mut ops, mut q) = (tx.open_table(OPERATIONS)?, tx.open_table(OUTBOX)?);
        for &id in chunk {
            let mut r = OperationRecord::pending(req(7, id as u128, &format!("old/{id}"), 0));
            r.outcome = Outcome::Aborted;
            let k = operation_key(DatasetId(7), OperationId(id as u128));
            ops.insert(k.as_slice(), r.encode()?.as_slice())?;
            q.insert(k.as_slice(), &[1][..])?;
        }
        drop((q, ops));
        tx.commit()?;
    }
    {
        let tx = s.database.begin_write()?;
        tx.open_table(OP_COUNTERS)?
            .insert(7, 10_000u128.to_be_bytes().as_slice())?;
        tx.commit()?;
    }
    let fresh = req(7, 20_000, "fresh", 0);
    assert!(matches!(
        s.begin_upload(&target),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        s.begin_upload(&fresh),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        s.decision(fresh.dataset_id, fresh.operation_id),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        s.reserve_publication(&pub_req),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        s.commit_upload(&target, &prep),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        s.abort_upload(target.dataset_id, target.operation_id),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        s.decision(target.dataset_id, target.operation_id)?,
        OperationDecision::Pending(target.clone())
    );
    assert!(matches!(
        s.head(target.dataset_id, &target.key),
        Err(Error::NotFound)
    ));

    let oldest = s.decision(DatasetId(7), OperationId(1))?;
    s.acknowledge(&oldest)?;
    s.acknowledge(&oldest)?;
    let committed = s.commit_upload(&target, &prep)?.object;
    assert_eq!(
        s.commit_upload(&target, &prep)?,
        ObjectCommit::replayed(committed.clone())
    );
    let dec = OperationDecision::Committed(committed.clone());
    let mut wrong = committed.clone();
    wrong.generation += 1;
    assert!(matches!(
        s.acknowledge(&OperationDecision::Committed(wrong)),
        Err(Error::Conflict(_))
    ));
    s.acknowledge(&dec)?;
    assert_eq!(s.commit_upload(&target, &prep)?.object, committed);
    assert_eq!(s.abort_upload(target.dataset_id, target.operation_id)?, dec);
    assert!(s.scan_outbox(None, 0).is_err() && s.scan_outbox(None, 129).is_err());
    let first = s.scan_outbox(None, 128)?;
    assert_eq!(first.len(), 128);
    let after = match first.last().unwrap() {
        OperationDecision::Aborted(r) => (r.dataset_id, r.operation_id),
        _ => panic!(),
    };
    assert_ne!(s.scan_outbox(Some(after), 1)?.first(), first.last());
    drop(s);

    let s = open_store(&opath)?;
    assert_eq!(
        s.scan_outbox(Some((DatasetId(7), OperationId(9999))), 128)?,
        vec![dec]
    );
    let tx = s.database.begin_write()?;
    tx.open_table(OUTBOX)?.insert(
        operation_key(target.dataset_id, target.operation_id).as_slice(),
        &[2][..],
    )?;
    tx.commit()?;
    assert!(matches!(
        s.scan_outbox(Some((DatasetId(7), OperationId(9999))), 128),
        Err(Error::Corruption(_))
    ));
    drop(s);
    let db = raw_db(&opath, false)?;
    let tx = db.begin_write()?;
    tx.open_table(SYSTEM)?.remove("decision_outbox_version")?;
    tx.commit()?;
    drop(db);
    assert!(matches!(open_store(&opath), Err(Error::Corruption(_))));
    Ok(())
}

#[test]
fn describe_and_list_objects_at_snapshot_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("pool.img"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    let s = MetadataStore::initialize(Database::raw(raw.clone(), b"metadata")?)?;
    let put = |ds, op, k: &str, g, body: &[u8], meta: &[u8]| {
        let u = req(ds, op, k, g);
        s.begin_upload(&u)?;
        s.commit_object(&u, &rcpt(&u, body), ObjectCondition::Any, meta)
    };

    // describe_object uses current namespace record without history lookup & rejects identity mismatch.
    put(7, 42, "source", 0, b"body", b"selected attrs")?;
    s.rename_object(DatasetId(7), "source", "renamed")?;
    let exp = s.head(DatasetId(7), "renamed")?;
    let tx = s.database.begin_write()?;
    tx.open_table(OPERATIONS)?
        .remove(operation_key(DatasetId(7), OperationId(42)).as_slice())?;
    tx.commit()?;
    assert!(matches!(
        s.object_metadata(DatasetId(7), OperationId(42)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        s.describe_object(DatasetId(7), "renamed")?,
        (exp, b"selected attrs".to_vec())
    );
    let tx = s.database.begin_write()?;
    let key = object_key(DatasetId(7), "renamed")?;
    let mut tbl = tx.open_table(OBJECTS)?;
    let mut rec = OperationRecord::decode(tbl.get(key.as_slice())?.unwrap().value())?;
    rec.request.key = "wrong namespace identity".into();
    tbl.insert(key.as_slice(), rec.encode()?.as_slice())?;
    drop(tbl);
    tx.commit()?;
    assert!(matches!(
        s.describe_object(DatasetId(7), "renamed"),
        Err(Error::Corruption(_))
    ));

    // list_objects_at snapshot isolation, pagination, bounds, and foreign store rejection.
    put(7, 1, "a/1", 0, b"one", b"meta-a1")?;
    put(7, 2, "a/2", 0, b"two", b"meta-a2")?;
    put(7, 3, "a/3", 0, b"three", b"meta-a3")?;
    put(7, 4, "b/1", 0, b"b-one", b"meta-b1")?;
    put(8, 5, "a/1", 0, b"other-ds", b"meta-other")?;
    let before = raw.snapshot()?;

    put(7, 6, "a/1", 1, b"one-v2", b"meta-a1-v2")?;
    put(7, 7, "a/2.5", 0, b"mid", b"meta-mid")?;
    s.delete_object(DatasetId(7), "a/2", ObjectCondition::Any)?;
    s.rename_object(DatasetId(7), "a/3", "a/3-renamed")?;
    let after = raw.snapshot()?;

    fn rows(p: &ObjectPage) -> Vec<(&str, u64, &[u8])> {
        p.objects
            .iter()
            .map(|o| {
                (
                    o.key.as_str(),
                    o.generation,
                    o.application_metadata.as_slice(),
                )
            })
            .collect()
    }
    let p1 = s.list_objects_at(&before, DatasetId(7), "a/", None, 2)?;
    assert_eq!(
        (rows(&p1), p1.next_cursor.as_deref()),
        (
            vec![
                ("a/1", 1, b"meta-a1".as_slice()),
                ("a/2", 1, b"meta-a2".as_slice())
            ],
            Some("a/2")
        )
    );
    let p2 = s.list_objects_at(&before, DatasetId(7), "a/", p1.next_cursor.as_deref(), 2)?;
    assert_eq!(
        (rows(&p2), p2.next_cursor.as_deref()),
        (vec![("a/3", 1, b"meta-a3".as_slice())], None)
    );
    let bp = s.list_objects_at(&before, DatasetId(7), "b/", Some("a/9"), 10)?;
    assert_eq!(
        (rows(&bp), bp.next_cursor.as_deref()),
        (vec![("b/1", 1, b"meta-b1".as_slice())], None)
    );
    let upd = s.list_objects_at(&after, DatasetId(7), "a/", None, 10)?;
    assert_eq!(
        (rows(&upd), upd.next_cursor.as_deref()),
        (
            vec![
                ("a/1", 2, b"meta-a1-v2".as_slice()),
                ("a/2.5", 1, b"meta-mid".as_slice()),
                ("a/3-renamed", 1, b"meta-a3".as_slice())
            ],
            None
        )
    );

    // The port listing decodes attributes from the same namespace page as the snapshot listing,
    // so it survives missing operation history and matches list_objects_at row for row.
    let tx = s.database.begin_write()?;
    let mut ops = tx.open_table(OPERATIONS)?;
    for op in [1, 3, 6, 7] {
        ops.remove(operation_key(DatasetId(7), OperationId(op)).as_slice())?;
    }
    drop(ops);
    tx.commit()?;
    let now = raw.snapshot()?;
    let mut cursor = None;
    let mut pages = Vec::new();
    loop {
        let page = s.list_objects(DatasetId(7), "a/", cursor.as_deref(), 1)?;
        assert_eq!(
            page,
            s.list_objects_at(&now, DatasetId(7), "a/", cursor.as_deref(), 1)?
        );
        cursor = page.next_cursor.clone();
        pages.push(page);
        if cursor.is_none() {
            break;
        }
    }
    let listed: Vec<_> = pages.iter().flat_map(rows).collect();
    assert_eq!(listed, rows(&upd));
    assert_eq!(
        pages.iter().map(|p| p.objects.len()).collect::<Vec<_>>(),
        [1, 1, 1]
    );

    for (cur, lim) in [(None, 0), (None, MAX_OBJECT_BATCH + 1), (Some(""), 1)] {
        assert!(matches!(
            s.list_objects_at(&before, DatasetId(7), "", cur, lim),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            s.list_objects(DatasetId(7), "", cur, lim),
            Err(Error::InvalidArgument(_))
        ));
    }
    let other = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("other.img"), 64 << 20)?,
        volume::Limits::default(),
    )?);
    assert!(matches!(
        s.list_objects_at(&other.snapshot()?, DatasetId(7), "", None, 1),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn op_counters_fails_closed_without_upgrade_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("op-counters.img");
    let s = create_store(&path)?;

    // Brand-new dataset initializes OP_COUNTERS on first allocation and advances monotonically.
    let op1 = s.allocate_operation(DatasetId(10))?;
    let op2 = s.allocate_operation(DatasetId(10))?;
    assert_eq!(op1, OperationId(1));
    assert_eq!(op2, OperationId(2));

    // Legacy dataset with existing OPERATIONS rows but missing OP_COUNTERS entry fails closed.
    let legacy = req(99, 7, "legacy-key", 0);
    s.begin_upload(&legacy)?;
    assert!(matches!(
        s.allocate_operation(DatasetId(99)),
        Err(Error::Corruption(_))
    ));
    drop(s);

    // Reopening after persisted OP_COUNTERS advances past the committed batch boundary.
    let reopened = open_store(&path)?;
    assert!(reopened.allocate_operation(DatasetId(10))?.0 > op2.0);
    assert!(matches!(
        reopened.allocate_operation(DatasetId(99)),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn concurrent_publication_commits_report_exactly_one_replacement() -> Result<()> {
    const WRITERS: usize = 8;
    let dir = tempfile::tempdir()?;
    let s = create_store(&dir.path().join("concurrent-pub.img"))?;
    let prior = UploadRequest {
        operation_id: s.allocate_operation(DatasetId(7))?,
        ..req(7, 0, "hot", 0)
    };
    s.begin_upload(&prior)?;
    let prior = s.commit_upload(&prior, &rcpt(&prior, b"prior"))?;
    assert_eq!(prior.mutation, ObjectMutation::Created);
    let pub_req = PublicationRequest {
        dataset_id: DatasetId(7),
        key: "hot".into(),
        request_id: ChunkId::from_bytes(b"concurrent publication"),
        signature: ChunkId::from_bytes(b"replacement body"),
        condition: ObjectCondition::Any,
        application_metadata: b"attrs".to_vec(),
    };
    // Idempotent callers share one reserved operation and race on its publication transaction.
    let upload = s.reserve_publication(&pub_req)?;
    assert_eq!(s.reserve_publication(&pub_req)?, upload);
    let receipt = rcpt(&upload, b"replacement");
    let barrier = std::sync::Barrier::new(WRITERS);
    let commits = std::thread::scope(|scope| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    s.commit_publication(&pub_req, &upload, &receipt)
                })
            })
            .collect();
        writers
            .into_iter()
            .map(|writer| writer.join().expect("publication writer panicked"))
            .collect::<Result<Vec<_>>>()
    })?;
    let count = |mutation| commits.iter().filter(|c| c.mutation == mutation).count();
    assert_eq!(count(ObjectMutation::Replaced), 1);
    assert_eq!(count(ObjectMutation::Replayed), WRITERS - 1);
    assert_eq!(count(ObjectMutation::Created), 0);
    let published = s.head(DatasetId(7), "hot")?;
    assert_eq!(published.generation, prior.object.generation + 1);
    assert!(commits.iter().all(|c| c.object == published));
    // A later idempotent retry of the completed publication is still only a replay.
    assert_eq!(
        s.commit_publication(&pub_req, &upload, &receipt)?.mutation,
        ObjectMutation::Replayed
    );
    Ok(())
}
