use super::*;
use crate::test_support::create_image;
use std::{sync::mpsc, thread, time::Duration};
use volume::{
    Limits,
    journal::{
        Shard,
        approval::{ApprovalJournal, BatchOutcomes, BatchRecord, Executor, Work},
    },
};

const BUCKET: DatasetId = DatasetId(35);

fn put(
    pool: &Pool,
    key: &str,
    condition: ObjectCondition,
    byte: u8,
) -> Result<(Footprint, Mutation)> {
    let request = Request::new(pool, BUCKET, key.into(), condition, vec![byte])?;
    let footprint = request.footprint();
    Ok((
        footprint,
        request.prepare(pool, &Bytes::from(vec![byte; 64 * 1024]))?,
    ))
}

fn approve_s3(
    pool: &Pool,
    view: &View,
    work: Work<'_, Mutation>,
    epoch: &mut dyn FnMut() -> Result<u64>,
) -> BatchOutcomes<ObjectInfo> {
    let Work::Mutations(items, publication) = work else {
        unreachable!()
    };
    assert_eq!(items.len(), 1);
    let (receipt, mutation) = items.into_iter().next().unwrap();
    let outcome = mutation
        .prepare_batch(pool, view, &publication, 0, epoch)
        .and_then(|(mut stage, mut ctx)| {
            let (ep, encoded, descriptor, iter) = stage.batch_parts();
            let frames: Vec<&[u8]> = iter.collect();
            let mut records = [BatchRecord {
                batch_index: 0,
                epoch: ep,
                encoded,
                descriptor,
                frames: &frames,
            }];
            publication.commit_batch(&mut records, |_, payload, record| {
                ctx.project(view, payload, record)
            })?;
            let expected = ctx
                .staging
                .ptrs()
                .iter()
                .map(|ptr| u64::from(ptr.stored_len))
                .sum::<u64>();
            let model::PutOutcome::Committed { info, stored_bytes } = ctx.take_object()? else {
                panic!("new journal publication must be Committed");
            };
            assert_eq!(stored_bytes, expected);
            let ObjectReference::Blob(receipt) = &info.reference else {
                panic!("journal publication must have a Blob receipt");
            };
            assert!(matches!(pool.blob.manifest(receipt), Err(Error::NotFound)));
            Ok(info)
        });
    BatchOutcomes::single((receipt, outcome))
}

#[test]
fn exact_key_orders_conditions_without_holding_another_key_and_recovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = create_image(dir.path(), "pool", 128 << 20, Limits::default())?;
    let store = Pool::open_store(
        volume::device::Group::open(std::slice::from_ref(&image))?,
        Limits::default(),
    )?;
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    let pool = Pool::from_open_store(store)?;
    let view = View::new(pool.store.clone())?;
    let container = pool.store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::open_embedded(container, pool.store.clone(), 0, true)?,
            Shard::open_embedded(container, pool.store.clone(), 1, true)?,
        ],
        |_, _, _| unreachable!("new journal"),
    )?;
    let executor = Executor::<Footprint, Mutation, 4>::new(journal)?;

    let (fp, first) = put(&pool, "exact", ObjectCondition::Missing, 31)?;
    let original = executor.register(fp)?;
    executor.prepared(original, first)?;
    let (fp, stale) = put(&pool, "exact", ObjectCondition::Missing, 32)?;
    let conflict = executor.register(fp)?;
    executor.prepared(conflict, stale)?;

    let writer = pool.store.begin_write()?;
    thread::scope(|scope| -> Result<()> {
        let ((checking, staged), (resume, released)) = (mpsc::channel(), mpsc::channel());
        let blocked = scope.spawn({
            let (executor, pool, view) = (&executor, &pool, &view);
            move || {
                executor.dispatch_batch(Duration::ZERO, |work| {
                    let mut epoch = || {
                        checking.send(()).unwrap();
                        released.recv_timeout(Duration::from_secs(3)).unwrap();
                        Ok(8)
                    };
                    let outcomes = approve_s3(pool, view, work, &mut epoch);
                    assert_eq!(outcomes[0].0, original);
                    outcomes
                })
            }
        });
        staged.recv_timeout(Duration::from_secs(3)).unwrap();
        let (fp, second) = put(&pool, "exact/other", ObjectCondition::Missing, 33)?;
        let independent = executor.register(fp)?;
        executor.prepared(independent, second)?;
        let run = |work: Work<'_, Mutation>| {
            let mut epoch = || Ok(8);
            approve_s3(&pool, &view, work, &mut epoch)
        };
        let (receipt, outcome) = executor
            .dispatch_batch(Duration::ZERO, run)?
            .expect("independent S3 key must reach ACK")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(
            (receipt, outcome?.key.as_str()),
            (independent, "exact/other")
        );
        assert!(executor.dispatch_batch(Duration::ZERO, run)?.is_none());
        resume.send(()).unwrap();
        assert_eq!(
            blocked
                .join()
                .unwrap()?
                .unwrap()
                .into_iter()
                .next()
                .unwrap()
                .1?
                .application_metadata,
            [31]
        );
        let (receipt, outcome) = executor
            .dispatch_batch(Duration::ZERO, run)?
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(receipt, conflict);
        assert!(matches!(outcome, Err(Error::Conflict(_))));
        Ok(())
    })?;
    writer.abort()?;

    let mut body = Vec::new();
    let orig = view.copy(&pool, BUCKET, "exact", &mut body)?;
    assert_eq!(body, vec![31; 64 * 1024]);
    let (fp, replace) = put(&pool, "exact", ObjectCondition::Version(orig.version), 34)?;
    let receipt = executor.register(fp)?;
    executor.prepared(receipt, replace)?;
    let (_, outcome) = executor
        .dispatch_batch(Duration::ZERO, |work| {
            let mut epoch = || Ok(8);
            approve_s3(&pool, &view, work, &mut epoch)
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let updated = outcome?;
    assert_ne!(orig.version, updated.version);
    assert_eq!(updated.generation, 2);

    assert_eq!(
        executor
            .checkpoint_prepared(
                2,
                |_| Ok(std::cell::RefCell::new(Vec::new())),
                |guards, tx, p, r, d| checkpoint(tx, &pool, p, r, d, &mut guards.borrow_mut()),
                |cut| view.retire(cut)
            )?
            .count(),
        2
    );
    drop((executor, view, pool));

    let store = Pool::open_store(volume::device::Group::open(&[image])?, Limits::default())?;
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    let pool = Pool::from_open_store(store)?;
    let view = View::new(pool.store.clone())?;
    let container = pool.store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::open_embedded(container, pool.store.clone(), 0, true)?,
            Shard::open_embedded(container, pool.store.clone(), 1, true)?,
        ],
        |p, r, d| view.project(p, r, d),
    )?;
    let executor = Executor::<Footprint, Mutation, 4>::new(journal)?;
    assert_eq!(view.head(&pool, BUCKET, "exact")?.version, updated.version);
    body.clear();
    assert_eq!(
        (
            view.copy(&pool, BUCKET, "exact/other", &mut body)?
                .application_metadata
                .as_slice(),
            body.as_slice()
        ),
        ([33].as_slice(), vec![33; 64 * 1024].as_slice())
    );

    assert_eq!(
        executor
            .checkpoint_prepared(
                1,
                |_| Ok(std::cell::RefCell::new(Vec::new())),
                |guards, tx, p, r, d| checkpoint(tx, &pool, p, r, d, &mut guards.borrow_mut()),
                |cut| view.retire(cut)
            )?
            .count(),
        1
    );
    body.clear();
    assert_eq!(
        (view.copy(&pool, BUCKET, "exact", &mut body)?, body),
        (updated, vec![34; 64 * 1024])
    );
    Ok(())
}
