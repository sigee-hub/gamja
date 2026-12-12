#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::checkpoint::CheckpointInFlight;
use super::*;
use crate::block::approval as block_approval;
use crate::test_support::{
    DispatchWorkers, create_file_inode, create_image, grp_id, rep_id, setup_block_vol,
};
use bytes::Bytes;
use contracts::{
    admission::Credits,
    block::{Access, Attachment, BlockOwner, SECTOR_BYTES},
    replication::AuthorityTerm,
    routing::ShardId,
};
use filesystem::BLOCK_BYTES;
use model::io::Class;
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::{thread, time::Instant};
use tokio::sync::oneshot;

fn open_rt(
    dir: &std::path::Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Result<(std::path::PathBuf, Arc<Runtime>)> {
    let path = create_image(dir, name, bytes, limits.clone())?;
    let rt = Runtime::open(std::slice::from_ref(&path), limits)?;
    Ok((path, rt))
}

fn encode_tkv1(ops: &[(u8, &[u8], &[u8])]) -> Bytes {
    let mut out = Vec::from(*b"TKV1");
    out.extend_from_slice(&(ops.len() as u32).to_be_bytes());
    for &(tag, k, v) in ops {
        out.push(tag);
        out.extend_from_slice(&(k.len() as u32).to_be_bytes());
        out.extend_from_slice(k);
        if tag == 1 {
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            out.extend_from_slice(v);
        }
    }
    Bytes::from(out)
}

fn wait(mut completion: Completion) -> Result<Outcome> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match completion.0.try_recv() {
            Ok(outcome) => return outcome,
            Err(oneshot::error::TryRecvError::Empty) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(e) => panic!("approval outcome missing: {e}"),
        }
    }
}

#[test]
fn uncertain_publication_completes_waiters_without_dispatching_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_p, rt) = open_rt(dir.path(), "pool", 128 << 20, Limits::default())?;
    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    let ds = DatasetId(6);
    let first = rt
        .admit_put(
            ds,
            "key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        )?
        .submit(&Bytes::from_static(b"x"), || {
            Err(Error::OutcomeUnknown("owner epoch is uncertain".into()))
        })?;
    let queued = rt
        .admit_put(
            ds,
            "key".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?,
        )?
        .submit(&Bytes::from_static(b"y"), || {
            unreachable!("fenced successor")
        })?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(first), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(wait(queued), Err(Error::Conflict(_))));
    assert!(rt.is_closed_and_idle()?);
    assert!(matches!(
        rt.head_object(ds, "key"),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn group_commit_batches_mixed_block_files_and_s3_with_single_proof_barrier() -> Result<()> {
    const FILES: DatasetId = DatasetId(15);
    const BUCKET: DatasetId = DatasetId(16);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let path = create_image(dir.path(), "pool", 128 << 20, limits.clone())?;
    let (inode, access) = {
        let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
        let inode = create_file_inode(&pool, FILES, "file")?;
        let (_, access) =
            setup_block_vol(&pool, ShardId(9), 71, 1, 1, 72, (8 * SECTOR_BYTES) as u64)?;
        (inode, access)
    };

    let rt = Runtime::open(std::slice::from_ref(&path), limits.clone())?;
    let owner = rt.block_owner(access.shard);
    let credits = Credits::new(8, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    let warmup = owner
        .admit_write(
            access,
            (7 * SECTOR_BYTES) as u64,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x01; SECTOR_BYTES]))?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(warmup)?, Outcome::Complete));

    let before = rt.barrier_counts();
    let b_done = owner
        .admit_write(
            access,
            0,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x41; SECTOR_BYTES]))?;
    let f_done = rt
        .admit_file(
            FILES,
            inode,
            0,
            BLOCK_BYTES,
            credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x42; BLOCK_BYTES]), |_| Ok(()))?;
    let p_done = rt
        .admit_put(
            BUCKET,
            "batched-obj".into(),
            ObjectCondition::Missing,
            vec![43],
            credits.acquire(Class::S3, 1, 32 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x43; 32 * 1024]), || Ok(5))?;

    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 3);
    let after = rt.barrier_counts();
    assert_eq!(
        (
            after[0].payload - before[0].payload,
            after[0].proof - before[0].proof,
            after[1]
        ),
        (1, 1, before[1])
    );
    assert!(
        matches!(wait(b_done)?, Outcome::Complete) && matches!(wait(f_done)?, Outcome::Complete)
    );
    let Outcome::Object(info) = wait(p_done)? else {
        unreachable!()
    };
    let info = info.into_info();
    assert_eq!(
        (&info.application_metadata, rt.pending_status()?.lanes),
        (&vec![43], [4, 0])
    );

    let before_d = rt.barrier_counts();
    let mut discards = Vec::new();
    for s in 1u64..=3 {
        let req = block_approval::Request::new(access, s * SECTOR_BYTES as u64, SECTOR_BYTES)?;
        discards.push(owner.submit(rt.admit(req.footprint(), None, 0)?, req, None)?);
    }
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 3);
    let after_d = rt.barrier_counts();
    assert_eq!(
        (
            after_d[0].payload - before_d[0].payload,
            after_d[0].proof - before_d[0].proof,
            after_d[1]
        ),
        (0, 1, before_d[1])
    );
    for d in discards {
        assert!(matches!(wait(d)?, Outcome::Complete));
    }
    assert_eq!(rt.pending_status()?.lanes, [7, 0]);
    drop((owner, rt));

    for ckpt in [false, true] {
        let rt = Runtime::open(std::slice::from_ref(&path), limits.clone())?;
        let owner = rt.block_owner(access.shard);
        let (mut b_buf, mut f_buf, mut s_buf) =
            ([0u8; SECTOR_BYTES], [0u8; BLOCK_BYTES], Vec::new());
        owner.read(access, 0, &mut b_buf)?;
        assert_eq!(b_buf, [0x41; SECTOR_BYTES]);
        if !ckpt {
            assert_eq!(
                rt.read_file(FILES, inode, 0, &mut f_buf, |_| Ok(()))?,
                BLOCK_BYTES
            );
            assert_eq!(f_buf, [0x42; BLOCK_BYTES]);
        }
        assert_eq!(rt.copy_object(BUCKET, "batched-obj", &mut s_buf)?, info);
        assert_eq!(s_buf, vec![0x43; 32 * 1024]);
        if !ckpt {
            assert_eq!(rt.checkpoint(16)?, 7);
            assert!(rt.pending_status()?.is_empty());
        }
    }
    Ok(())
}

#[test]
fn group_commit_rejects_stale_item_and_orders_preparing_barriers_and_partial_files() -> Result<()> {
    const FILES: DatasetId = DatasetId(17);
    const BUCKET: DatasetId = DatasetId(18);
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let path = create_image(dir.path(), "pool", 128 << 20, limits.clone())?;
    let (inode, access) = {
        let pool = Pool::open(std::slice::from_ref(&path), limits.clone())?;
        let inode = create_file_inode(&pool, FILES, "file")?;
        let (_, access) =
            setup_block_vol(&pool, ShardId(10), 81, 2, 1, 82, (2 * SECTOR_BYTES) as u64)?;
        (inode, access)
    };
    let next_access = Access {
        attachment: Attachment {
            generation: 2,
            writer: [83; 16],
        },
        ..access
    };

    let rt = Runtime::open(std::slice::from_ref(&path), limits.clone())?;
    let owner = rt.block_owner(access.shard);
    let credits = Credits::new(8, limits.memory_bytes, limits.max_transfer_bytes, [true; 3])?;

    let i0 = owner
        .admit_write(
            access,
            0,
            SECTOR_BYTES,
            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x11; SECTOR_BYTES]))?;
    let i1 = rt
        .admit_put(
            BUCKET,
            "stale-key".into(),
            ObjectCondition::Missing,
            vec![22],
            credits.acquire(Class::S3, 1, 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x22; 1024]), || {
            Err(Error::Conflict("stale".into()))
        })?;
    let i2 = rt
        .admit_put(
            BUCKET,
            "survivor-key".into(),
            ObjectCondition::Missing,
            vec![33],
            credits.acquire(Class::S3, 1, 16 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x33; 16 * 1024]), || Ok(9))?;
    let i3 = rt
        .admit_file(
            FILES,
            inode,
            3,
            BLOCK_BYTES,
            credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
        )?
        .submit(Bytes::from_static(&[0x44; BLOCK_BYTES]), |_| Ok(()))?;

    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 4);
    assert!(
        matches!(wait(i0)?, Outcome::Complete)
            && matches!(wait(i1), Err(Error::Conflict(_)))
            && matches!(wait(i3)?, Outcome::Complete)
    );
    let Outcome::Object(survivor_obj) = wait(i2)? else {
        unreachable!()
    };
    let survivor_obj = survivor_obj.into_info();
    assert_eq!(
        (
            survivor_obj.key.as_str(),
            &survivor_obj.application_metadata,
            rt.pending_status()?.lanes
        ),
        ("survivor-key", &vec![33], [3, 0])
    );
    assert!(matches!(
        rt.head_object(BUCKET, "stale-key"),
        Err(Error::NotFound)
    ));

    let patch = rt
        .admit_file(FILES, inode, 4, 2, credits.acquire(Class::Nfs, 1, 2)?)?
        .submit(Bytes::from_static(b"yz"), |_| Ok(()))?;
    let commit = rt.commit_file(FILES, inode, 0, 0)?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(patch)?, Outcome::Complete));
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(commit)?, Outcome::Complete));

    drop(rt.admit_put(
        BUCKET,
        "survivor-key".into(),
        ObjectCondition::Any,
        vec![],
        credits.acquire(Class::S3, 1, 1)?,
    )?);
    let upd = rt
        .admit_put(
            BUCKET,
            "survivor-key".into(),
            ObjectCondition::Version(survivor_obj.version),
            vec![34],
            credits.acquire(Class::S3, 1, 16 * 1024)?,
        )?
        .submit(&Bytes::from_static(&[0x34; 16 * 1024]), || Ok(9))?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    let Outcome::Object(updated_obj) = wait(upd)? else {
        unreachable!()
    };
    let updated_obj = updated_obj.into_info();
    assert_eq!(updated_obj.generation, survivor_obj.generation + 1);

    let prior = owner.admit_write(
        access,
        0,
        SECTOR_BYTES,
        credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
    )?;
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    thread::scope(|scope| -> Result<()> {
        let flush_w = scope.spawn(|| {
            let _ = done_tx.send(owner.write_and_flush(
                access,
                SECTOR_BYTES as u64,
                &[0x19; SECTOR_BYTES],
            ));
        });
        thread::sleep(Duration::from_millis(30));
        assert_eq!(rt.dispatch_batch(Duration::from_millis(20))?, 0);
        assert!(done_rx.try_recv().is_err());
        let prior_done = prior.submit(Bytes::from_static(&[0x17; SECTOR_BYTES]))?;
        assert_eq!(rt.dispatch_batch(Duration::from_millis(100))?, 1);
        assert!(matches!(wait(prior_done)?, Outcome::Complete));
        assert_eq!(rt.dispatch_batch(Duration::from_millis(100))?, 1);
        done_rx.recv_timeout(Duration::from_secs(3)).unwrap()?;
        flush_w.join().unwrap();
        Ok(())
    })?;

    let revoke = rt.admit(block_approval::barrier(access), None, 0)?.submit(
        Action::Control(
            owner.owner.clone(),
            access.volume,
            access.owner_epoch,
            Control::Revoke(access.attachment),
        ),
        0,
    )?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(revoke)?, Outcome::Complete));
    let done = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| -> Result<()> {
        let w = scope.spawn(|| -> Result<()> {
            owner.grant(
                next_access.volume,
                next_access.owner_epoch,
                next_access.attachment,
            )?;
            assert!(matches!(owner.flush(access), Err(Error::Unauthorized)));
            done.store(true, Ordering::Release);
            Ok(())
        });
        while !done.load(Ordering::Acquire) {
            rt.dispatch_batch(Duration::from_millis(5))?;
        }
        w.join().unwrap()
    })?;
    drop((owner, rt));

    for ckpt in [false, true] {
        let rt = Runtime::open(std::slice::from_ref(&path), limits.clone())?;
        let owner = rt.block_owner(access.shard);
        if !ckpt {
            assert!(matches!(
                rt.head_object(BUCKET, "stale-key"),
                Err(Error::NotFound)
            ));
            let mut blk_out = [0u8; 2 * SECTOR_BYTES];
            assert!(matches!(
                owner.read(access, 0, &mut blk_out),
                Err(Error::Unauthorized)
            ));
            owner.read(next_access, 0, &mut blk_out)?;
            assert_eq!(
                (&blk_out[..SECTOR_BYTES], &blk_out[SECTOR_BYTES..]),
                (&[0x17; SECTOR_BYTES][..], &[0x19; SECTOR_BYTES][..])
            );
        }
        let mut s3_out = Vec::new();
        assert_eq!(
            rt.copy_object(BUCKET, "survivor-key", &mut s3_out)?,
            updated_obj
        );
        assert_eq!(s3_out, vec![0x34; 16 * 1024]);
        let mut head = [99u8; 8];
        assert_eq!(
            rt.read_file(FILES, inode, 0, &mut head, |a| {
                assert_eq!(a.size, BLOCK_BYTES as u64 + 3);
                Ok(())
            })?,
            8
        );
        assert_eq!(head, [0, 0, 0, 0x44, b'y', b'z', 0x44, 0x44]);
        if !ckpt {
            assert!(rt.checkpoint(16)? >= 5 && rt.pending_status()?.is_empty());
        }
    }
    Ok(())
}

#[test]
fn quorum_lock_poison_fences_runtime_fail_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_p, rt) = open_rt(dir.path(), "pool", 128 << 20, Limits::default())?;
    let rt_c = rt.clone();
    assert!(
        thread::spawn(move || {
            let _g = rt_c.quorum.write().unwrap();
            panic!("poison");
        })
        .join()
        .is_err()
    );
    assert!(rt.quorum.is_poisoned());
    assert!(matches!(
        rt.require_writable(),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(rt.fenced.load(Ordering::Acquire));
    assert!(matches!(
        rt.require_healthy(),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(rt.read_fence(), Err(Error::OutcomeUnknown(_))));
    assert!(rt.quorum().is_none() && !rt.is_follower());
    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    assert!(matches!(
        rt.admit_put(
            DatasetId(6),
            "k".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 1)?
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        rt.head_object(DatasetId(6), "k"),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn tkv1_rejects_non_table_prefix_and_malformed_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_p, rt) = open_rt(dir.path(), "tkv.img", 64 << 20, Limits::default())?;
    for bad_key in [
        b"\x80pool/secret".as_slice(),
        b"\x80repl/meta/v1",
        b"\x82pool/block/v1/x",
        b"KV01/other",
        b"",
    ] {
        for tag in [1u8, 2] {
            let err = rt
                .commit_table_kv_batch(1, encode_tkv1(&[(tag, bad_key, b"payload")]))
                .unwrap_err();
            assert!(matches!(
                err,
                Error::InvalidArgument(_) | Error::Corruption(_)
            ));
            assert!(rt.pool().raw_store().get(bad_key)?.is_none());
        }
    }
    for bad in [
        b"TKV".as_slice(),
        b"TKV2\x00\x00\x00\x00",
        b"TKV1\x00\x00\x00\x01\x09",
        b"TKV1\x00\x00\x00\x00extra",
    ] {
        assert!(matches!(
            rt.commit_table_kv_batch(1, Bytes::from_static(bad)),
            Err(Error::InvalidArgument(_) | Error::Corruption(_))
        ));
    }
    Ok(())
}

#[test]
fn tkv1_standalone_and_quorum_replication_with_crash_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (k1, k2) = (
        b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k1",
        b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k2",
    );

    let (_sa_p, rt_sa) = open_rt(dir.path(), "sa.img", 64 << 20, limits.clone())?;
    rt_sa.commit_table_kv_batch(1, encode_tkv1(&[(1, k1, b"v1"), (1, k2, b"v2")]))?;
    assert_eq!(
        (
            rt_sa.pool().raw_store().get(k1)?.as_deref(),
            rt_sa.pool().raw_store().get(k2)?.as_deref()
        ),
        (Some(b"v1".as_slice()), Some(b"v2".as_slice()))
    );
    rt_sa.commit_table_kv_batch(1, encode_tkv1(&[(2, k1, b"")]))?;
    assert!(rt_sa.pool().raw_store().get(k1)?.is_none());
    drop(rt_sa);

    let (img_p, rt_p) = open_rt(dir.path(), "p.img", 64 << 20, limits.clone())?;
    let (img_f, rt_f) = open_rt(dir.path(), "f.img", 64 << 20, limits.clone())?;
    rt_f.set_follower_mode();
    let (group, rep_p, rep_f) = (grp_id(11), rep_id(1), rep_id(2));
    let applier_f = Arc::new(ReplicaApplier::new(
        group,
        rep_f,
        rt_f.clone(),
        Arc::new(ReplState::new(rt_f.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("cl-f"),
            rt_f.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_f,
            node: "follower".into(),
            client: applier_f,
        }],
        Arc::new(ReplState::new(rt_p.pool().raw_store())),
        ReplicatedLog::new(
            group,
            rep_p,
            &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
            Arc::new(CatchupLog::open(
                dir.path().join("cl-p"),
                rt_p.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    rt_p.commit_table_kv_batch(42, encode_tkv1(&[(1, k1, b"alpha"), (1, k2, b"beta")]))?;
    rt_p.commit_table_kv_batch(42, encode_tkv1(&[(1, k1, b"alpha-v2"), (2, k2, b"")]))?;
    assert_eq!(
        rt_p.pool().raw_store().get(k1)?.as_deref(),
        Some(b"alpha-v2".as_slice())
    );
    assert!(rt_p.pool().raw_store().get(k2)?.is_none());
    assert_eq!(rt_p.pending_status()?.total, 2);
    // The follower holds the second batch durably but applies it only once it learns the
    // commit (from the next leader message): it is invisible and not checkpointable yet.
    assert_eq!((rt_f.last_order(), rt_f.projected_order()), (2, 1));
    assert_eq!(
        rt_f.pool().raw_store().get(k1)?.as_deref(),
        Some(b"alpha".as_slice())
    );
    assert_eq!(rt_f.pending_status()?.total, 1);
    workers.shutdown()?;
    coord.shutdown();
    drop((coord, rt_p, rt_f));

    for (path, (archive, replica)) in [(&img_p, ("cl-p", rep_p)), (&img_f, ("cl-f", rep_f))] {
        let reopened = Runtime::open(std::slice::from_ref(path), limits.clone())?;
        // Commit is re-learned after a crash, as a new primary or promotion does.
        let port: Arc<dyn ApprovalApplyPort> = reopened.clone();
        let log = ReplicatedLog::new(
            group,
            replica,
            &port,
            Arc::new(CatchupLog::open(
                dir.path().join(archive),
                reopened.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?;
        assert_eq!(log.commit_through(reopened.last_order())?, 2);
        assert_eq!(log.archive().last_order(), 2);
        assert_eq!(
            reopened.pool().raw_store().get(k1)?.as_deref(),
            Some(b"alpha-v2".as_slice())
        );
        assert!(reopened.pool().raw_store().get(k2)?.is_none());
        assert_eq!(reopened.checkpoint(16)?, 2);
        assert!(reopened.pending_status()?.is_empty());
        drop((log, port, reopened));
        let settled = Runtime::open(std::slice::from_ref(path), limits.clone())?;
        assert!(
            settled.pending_status()?.is_empty()
                && settled.projected_order() == 2
                && settled.pool().raw_store().get(k1)?.as_deref() == Some(b"alpha-v2".as_slice())
        );
    }
    Ok(())
}

#[test]
fn checkpoint_condvar_wakes_immediately_on_completion_and_panic_unwind() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_p, rt) = open_rt(dir.path(), "pool", 64 << 20, Limits::default())?;
    let epoch0 = rt.checkpoint_epoch()?;
    let guard = CheckpointInFlight::enter(&rt);
    let rt_w = rt.clone();
    let started = Instant::now();
    let waiter = thread::spawn(move || {
        rt_w.wait_checkpoint_progress(
            epoch0,
            Duration::from_micros(100),
            Instant::now() + Duration::from_secs(2),
        )
    });
    thread::sleep(Duration::from_millis(5));
    drop(guard);
    waiter.join().unwrap()?;
    assert!(
        started.elapsed() < Duration::from_millis(500)
            && rt.checkpoint_epoch()? == epoch0.wrapping_add(1)
    );

    let epoch1 = rt.checkpoint_epoch()?;
    let holder = CheckpointInFlight::enter(&rt);
    let mut contender = CheckpointInFlight::enter(&rt);
    contender.mark_contended_busy();
    drop(contender);
    assert_eq!(rt.checkpoint_epoch()?, epoch1);
    drop(holder);
    assert_eq!(rt.checkpoint_epoch()?, epoch1.wrapping_add(1));

    let epoch2 = rt.checkpoint_epoch()?;
    let (rt_w2, rt_p) = (rt.clone(), rt.clone());
    let started2 = Instant::now();
    let waiter2 = thread::spawn(move || {
        rt_w2.wait_checkpoint_progress(
            epoch2,
            Duration::from_micros(100),
            Instant::now() + Duration::from_secs(2),
        )
    });
    assert!(
        thread::spawn(move || {
            let _g = CheckpointInFlight::enter(&rt_p);
            thread::sleep(Duration::from_millis(5));
            panic!("ckpt");
        })
        .join()
        .is_err()
    );
    waiter2.join().unwrap()?;
    assert!(
        started2.elapsed() < Duration::from_millis(500)
            && rt.checkpoint_epoch()? == epoch2.wrapping_add(1)
    );
    assert_eq!(rt.checkpoint_sync.lock().unwrap().in_flight, 0);
    Ok(())
}

#[test]
fn settle_pending_backoff_resolves_writer_contention_and_preserves_empty_bound() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_p, rt) = open_rt(dir.path(), "pool", 64 << 20, Limits::default())?;
    let started = Instant::now();
    assert!(matches!(
        rt.settle_pending(|| Ok(true)),
        Err(Error::Corruption(_))
    ));
    assert!(started.elapsed() < Duration::from_millis(500));

    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    let put = rt
        .admit_put(
            DatasetId(7),
            "k".into(),
            ObjectCondition::Missing,
            vec![],
            credits.acquire(Class::S3, 1, 16)?,
        )?
        .submit(&Bytes::from_static(b"contended-value"), || Ok(1))?;
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
    assert!(matches!(wait(put)?, Outcome::Object(_)));
    assert_eq!(rt.pending_status()?.total, 1);

    let raw = rt.pool().raw_store();
    let tx = raw.begin_write()?;
    let rt_s = rt.clone();
    let settler =
        thread::spawn(move || rt_s.settle_pending(|| Ok(!rt_s.pending_status()?.is_empty())));
    thread::sleep(Duration::from_millis(5));
    drop(tx);
    settler.join().unwrap()?;
    assert!(rt.pending_status()?.is_empty());
    Ok(())
}

struct S3ApprovalSubscriber(DatasetId);

impl contracts::s3_events::S3EventSubscriberLookup for S3ApprovalSubscriber {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        Ok((dataset == self.0).then(|| Arc::from("approval-replay")))
    }

    fn current_principal(&self) -> Option<String> {
        contracts::shield::current_caller_principal()
    }
}

#[test]
fn s3_outbox_checkpoint_busy_preserves_owned_guard_and_replays_owner_and_principal() -> Result<()> {
    use contracts::s3_events::{
        S3EventOwner, decode_s3_object_event, encode_s3_event_key, with_publication_owner,
    };
    use std::{cell::RefCell, sync::mpsc};

    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (path, rt) = open_rt(dir.path(), "s3-approval", 128 << 20, limits.clone())?;
    let dataset = DatasetId(7);
    rt.pool()
        .metadata
        .attach_s3_event_subscribers(Arc::new(S3ApprovalSubscriber(dataset)));
    let workers = DispatchWorkers::start(&rt, 1);
    let owner = S3EventOwner::Verified {
        namespace: "bucket-account".to_owned(),
        bucket_generation: "7:4:3".to_owned(),
    };
    with_publication_owner(owner.clone(), || {
        contracts::shield::with_caller_principal("verified-caller", || {
            rt.user_objects().put_object_bytes(
                dataset,
                "replayed",
                b"payload",
                ObjectCondition::Any,
                &[],
            )
        })
    })?;
    assert_eq!(rt.pending_status()?.total, 1);
    workers.shutdown()?;
    drop(rt);

    let rt = Runtime::open(std::slice::from_ref(&path), limits)?;
    let sequencer = rt.pool().metadata.s3_event_sequencer();
    let key = encode_s3_event_key(1);
    thread::scope(|scope| -> Result<()> {
        let (staged, wait_staged) = mpsc::sync_channel(0);
        let (release, wait_release) = mpsc::sync_channel(0);
        let active_rt = &rt;
        let active = scope.spawn(move || -> Result<_> {
            let rt = active_rt;
            let shared = &rt.bound.shared;
            shared.executor.checkpoint_prepared(
                1,
                |_| Ok(RefCell::new(Vec::new())),
                |guards, tx, payload, record, decision| {
                    let staged_tx = crate::object_approval::checkpoint(
                        tx,
                        rt.pool(),
                        payload,
                        record,
                        decision,
                        &mut guards.borrow_mut(),
                    )?;
                    staged.send(()).unwrap();
                    wait_release.recv().unwrap();
                    Ok(staged_tx)
                },
                |cut| shared.objects.retire(cut),
            )
        });
        wait_staged.recv_timeout(Duration::from_secs(10)).unwrap();
        let busy = rt.checkpoint(1);
        let upper_while_busy = sequencer.safe_upper_bound();
        let visible_while_busy = rt.pool().raw_store().get(&key)?;
        release.send(()).unwrap();
        assert_eq!(active.join().unwrap()?.count(), 1);
        assert!(busy.is_err_and(|err| ApprovalJournal::is_checkpoint_busy(&err)));
        assert_eq!(upper_while_busy, 1);
        assert!(visible_while_busy.is_none());
        Ok(())
    })?;
    assert_eq!(sequencer.safe_upper_bound(), 2);
    let event = decode_s3_object_event(&rt.pool().raw_store().get(&key)?.unwrap())?;
    assert_eq!(event.dataset, dataset);
    assert_eq!(event.bucket, "approval-replay");
    assert_eq!(event.principal, "verified-caller");
    assert_eq!(event.owner, owner);
    assert_eq!(event.key, "replayed");
    Ok(())
}

#[test]
fn s3_outbox_promotion_incorporates_replicated_cursor_and_pending_event() -> Result<()> {
    use contracts::s3_events::{
        ObjectCreatedKind, S3_EVENT_SUBSCRIBER_FUNCTION, S3ObjectEvent, S3ObjectEventKind,
        decode_s3_object_event, encode_s3_event_cursor_key, encode_s3_event_cursor_value,
        encode_s3_event_key, encode_s3_object_event,
    };
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (_, primary) = open_rt(dir.path(), "leader", 128 << 20, limits.clone())?;
    let (_, follower) = open_rt(dir.path(), "follower", 128 << 20, limits)?;
    follower.set_follower_mode();
    let (group, rep_p, rep_f) = (grp_id(29), rep_id(1), rep_id(2));
    let follower_apply = Arc::new(ReplicaApplier::new(
        group,
        rep_f,
        follower.clone(),
        Arc::new(ReplState::new(follower.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("flog"),
            follower.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let coordinator = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_f,
            node: "follower".into(),
            client: follower_apply.clone(),
        }],
        Arc::new(ReplState::new(primary.pool().raw_store())),
        ReplicatedLog::new(
            group,
            rep_p,
            &(primary.clone() as Arc<dyn ApprovalApplyPort>),
            Arc::new(CatchupLog::open(
                dir.path().join("plog"),
                primary.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?,
    )?;
    primary.attach_quorum(coordinator.clone())?;
    let workers = DispatchWorkers::start(&primary, 1);
    let cursor = encode_s3_event_cursor_key(S3_EVENT_SUBSCRIBER_FUNCTION);
    let dataset = DatasetId(7);
    let pending = encode_s3_event_key(101);
    let pending_event = S3ObjectEvent {
        owner: contracts::s3_events::S3EventOwner::Unverified,
        seq: 101,
        dataset,
        bucket: "approval-replay".into(),
        key: "pending".into(),
        version_id: None,
        etag: None,
        content_type: None,
        size: 1,
        event: S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put),
        principal: "verified-caller".into(),
        at_ms: 1,
    };
    let pending_value = encode_s3_object_event(&pending_event)?;
    primary.commit_table_kv_batch(
        DatasetId::SYSTEM.0,
        encode_tkv1(&[
            (1, &cursor, &encode_s3_event_cursor_value(100)),
            (1, &pending, &pending_value),
        ]),
    )?;
    primary.commit_table_kv_batch(
        DatasetId::SYSTEM.0,
        encode_tkv1(&[(1, &cursor, &encode_s3_event_cursor_value(100))]),
    )?;
    assert_eq!(
        follower
            .pool()
            .metadata
            .s3_event_sequencer()
            .safe_upper_bound(),
        1
    );
    assert!(follower.pool().raw_store().get(&pending)?.is_some());
    workers.shutdown()?;
    coordinator.shutdown();

    let term = AuthorityTerm(2);
    follower_apply.promote_to_term(term, 0)?;
    let promoted =
        follower_apply.assume_leadership(QuorumConfig::new(group, rep_f, term), Vec::new())?;
    assert!(follower.replace_quorum(promoted.clone())?.is_none());
    follower
        .pool()
        .metadata
        .attach_s3_event_subscribers(Arc::new(S3ApprovalSubscriber(dataset)));
    let workers = DispatchWorkers::start(&follower, 1);
    follower.user_objects().put_object_bytes(
        dataset,
        "post-promotion",
        b"published",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(follower.checkpoint(16)? > 0);
    let store = follower.pool().raw_store();
    let retained = decode_s3_object_event(&store.get(&pending)?.unwrap())?;
    assert_eq!(retained, pending_event);
    let new_event = decode_s3_object_event(&store.get(&encode_s3_event_key(102))?.unwrap())?;
    assert_eq!(new_event.seq, 102);
    assert_eq!(new_event.key, "post-promotion");
    workers.shutdown()?;
    promoted.shutdown();
    Ok(())
}
