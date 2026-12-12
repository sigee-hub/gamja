#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
//! End-to-end tests for replicated replace-at-slot S3 approval descriptor migration
//! (`SupersedeDescriptor`) and the separate replicated v2 format stamp write.

use super::*;
use crate::objects::journal::{
    entry::{Entry, key_hash},
    migration::{
        S3_DESCRIPTOR_V2_STAMP_KEY, apply_format_stamp, apply_supersede_descriptors,
        encode_v1_descriptor_for_test, is_v2_stamped, migrate_runtime_batched, scan_v1_slots,
    },
};
use crate::test_support::{create_image, grp_id, rep_id};
use contracts::{
    replication::{
        AuthorityTerm, QuorumReplica, StampDescriptorFormatReply, StampDescriptorFormatRequest,
        SupersedeOutcome, SupersedeStaleReason,
    },
    s3_events::{
        ObjectCreatedKind, S3EventOwner, S3EventPublicationSource, S3EventSubscriberLookup,
        decode_s3_object_event, encode_s3_event_key,
    },
};
use model::{
    ChunkId, CommittedObject, DatasetId, ObjectCommit, ObjectInfo, OperationId, PreparedReceipt,
};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use volume::journal::{SLOTS as RING_SLOTS, approval::ApprovalJournal};

const BUCKET_DS: DatasetId = DatasetId(42);
const BUCKET_NAME: &str = "mig-bucket";
const TEST_ORIGIN_INC: [u8; 16] = [0x5A; 16];
const SLOT_OVERRIDE_PREFIX: &[u8] = b"\x80volume/shard-ov/";

struct FixedSubscriber(DatasetId);

impl S3EventSubscriberLookup for FixedSubscriber {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        Ok((dataset == self.0).then(|| Arc::<str>::from(BUCKET_NAME)))
    }
}

fn open_rt(
    dir: &std::path::Path,
    name: &str,
    limits: Limits,
) -> Result<(std::path::PathBuf, Arc<Runtime>)> {
    let path = create_image(dir, name, 128 << 20, limits.clone())?;
    let rt = Runtime::open(std::slice::from_ref(&path), limits)?;
    rt.pool()
        .metadata
        .attach_s3_event_subscribers(Arc::new(FixedSubscriber(BUCKET_DS)));
    Ok((path, rt))
}

fn derive_op_id(incarnation: [u8; 16], sequence: u64) -> OperationId {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/journal/operation/v1");
    hash.update(&incarnation);
    hash.update(&sequence.to_be_bytes());
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    OperationId(u128::from_be_bytes(first16) >> 1)
}

fn make_v1_obj2_record(
    key: &str,
    generation: u64,
    origin_incarnation: [u8; 16],
    origin_sequence: u64,
    with_source: bool,
) -> Result<([u8; 72], Vec<u8>, OperationId)> {
    let op_id = derive_op_id(origin_incarnation, origin_sequence);
    let content_hash = ChunkId::from_bytes(b"");
    let receipt = PreparedReceipt {
        dataset_id: BUCKET_DS,
        operation_id: op_id,
        content_hash,
        logical_bytes: 0,
    };
    let object = ObjectInfo::committed(
        ObjectCommit::applied(CommittedObject {
            dataset_id: BUCKET_DS,
            key: key.to_owned(),
            generation,
            receipt,
        }),
        Vec::new(),
    )?;
    let source = with_source.then(|| S3EventPublicationSource {
        kind: ObjectCreatedKind::Put,
        bucket: BUCKET_NAME.to_owned(),
        principal: "legacy-caller".to_owned(),
        owner: S3EventOwner::Unverified,
    });
    let payload = encode_v1_descriptor_for_test(&object, &[], source.as_ref())?;
    let mutation = Entry::mutation(key_hash(BUCKET_DS, key), &payload)?;
    Ok((mutation, payload, op_id))
}

/// Seed `count` committed v1 `OBJ2` entries onto lane 0 of `rt` starting at `start_order`.
fn seed_v1_entries(
    rt: &Runtime,
    start_order: u64,
    count: usize,
    term: u64,
) -> Result<Vec<(String, OperationId)>> {
    let mut seeded = Vec::with_capacity(count);
    for idx in 0..count {
        let order = start_order + idx as u64;
        let key = format!("obj-{order:03}");
        let (mutation, payload, op_id) =
            make_v1_obj2_record(&key, 1, TEST_ORIGIN_INC, order, true)?;
        let record = ReplicatedRecord {
            order,
            epoch: 1,
            term,
            origin_incarnation: TEST_ORIGIN_INC,
            origin_sequence: order,
            mutation: &mutation,
            payload: &payload,
        };
        rt.append_replicated_batch(&[record])?;
        rt.project_through(order)?;
        seeded.push((key, op_id));
    }
    Ok(seeded)
}

fn count_slot_override_keys(rt: &Runtime) -> Result<usize> {
    let snap = rt.pool().raw_store().snapshot()?;
    let mut count = 0usize;
    for item in snap.scan_prefix_iter(SLOT_OVERRIDE_PREFIX, 64) {
        let _ = item?;
        count += 1;
    }
    Ok(count)
}

struct TogglePeer {
    inner: Arc<ReplicaApplier>,
    offline: AtomicBool,
}

impl TogglePeer {
    fn new(inner: Arc<ReplicaApplier>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            offline: AtomicBool::new(false),
        })
    }

    fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Release);
    }
}

impl QuorumReplica for TogglePeer {
    fn replica_id(&self) -> contracts::replication::ReplicaId {
        self.inner.replica_id()
    }

    fn replicate_batch(
        &self,
        batch: &contracts::replication::ReplicatedBatch,
    ) -> Result<contracts::replication::ReplicateReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.replicate_batch(batch)
    }

    fn read_fence(
        &self,
        request: contracts::replication::ReadFenceRequest,
    ) -> Result<contracts::replication::ReadFenceReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.read_fence(request)
    }

    fn request_vote(
        &self,
        request: contracts::controller::VoteRequest,
    ) -> Result<contracts::controller::VoteReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.request_vote(request)
    }

    fn fetch_log(
        &self,
        request: contracts::replication::FetchLogRequest,
    ) -> Result<contracts::replication::FetchLogReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.fetch_log(request)
    }

    fn supersede_descriptors(
        &self,
        request: &contracts::replication::SupersedeDescriptorsRequest,
    ) -> Result<contracts::replication::SupersedeDescriptorsReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.supersede_descriptors(request)
    }

    fn stamp_descriptor_format(
        &self,
        request: StampDescriptorFormatRequest,
    ) -> Result<StampDescriptorFormatReply> {
        if self.offline.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("simulated peer offline".into()));
        }
        self.inner.stamp_descriptor_format(request)
    }
}

#[test]
fn full_lane_headed_by_v1_migrates_without_checkpoint_and_preserves_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, rt) = open_rt(dir.path(), "full-lane", Limits::default())?;
    let full = RING_SLOTS as usize;
    let seeded = seed_v1_entries(&rt, 1, full, 1)?;
    assert_eq!(rt.pending_status()?.lanes[0], full);
    assert!(!rt.is_s3_descriptor_v2_stamped()?);

    // Prove lane 0 is completely full (zero free slots): normal append requires a checkpoint.
    let (extra_mut, extra_pay, _) =
        make_v1_obj2_record("overflow", 1, TEST_ORIGIN_INC, full as u64 + 1, true)?;
    let extra_rec = ReplicatedRecord {
        order: full as u64 + 1,
        epoch: 1,
        term: 1,
        origin_incarnation: TEST_ORIGIN_INC,
        origin_sequence: full as u64 + 1,
        mutation: &extra_mut,
        payload: &extra_pay,
    };
    let full_err = rt.append_replicated_batch(&[extra_rec]).unwrap_err();
    assert!(ApprovalJournal::needs_checkpoint(&full_err));

    let before_slots = rt.bound.shared.executor.scan_active_slots()?.2;
    assert_eq!(before_slots.len(), full);

    // Migrate the entire full lane WITHOUT any checkpoint!
    let report = rt.migrate_s3_descriptors()?;
    assert_eq!(report.superseded, full);
    assert!(report.stamped);
    assert!(rt.is_s3_descriptor_v2_stamped()?);
    assert_eq!(
        rt.pending_status()?.lanes[0],
        full,
        "migration must complete without running a checkpoint"
    );
    assert!(scan_v1_slots(&rt)?.is_empty());

    // Exact lane, sequence, order, and operation_id must be preserved for every slot.
    let after_slots = rt.bound.shared.executor.scan_active_slots()?.2;
    assert_eq!(after_slots.len(), full);
    for (before, after) in before_slots.iter().zip(after_slots.iter()) {
        assert_eq!(before.lane, after.lane);
        assert_eq!(before.sequence, after.sequence);
        assert_eq!(before.order, after.order);
        assert_eq!(before.operation_id, after.operation_id);
        assert!(after.overridden);
    }

    // Now checkpoint all 64 slots: order preserved, owner=Unverified, zero residual overrides.
    let mut checkpointed = 0usize;
    while checkpointed < full {
        let n = rt.checkpoint(16)?;
        assert!(n > 0);
        checkpointed += n;
    }
    assert_eq!(checkpointed, full);
    assert_eq!(count_slot_override_keys(&rt)?, 0);

    let store = rt.pool().raw_store();
    for (idx, (expected_key, expected_op_id)) in seeded.iter().enumerate() {
        let seq = (idx + 1) as u64;
        let obj = rt.head_object(BUCKET_DS, expected_key)?;
        let model::ObjectReference::Blob(receipt) = obj.reference else {
            panic!("expected Blob receipt");
        };
        assert_eq!(receipt.operation_id, *expected_op_id);
        let raw_evt = store
            .get(&encode_s3_event_key(seq))?
            .expect("outbox event must exist");
        let evt = decode_s3_object_event(&raw_evt)?;
        assert_eq!(evt.seq, seq);
        assert_eq!(evt.key, *expected_key);
        assert_eq!(evt.owner, S3EventOwner::Unverified);
        assert_eq!(evt.principal, "legacy-caller");
    }
    Ok(())
}

#[test]
fn replay_is_idempotent_noop_and_acked_or_mismatched_slot_returns_stale() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, rt) = open_rt(dir.path(), "idempotent-stale", Limits::default())?;
    seed_v1_entries(&rt, 1, 3, 1)?;
    let cmds = scan_v1_slots(&rt)?;
    assert_eq!(cmds.len(), 3);

    // 1. Apply slot 1 -> Applied; replay exact same command -> AlreadySuperseded (no-op).
    let first = apply_supersede_descriptors(&rt, std::slice::from_ref(&cmds[0]))?;
    assert_eq!(first, vec![SupersedeOutcome::Applied]);
    let replay = apply_supersede_descriptors(&rt, std::slice::from_ref(&cmds[0]))?;
    assert_eq!(replay, vec![SupersedeOutcome::AlreadySuperseded]);

    // 2. Wrong expected_v1_digest against live v1 slot 2 -> typed Stale(DigestMismatch), never stalls.
    let mut wrong_digest = cmds[1].clone();
    wrong_digest.expected_v1_digest[0] ^= 0xFF;
    let mismatch = apply_supersede_descriptors(&rt, &[wrong_digest])?;
    assert_eq!(
        mismatch,
        vec![SupersedeOutcome::Stale {
            reason: SupersedeStaleReason::DigestMismatch,
        }]
    );

    // 3. Missing slot -> typed Stale(SlotMissing), never stalls.
    let mut missing = cmds[1].clone();
    missing.slot = 99;
    missing.order = 99;
    let miss_out = apply_supersede_descriptors(&rt, &[missing])?;
    assert_eq!(
        miss_out,
        vec![SupersedeOutcome::Stale {
            reason: SupersedeStaleReason::SlotMissing,
        }]
    );

    // 4. Checkpoint (ack) slots 1 and 2 BEFORE cmds[1] lands -> Stale(Checkpointed).
    assert_eq!(rt.checkpoint(2)?, 2);
    let acked = apply_supersede_descriptors(&rt, std::slice::from_ref(&cmds[1]))?;
    assert_eq!(
        acked,
        vec![SupersedeOutcome::Stale {
            reason: SupersedeStaleReason::Checkpointed,
        }]
    );

    // 5. Slot 3 still migrates cleanly and completes the format stamp.
    let report = rt.migrate_s3_descriptors()?;
    assert_eq!(report.superseded, 1);
    assert!(report.stamped);
    assert_eq!(rt.checkpoint(4)?, 1);
    assert_eq!(count_slot_override_keys(&rt)?, 0);
    Ok(())
}

#[test]
fn crash_between_commands_resumes_statelessly_to_completion() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (path, rt) = open_rt(dir.path(), "crash-resume", limits.clone())?;
    let seeded = seed_v1_entries(&rt, 1, 6, 1)?;
    let cmds = scan_v1_slots(&rt)?;
    assert_eq!(cmds.len(), 6);

    // Apply only the first 3 commands, then simulate an abrupt crash (drop Runtime without stamping).
    let partial = rt.execute_supersede_batch(&cmds[..3])?;
    assert_eq!(partial, vec![SupersedeOutcome::Applied; 3]);
    assert!(!rt.is_s3_descriptor_v2_stamped()?);
    drop(rt);

    // Reopen from disk: zero progress state stored, rescan finds only the 3 remaining v1 slots.
    let rt = Runtime::open(std::slice::from_ref(&path), limits)?;
    rt.pool()
        .metadata
        .attach_s3_event_subscribers(Arc::new(FixedSubscriber(BUCKET_DS)));
    assert!(!rt.is_s3_descriptor_v2_stamped()?);
    let remaining = scan_v1_slots(&rt)?;
    assert_eq!(remaining.len(), 3);
    assert_eq!(
        remaining.iter().map(|c| c.order).collect::<Vec<_>>(),
        vec![4, 5, 6]
    );

    let report = rt.migrate_s3_descriptors()?;
    assert_eq!(report.superseded, 3);
    assert!(report.stamped);
    assert!(rt.is_s3_descriptor_v2_stamped()?);
    assert!(scan_v1_slots(&rt)?.is_empty());

    // Re-project the committed GJA2 tail after crash recovery (must succeed as pure v2 after stamp).
    assert_eq!(rt.project_through(6)?, 6);
    assert_eq!(rt.checkpoint(16)?, 6);
    assert_eq!(count_slot_override_keys(&rt)?, 0);
    for (idx, (key, _)) in seeded.iter().enumerate() {
        let evt = decode_s3_object_event(
            &rt.pool()
                .raw_store()
                .get(&encode_s3_event_key((idx + 1) as u64))?
                .unwrap(),
        )?;
        assert_eq!(evt.key, *key);
        assert_eq!(evt.owner, S3EventOwner::Unverified);
    }
    Ok(())
}

#[test]
fn stamp_never_written_while_v1_remains_and_v1_after_stamp_is_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_, rt) = open_rt(dir.path(), "stamp-guard", Limits::default())?;
    seed_v1_entries(&rt, 1, 2, 1)?;
    let cmds = scan_v1_slots(&rt)?;
    assert_eq!(cmds.len(), 2);

    // Migrate only slot 1; slot 2 is still v1.
    assert_eq!(
        apply_supersede_descriptors(&rt, std::slice::from_ref(&cmds[0]))?,
        vec![SupersedeOutcome::Applied]
    );
    assert_eq!(apply_format_stamp(&rt)?, 1);
    assert!(!is_v2_stamped(&rt.pool().raw_store())?);
    assert!(
        rt.pool()
            .raw_store()
            .get(S3_DESCRIPTOR_V2_STAMP_KEY)?
            .is_none()
    );

    // Migrate slot 2 -> now 0 v1 slots remain -> stamp succeeds.
    assert_eq!(
        apply_supersede_descriptors(&rt, std::slice::from_ref(&cmds[1]))?,
        vec![SupersedeOutcome::Applied]
    );
    assert_eq!(apply_format_stamp(&rt)?, 0);
    assert!(is_v2_stamped(&rt.pool().raw_store())?);

    // Any v1 record seen after the stamp must fail closed with Error::Corruption.
    let (v1_mut, v1_pay, _) = make_v1_obj2_record("stray-v1", 1, TEST_ORIGIN_INC, 3, true)?;
    let stray = ReplicatedRecord {
        order: 3,
        epoch: 1,
        term: 1,
        origin_incarnation: TEST_ORIGIN_INC,
        origin_sequence: 3,
        mutation: &v1_mut,
        payload: &v1_pay,
    };
    rt.append_replicated_batch(&[stray])?;
    let err = rt.project_through(3).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected Corruption for v1 descriptor after stamp, got: {err:?}"
    );
    Ok(())
}

#[test]
fn leader_change_mid_migration_completes_on_new_leader_and_heals_lagging_follower() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (_, r0) = open_rt(dir.path(), "n0", limits.clone())?;
    let (_, r1) = open_rt(dir.path(), "n1", limits.clone())?;
    let (_, r2) = open_rt(dir.path(), "n2", limits)?;

    // Seed identical 8 v1 entries on all 3 replicas (pre-upgrade replicated journal state).
    let seeded = seed_v1_entries(&r0, 1, 8, 1)?;
    seed_v1_entries(&r1, 1, 8, 1)?;
    seed_v1_entries(&r2, 1, 8, 1)?;
    r1.set_follower_mode();
    r2.set_follower_mode();

    let (group, id0, id1, id2) = (grp_id(77), rep_id(1), rep_id(2), rep_id(3));
    let applier1 = Arc::new(ReplicaApplier::new(
        group,
        id1,
        r1.clone(),
        Arc::new(ReplState::new(r1.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("log1"),
            r1.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let applier2 = Arc::new(ReplicaApplier::new(
        group,
        id2,
        r2.clone(),
        Arc::new(ReplState::new(r2.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("log2"),
            r2.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let peer1 = TogglePeer::new(applier1.clone());
    let peer2 = TogglePeer::new(applier2.clone());

    // Simulate r2 temporarily offline while leader r0 migrates the first 4 v1 slots (quorum = r0 + r1).
    peer2.set_offline(true);
    let coord0 = QuorumCoordinator::new(
        QuorumConfig::new(group, id0, AuthorityTerm(1)),
        vec![
            QuorumPeer {
                replica: id1,
                node: "n1".into(),
                client: peer1.clone(),
            },
            QuorumPeer {
                replica: id2,
                node: "n2".into(),
                client: peer2.clone(),
            },
        ],
        Arc::new(ReplState::new(r0.pool().raw_store())),
        ReplicatedLog::new(
            group,
            id0,
            &(r0.clone() as Arc<dyn ApprovalApplyPort>),
            Arc::new(CatchupLog::open(
                dir.path().join("log0"),
                r0.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?,
    )?;
    r0.attach_quorum(coord0.clone())?;

    let cmds = scan_v1_slots(&r0)?;
    assert_eq!(cmds.len(), 8);
    let half = r0.execute_supersede_batch(&cmds[..4])?;
    assert_eq!(half, vec![SupersedeOutcome::Applied; 4]);
    assert_eq!(scan_v1_slots(&r0)?.len(), 4);
    assert_eq!(scan_v1_slots(&r1)?.len(), 4);
    assert_eq!(
        scan_v1_slots(&r2)?.len(),
        8,
        "offline peer r2 still holds all 8 v1 slots"
    );

    // Follower applier refuses stamp while v1 slots remain.
    let premature = applier1.stamp_descriptor_format(StampDescriptorFormatRequest {
        group,
        term: AuthorityTerm(1),
        leader: id0,
        shard_id: 0,
        through_order: 8,
    })?;
    assert_eq!(
        premature,
        StampDescriptorFormatReply::V1SlotsRemaining {
            term: AuthorityTerm(1),
            remaining: 4,
        }
    );
    assert!(!r1.is_s3_descriptor_v2_stamped()?);

    // Leader r0 crashes / steps down mid-migration; r2 comes back online; r1 takes over at term 2.
    coord0.shutdown();
    let _ = r0.demote_to_follower();
    peer2.set_offline(false);

    let term2 = AuthorityTerm(2);
    applier1.promote_to_term(term2, 0)?;
    let coord1 = applier1.assume_leadership(
        QuorumConfig::new(group, id1, term2),
        vec![QuorumPeer {
            replica: id2,
            node: "n2".into(),
            client: peer2.clone(),
        }],
    )?;
    r1.replace_quorum(coord1.clone())?;

    // New leader r1 runs stateless migration (batch size 2): finishes remaining 4 slots, heals
    // lagging follower r2 on slots 1..=4 when r2 reports V1SlotsRemaining, and stamps both!
    let report = migrate_runtime_batched(&r1, 2)?;
    assert_eq!(report.superseded, 4);
    assert!(report.stamped);
    assert!(r1.is_s3_descriptor_v2_stamped()?);
    assert!(r2.is_s3_descriptor_v2_stamped()?);
    assert!(scan_v1_slots(&r1)?.is_empty());
    assert!(scan_v1_slots(&r2)?.is_empty());

    // Both r1 and r2 checkpoint cleanly in exact original order with 0 residual overrides.
    assert_eq!(r1.checkpoint(16)?, 8);
    assert_eq!(r2.checkpoint(16)?, 8);
    assert_eq!(count_slot_override_keys(&r1)?, 0);
    assert_eq!(count_slot_override_keys(&r2)?, 0);
    for (idx, (key, _)) in seeded.iter().enumerate() {
        let seq = (idx + 1) as u64;
        let e1 = decode_s3_object_event(
            &r1.pool()
                .raw_store()
                .get(&encode_s3_event_key(seq))?
                .unwrap(),
        )?;
        let e2 = decode_s3_object_event(
            &r2.pool()
                .raw_store()
                .get(&encode_s3_event_key(seq))?
                .unwrap(),
        )?;
        assert_eq!(e1.key, *key);
        assert_eq!(e2.key, *key);
        assert_eq!(e1.owner, S3EventOwner::Unverified);
        assert_eq!(e2.owner, S3EventOwner::Unverified);
    }

    coord1.shutdown();
    Ok(())
}

#[test]
fn follower_missing_v1_append_catches_up_before_stamp() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let (_, primary) = open_rt(dir.path(), "primary", limits.clone())?;
    let (follower_path, follower) = open_rt(dir.path(), "follower", limits.clone())?;
    let seeded = seed_v1_entries(&primary, 1, 1, 1)?;
    follower.set_follower_mode();
    let (group, leader, replica) = (grp_id(81), rep_id(1), rep_id(2));
    let term = AuthorityTerm(1);
    let follower_log_path = dir.path().join("follower-log");
    let applier = Arc::new(ReplicaApplier::new(
        group,
        replica,
        follower.clone(),
        Arc::new(ReplState::new(follower.pool().raw_store())),
        Arc::new(CatchupLog::open(
            follower_log_path,
            follower.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let peer = TogglePeer::new(applier.clone());
    peer.set_offline(true);
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, leader, term),
        vec![QuorumPeer {
            replica,
            node: "follower".into(),
            client: peer.clone(),
        }],
        Arc::new(ReplState::new(primary.pool().raw_store())),
        ReplicatedLog::new(
            group,
            leader,
            &(primary.clone() as Arc<dyn ApprovalApplyPort>),
            Arc::new(CatchupLog::open(
                dir.path().join("primary-log"),
                primary.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?,
    )?;
    primary.attach_quorum(coord.clone())?;
    assert_eq!(follower.last_order(), 0);
    peer.set_offline(false);
    assert_eq!(
        applier.stamp_descriptor_format(StampDescriptorFormatRequest {
            group,
            term,
            leader,
            shard_id: 0,
            through_order: 1,
        })?,
        StampDescriptorFormatReply::LogBehind {
            term,
            committed_order: 0
        },
    );
    assert!(!follower.is_s3_descriptor_v2_stamped()?);

    // The initial supersede sees SlotMissing. The stamp round ships the original committed
    // append, which must project while v1 is still readable. The heal round then replaces it.
    let report = primary.migrate_s3_descriptors()?;
    assert_eq!(report.superseded, 1);
    assert!(report.stamped);
    assert!(follower.is_s3_descriptor_v2_stamped()?);
    assert_eq!(follower.projected_order(), 1);
    assert!(scan_v1_slots(&follower)?.is_empty());
    coord.shutdown();
    drop(primary);
    drop(coord);
    drop(peer);
    drop(applier);
    drop(follower);

    let reopened = Runtime::open(&[follower_path], limits)?;
    reopened
        .pool()
        .metadata
        .attach_s3_event_subscribers(Arc::new(FixedSubscriber(BUCKET_DS)));
    assert!(reopened.is_s3_descriptor_v2_stamped()?);
    assert_eq!(reopened.project_through(1)?, 1);
    assert_eq!(reopened.checkpoint(16)?, 1);
    assert_eq!(count_slot_override_keys(&reopened)?, 0);
    let event = reopened
        .pool()
        .raw_store()
        .get(&encode_s3_event_key(1))?
        .unwrap();
    assert_eq!(decode_s3_object_event(&event)?.key, seeded[0].0);
    Ok(())
}
