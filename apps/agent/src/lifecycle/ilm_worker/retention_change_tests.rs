//! Regression tests for #1013: a retention view read before a write-authority change or a live
//! shard attachment must never approve an ILM delete after it.
//!
//! Each WORM lock below is durable before the stale view is read. Approval must account for
//! role changes (including mixed-authority intervals) and shard publication, even when no seal
//! commits between the view read and the attempted deletion.

use super::super::IlmTickReport;
use super::retention_tests::{
    KEY, Node, expire_policy, named_image, open_owner, put_expirable, seal_on, seal_req,
};
use crate::{
    lifecycle::{ApprovalWorkers, worm_guard::RetentionView},
    runtime::microstore_routing::MicroStoreObjectRouter,
};
use contracts::{
    controller::{VoteReply, VoteRequest},
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::MediaClass;
use pool::{DiskSpec, IlmPlannedAction, approval::Owner};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};

const GROUP: ReplicaGroupId = ReplicaGroupId([0x13; 16]);

/// One Tier 1 replica of a shared group: its serving owner and consensus applier.
struct Replica {
    id: ReplicaId,
    group: ReplicaGroupId,
    name: &'static str,
    owner: Arc<Owner>,
    applier: Arc<ReplicaApplier>,
}

impl Replica {
    fn open(dir: &Path, name: &'static str, id: u8) -> Result<Self> {
        Self::for_owner(dir, name, id, GROUP, open_owner(&named_image(dir, name)?)?)
    }

    fn for_owner(
        dir: &Path,
        name: &'static str,
        id: u8,
        group: ReplicaGroupId,
        owner: Arc<Owner>,
    ) -> Result<Self> {
        owner.runtime().set_follower_mode();
        let runtime = Arc::clone(owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let applier = Arc::new(ReplicaApplier::new(
            group,
            ReplicaId([id; 16]),
            runtime,
            Arc::new(ReplState::new(owner.raw_store())),
            Arc::new(CatchupLog::open(
                dir.join(format!("{name}-catchup")),
                owner.raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?);
        Ok(Self {
            id: ReplicaId([id; 16]),
            group,
            name,
            owner,
            applier,
        })
    }

    fn peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: self.name.into(),
            client: self.applier.clone(),
        }
    }

    /// Win `term` and install verified Primary leadership over `peers` on this runtime.
    fn promote(&self, term: u64, peers: Vec<QuorumPeer>) -> Result<Arc<QuorumCoordinator>> {
        let term = AuthorityTerm(term);
        self.applier.promote_to_term(term, 0)?;
        let coordinator = self
            .applier
            .assume_leadership(QuorumConfig::new(self.group, self.id, term), peers)?;
        assert!(
            self.owner
                .runtime()
                .replace_quorum(Arc::clone(&coordinator))?
                .is_none()
        );
        assert!(!self.owner.runtime().is_follower());
        Ok(coordinator)
    }

    /// Lose write authority: back to Follower, retiring the term's coordinator.
    fn demote(&self) {
        if let Some(coordinator) = self.owner.runtime().demote_to_follower() {
            coordinator.shutdown();
        }
        assert!(self.owner.runtime().is_follower());
    }

    /// Learn the leader's committed prefix by fetching and verifying entries, not by assuming
    /// that this follower received every batch that reached a majority.
    fn learn(&self, leader: &Replica) -> Result<()> {
        let target = leader.applier.committed_order();
        self.applier.catch_up_from(leader.applier.as_ref())?;
        let committed = self.applier.replicated_log().committed_floor()?;
        assert!(
            committed >= target,
            "learn stopped at {committed}, before {target}"
        );
        Ok(())
    }
}

/// Withhold push delivery starting at a particular order. The follower can still pull the
/// missing entries through the real catch-up path. No worker has to block or race a timer.
struct WithheldAppendPeer {
    applier: Arc<ReplicaApplier>,
    from_order: u64,
}

impl QuorumReplica for WithheldAppendPeer {
    fn replica_id(&self) -> ReplicaId {
        self.applier.replica_id()
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        if batch.last_order() >= self.from_order {
            return Err(Error::OutcomeUnknown(
                "test withheld append delivery".into(),
            ));
        }
        self.applier.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.applier.read_fence(request)
    }

    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        self.applier.request_vote(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.applier.fetch_log(request)
    }
}

fn lock_ids(owner_router: &pool::MicroStoreRouter) -> Result<Vec<String>> {
    Ok(owner_router
        .primary_shard()
        .list_worm_locks()?
        .into_iter()
        .map(|lock| lock.lock_id)
        .collect())
}

#[test]
fn learn_catches_up_withheld_order_three_before_committing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::open(dir.path(), "a", 1)?;
    let b = Replica::open(dir.path(), "b", 2)?;
    let c = Replica::open(dir.path(), "c", 3)?;
    let mut workers = ApprovalWorkers::start(&[(&a.owner, 1), (&b.owner, 1), (&c.owner, 1)])?;
    let delayed_peer = QuorumPeer {
        client: Arc::new(WithheldAppendPeer {
            applier: c.applier.clone(),
            from_order: 3,
        }),
        ..c.peer()
    };
    let a_term1 = a.promote(1, vec![b.peer(), delayed_peer])?;

    // Learning an empty prefix is a no-op.
    c.learn(&a)?;
    assert_eq!(c.applier.last_log().order, 0);
    assert_eq!(c.applier.replicated_log().committed_floor()?, 0);

    let router_a = pool::MicroStoreRouter::for_primary_owner(a.owner.clone())?;
    let router_c = pool::MicroStoreRouter::for_primary_owner(c.owner.clone())?;
    let now_ms = model::time::now_ms();
    for id in ["worm-1", "worm-2"] {
        seal_on(&router_a, id, now_ms)?;
    }
    c.learn(&a)?;
    assert_eq!(a_term1.committed_order(), 2);
    assert_eq!(c.applier.last_log().order, 2);
    assert_eq!(c.applier.replicated_log().committed_floor()?, 2);
    assert_eq!(lock_ids(&router_c)?, ["worm-1", "worm-2"]);

    // A and B form the majority for order 3; C's push append is withheld even if its
    // peer worker runs immediately. The old learn() hit the corruption guard here.
    seal_on(&router_a, "worm-3", now_ms)?;
    assert_eq!(a_term1.committed_order(), 3);
    assert_eq!(b.applier.last_log().order, 3);
    assert_eq!(c.applier.last_log().order, 2);
    assert_eq!(c.applier.replicated_log().committed_floor()?, 2);
    assert_eq!(lock_ids(&router_c)?, ["worm-1", "worm-2"]);

    c.learn(&a)?;
    assert_eq!(c.applier.last_log().order, 3);
    assert_eq!(c.applier.replicated_log().committed_floor()?, 3);
    assert_eq!(lock_ids(&router_c)?, ["worm-1", "worm-2", "worm-3"]);

    // A follower that already holds order 3 can learn it too; a repeated learn is idempotent.
    b.learn(&a)?;
    c.learn(&a)?;
    for replica in [&b, &c] {
        assert_eq!(replica.applier.last_log().order, 3);
        assert_eq!(replica.applier.replicated_log().committed_floor()?, 3);
    }

    a_term1.shutdown();
    workers.shutdown()
}

#[test]
fn expiry_decided_before_failover_rechecks_locks_replicated_while_following() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::open(dir.path(), "a", 1)?;
    let b = Replica::open(dir.path(), "b", 2)?;
    let c = Replica::open(dir.path(), "c", 3)?;
    let mut workers = ApprovalWorkers::start(&[(&a.owner, 1), (&b.owner, 1), (&c.owner, 1)])?;

    // Term 1: A leads B and C; the bucket and an expirable object replicate to both.
    a.promote(1, vec![b.peer(), c.peer()])?;
    let node_a = Node::serve(Arc::clone(&a.owner))?;
    let dataset = node_a.dataset()?;
    let (before, now_ms) = put_expirable(&node_a, &dataset)?;
    b.learn(&a)?;
    c.learn(&a)?;
    let ilm = node_a.ilm(node_a.objects.clone())?;

    // A is partitioned. B wins term 2 with C and seals a lock over the bucket; A, still holding
    // its term-1 authority, has not seen it.
    b.promote(2, vec![c.peer()])?;
    let router_b = Arc::new(pool::MicroStoreRouter::for_primary_owner(Arc::clone(
        &b.owner,
    ))?);
    router_b
        .primary_shard()
        .worm_lock_store()
        .seal_worm_snapshot(&seal_req("worm-term-2", now_ms))?;
    c.learn(&b)?;

    // A's expiry batch reads its retention view under term-1 authority: no lock yet.
    let mut stale = RetentionView::read(&node_a.router, now_ms)?;
    assert!(stale.planning_locks().is_empty());
    assert!(lock_ids(&node_a.router)?.is_empty());

    // A is deposed, follows B and receives the replicated WORM lock, then regains write
    // authority at term 3. No seal ran after the view was read.
    a.demote();
    a.learn(&b)?;
    assert_eq!(lock_ids(&node_a.router)?, ["worm-term-2"]);
    b.demote();
    let a_term3 = a.promote(3, vec![b.peer(), c.peer()])?;

    // The surviving term-1 decision must not approve the delete.
    let mut report = IlmTickReport::default();
    ilm.execute_expirations(
        &expire_policy(),
        &dataset,
        &[IlmPlannedAction {
            dataset_id: dataset.dataset_id.0,
            key: KEY.into(),
            rule_id: "expire-old".into(),
            age_days: 40,
            size_bytes: before.size,
        }],
        &BTreeMap::from([(KEY.to_owned(), before.version)]),
        &mut stale,
        &mut report,
    )?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node_a.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );

    // The next sweep under term 3 still keeps the entry.
    let report = ilm.tick_at(now_ms, None)?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");

    a_term3.shutdown();
    workers.shutdown()
}

#[test]
fn expiry_fails_closed_while_a_sibling_shard_follows_and_projects_retention() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut node = Node::open(&named_image(dir.path(), "mixed-primary")?)?;
    // Pin the object dataset on shard 0 before attaching the other three shards.
    let dataset = node.dataset()?;
    for (name, disk_id) in [
        ("mixed-retention", "disk-01"),
        ("mixed-secondary-2", "disk-02"),
        ("mixed-secondary-3", "disk-03"),
    ] {
        node.router.add_disk(DiskSpec {
            disk_id: disk_id.into(),
            control_path: named_image(dir.path(), name)?,
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })?;
    }
    let shards = node.router.shards();
    assert_eq!(shards.len(), 4);
    assert_eq!(
        node.router.shard_for_dataset(dataset.dataset_id).shard_id,
        0
    );
    node.objects = Arc::new(MicroStoreObjectRouter::new(Arc::clone(&node.router)));

    // The receiving node has four independent Primary lanes, as in a multi-shard deployment.
    // The retention lane has two additional replicas; the unrelated lanes use a local quorum.
    let local: Vec<Replica> = [
        ("mixed-a0", ReplicaGroupId([0x10; 16])),
        ("mixed-a1", GROUP),
        ("mixed-a2", ReplicaGroupId([0x12; 16])),
        ("mixed-a3", ReplicaGroupId([0x14; 16])),
    ]
    .into_iter()
    .zip(shards.iter())
    .map(|((name, group), shard)| {
        Replica::for_owner(dir.path(), name, 1, group, Arc::clone(&shard.owner))
    })
    .collect::<Result<_>>()?;
    drop(shards);
    let a = &local[1];
    let b = Replica::open(dir.path(), "mixed-b1", 2)?;
    let c = Replica::open(dir.path(), "mixed-c1", 3)?;
    let owners: Vec<_> = local
        .iter()
        .chain([&b, &c])
        .map(|replica| (replica.owner.as_ref(), 1))
        .collect();
    let mut workers = ApprovalWorkers::start(&owners)?;
    let a0_term1 = local[0].promote(1, vec![])?;
    a.promote(1, vec![b.peer(), c.peer()])?;
    let a2_term1 = local[2].promote(1, vec![])?;
    let a3_term1 = local[3].promote(1, vec![])?;

    let (before, now_ms) = put_expirable(&node, &dataset)?;
    let ilm = node.ilm(node.objects.clone())?;

    // Only shard 1 loses authority. Shard 0 still accepts the routed object deletion.
    a.demote();
    b.promote(2, vec![c.peer()])?;
    let mut req = seal_req("worm-mixed-term-2", now_ms);
    req.target.scope = "*".into();
    let router_b = pool::MicroStoreRouter::for_primary_owner(Arc::clone(&b.owner))?;
    router_b
        .primary_shard()
        .worm_lock_store()
        .seal_worm_snapshot(&req)?;
    c.learn(&b)?;
    assert!(a.owner.runtime().is_follower());
    local[0].owner.runtime().require_writable()?;
    local[2].owner.runtime().require_writable()?;
    local[3].owner.runtime().require_writable()?;

    // Read the view *during* mixed authority. It knows nothing about the remote lock yet.
    let mut stale = RetentionView::read(&node.router, now_ms)?;
    assert!(stale.planning_locks().is_empty());
    let actions = [IlmPlannedAction {
        dataset_id: dataset.dataset_id.0,
        key: KEY.into(),
        rule_id: "expire-old".into(),
        age_days: 40,
        size_bytes: before.size,
    }];
    let versions = BTreeMap::from([(KEY.to_owned(), before.version)]);
    let policy = expire_policy();
    let mut report = IlmTickReport::default();
    // Approval is unavailable both before catch-up and after it, while the lock-holding lane
    // is still a Follower. No local role change or seal brackets the follower projection.
    for caught_up in [false, true] {
        if caught_up {
            a.learn(&b)?;
            assert_eq!(
                node.router.shard_by_id(1).unwrap().list_worm_locks()?[0].lock_id,
                "worm-mixed-term-2"
            );
        }
        assert!(matches!(
            ilm.execute_expirations(
                &policy,
                &dataset,
                &actions,
                &versions,
                &mut stale,
                &mut report,
            ),
            Err(Error::Conflict(_))
        ));
        assert_eq!(report.expired_objects, 0, "{report:?}");
        assert_eq!(
            node.objects.head_object(dataset.dataset_id, KEY)?.version,
            before.version
        );
    }

    // Once shard 1 returns to Primary, the same stale view must refresh and recognize the lock.
    b.demote();
    let a_term3 = a.promote(3, vec![b.peer(), c.peer()])?;
    ilm.execute_expirations(
        &policy,
        &dataset,
        &actions,
        &versions,
        &mut stale,
        &mut report,
    )?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );
    let report = ilm.tick_at(now_ms, None)?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");

    a_term3.shutdown();
    a0_term1.shutdown();
    a2_term1.shutdown();
    a3_term1.shutdown();
    workers.shutdown()
}

#[test]
fn shard_attached_after_evaluation_contributes_its_durable_locks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = Node::open(&named_image(dir.path(), "ilm-attach")?)?;
    let dataset = node.dataset()?;
    let (before, now_ms) = put_expirable(&node, &dataset)?;

    // An existing store already holding a durable lock over the bucket, not yet mounted.
    let attached = dir.path().join("attached.img");
    pool::Pool::create_image(&attached, 32 << 20, volume::Limits::default())?
        .worm_lock_store()
        .seal_worm_snapshot(&seal_req("worm-on-attached-disk", now_ms))?;

    // The tick reads its retention view before listing; the disk is attached live right after
    // listing, so its locks are absent from that view.
    let router = Arc::clone(&node.router);
    let added = Arc::new(Mutex::new(Vec::new()));
    let added_ids = Arc::clone(&added);
    let ilm = node.ilm_with_hook(Box::new(move || {
        *added_ids.lock() = router.add_disk(DiskSpec {
            disk_id: "disk-attached".into(),
            control_path: attached,
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })?;
        Ok(())
    }))?;
    let report = ilm.tick_at(now_ms, None)?;

    assert_eq!(added.lock().len(), 1);
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );
    Ok(())
}
