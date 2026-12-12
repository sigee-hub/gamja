//! Deterministic Primary -> Follower catalog replication, refresh interleaving, and live
//! promotion proofs for the single `control.epoch` change signal (#893).

use super::{
    Catalog,
    active::{ContainerRecord, ControlRecord, container_key, encode},
    kv_store::{CONTROL_KEY, put_kv},
};
use contracts::{
    containers::{Container, Directory, Kind, UploadActivity},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{DatasetId, Error, Result};
use pool::approval::{Owner, Runtime};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use volume::Limits;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

/// Drives `Runtime::dispatch_batch` until dropped, like the agent's approval workers.
struct Dispatch {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Dispatch {
    fn start(runtime: &Arc<Runtime>) -> Self {
        let (stop, rt) = (Arc::new(AtomicBool::new(false)), Arc::clone(runtime));
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                if rt.dispatch_batch(Duration::from_millis(5)).is_err() {
                    break;
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Dispatch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

const GROUP: ReplicaGroupId = ReplicaGroupId([0x93; 16]);
const PRIMARY: ReplicaId = ReplicaId([1; 16]);
const FOLLOWER: ReplicaId = ReplicaId([2; 16]);

fn open_owner(dir: &Path, name: &str) -> Result<Arc<Owner>> {
    let image = dir.join(format!("{name}.img"));
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        Limits::default(),
    )?);
    Ok(Arc::new(Owner::open_for_serving(
        &[image],
        Limits::default(),
    )?))
}

fn open_catalog(owner: &Arc<Owner>) -> Result<Arc<Catalog>> {
    let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(Arc::clone(
        owner,
    ))?);
    let config = toml::from_str("devices = []").unwrap();
    Catalog::open(
        Arc::clone(owner),
        router,
        &config,
        None,
        Arc::new(NoUploads),
    )
}

fn catchup(dir: &Path, name: &str, owner: &Owner) -> Result<Arc<CatchupLog>> {
    Ok(Arc::new(CatchupLog::open(
        dir.join(name),
        owner.raw_store(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?))
}

/// A Tier 1 Primary whose catalog writes replicate to a live Follower catalog.
struct Pair {
    _dir: tempfile::TempDir,
    primary: Arc<Catalog>,
    follower: Arc<Catalog>,
    follower_owner: Arc<Owner>,
    applier: Arc<ReplicaApplier>,
    coordinator: Arc<QuorumCoordinator>,
    dispatch: Option<Dispatch>,
}

impl Pair {
    fn open() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (p_owner, f_owner) = (open_owner(dir.path(), "p")?, open_owner(dir.path(), "f")?);
        f_owner.runtime().set_follower_mode();
        let f_rt = Arc::clone(f_owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let f_state = Arc::new(ReplState::new(f_owner.raw_store()));
        let f_log = catchup(dir.path(), "f-cl", &f_owner)?;
        let applier = Arc::new(ReplicaApplier::new(GROUP, FOLLOWER, f_rt, f_state, f_log)?);
        let p_rt = Arc::clone(p_owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let p_log = ReplicatedLog::new(
            GROUP,
            PRIMARY,
            &p_rt,
            catchup(dir.path(), "p-cl", &p_owner)?,
        )?;
        let peer = QuorumPeer {
            replica: FOLLOWER,
            node: "follower".into(),
            client: applier.clone(),
        };
        let config = QuorumConfig::new(GROUP, PRIMARY, AuthorityTerm(1));
        let p_state = Arc::new(ReplState::new(p_owner.raw_store()));
        let coordinator = QuorumCoordinator::new(config, vec![peer], p_state, p_log)?;
        p_owner.runtime().attach_quorum(coordinator.clone())?;
        let dispatch = Some(Dispatch::start(p_owner.runtime()));
        let primary = open_catalog(&p_owner)?;
        let mut pair = Self {
            follower: Arc::clone(&primary),
            primary,
            follower_owner: f_owner,
            applier,
            coordinator,
            dispatch,
            _dir: dir,
        };
        pair.replicate()?;
        pair.follower = open_catalog(&pair.follower_owner)?;
        Ok(pair)
    }

    /// Deliver the Primary's committed order to the Follower, as its next replicated batch would.
    fn replicate(&self) -> Result<()> {
        self.applier
            .replicated_log()
            .commit_through(self.coordinator.committed_order())
            .map(drop)
    }

    /// One Primary `CatalogKv::commit` of `record`, replicated to the Follower.
    fn commit_on_primary(
        &self,
        record: &ContainerRecord,
        with_index: bool,
    ) -> Result<ControlRecord> {
        let k = container_key(record.container.kind, &record.container.name);
        let bytes = encode(record)?;
        let committed = self.primary.records.commit(|_| {
            let mut changes = vec![put_kv(k.clone(), bytes)];
            if with_index {
                changes.push(put_kv(format!("active/{k}"), k.clone().into_bytes()));
            }
            Ok(changes)
        })?;
        self.replicate()?;
        Ok(committed)
    }

    /// Kill the Primary and promote the Follower live at term 2 (Tier 1 automatic failover).
    fn fail_over(&mut self) -> Result<Dispatch> {
        self.dispatch = None;
        self.coordinator.shutdown();
        let term = AuthorityTerm(2);
        self.applier.promote_to_term(term, 0)?;
        let coord = self
            .applier
            .assume_leadership(QuorumConfig::new(GROUP, FOLLOWER, term), Vec::new())?;
        let _ = self.follower_owner.runtime().replace_quorum(coord)?;
        assert!(!self.follower_owner.runtime().is_follower());
        Ok(Dispatch::start(self.follower_owner.runtime()))
    }
}

fn creating_bucket(name: &str, dataset: u64) -> ContainerRecord {
    ContainerRecord {
        container: Container {
            kind: Kind::Bucket,
            name: name.into(),
            id: name.into(),
            dataset,
            revision: 2,
            slot: 0,
            read_only: false,
            creation_token: None,
        },
        phase: "creating".into(),
        uid: 0,
        gid: 0,
        mode: 0o755,
    }
}

fn control_epoch(catalog: &Catalog) -> Result<u64> {
    let raw = catalog.records.load(CONTROL_KEY)?.ok_or(Error::NotFound)?;
    Ok(super::active::decode::<ControlRecord>(&raw)?.epoch)
}

#[test]
fn follower_refresh_between_creating_and_active_then_promotion_resolves_bucket() -> Result<()> {
    let mut pair = Pair::open()?;
    let mut record = creating_bucket("photos", (1 << 63) + 7);

    // 1. Primary `create()` commit #1: `creating` + active index, replicated.
    pair.commit_on_primary(&record, true)?;
    // 2. Follower maintenance refresh lands between the two create commits: it skips the
    //    `creating` record and caches the epoch it saw.
    assert!(pair.follower.containers(Kind::Bucket)?.is_empty());
    assert!(matches!(
        pair.follower.bucket("photos"),
        Err(Error::NotFound)
    ));
    assert_eq!(pair.follower.stale_control_epoch()?, None);
    // 3. Primary `create()` commit #2: `creating -> active` advances `control.epoch` atomically.
    record.phase = "active".into();
    let activated = pair.commit_on_primary(&record, false)?;
    assert_eq!(control_epoch(&pair.follower)?, activated.epoch);
    assert_eq!(pair.follower.stale_control_epoch()?, Some(activated.epoch));
    assert_eq!(pair.follower.bucket("photos")?, DatasetId((1 << 63) + 7));

    // 4. Kill the Primary; the promoted Follower serves the bucket with no extra write.
    let _dispatch = pair.fail_over()?;
    assert_eq!(pair.follower.bucket("photos")?, DatasetId((1 << 63) + 7));
    assert_eq!(control_epoch(&pair.follower)?, activated.epoch);
    Ok(())
}

#[test]
fn crashed_create_is_resolved_once_by_the_promoted_primary_without_reload_loops() -> Result<()> {
    let mut pair = Pair::open()?;
    let record = creating_bucket("orphan", (1 << 63) + 7);
    let created = pair.commit_on_primary(&record, true)?;

    // The Primary dies before `creating -> active`: every Follower tick stays a no-op.
    for _ in 0..3 {
        assert!(pair.follower.containers(Kind::Bucket)?.is_empty());
        assert_eq!(pair.follower.stale_control_epoch()?, None);
    }
    assert_eq!(pair.follower.epoch.load(Ordering::Acquire), created.epoch);

    // Promotion rebuilds once as Primary, which completes the pending create.
    let _dispatch = pair.fail_over()?;
    assert!(pair.follower.stale_control_epoch()?.is_some());
    assert_eq!(pair.follower.bucket("orphan")?, DatasetId((1 << 63) + 7));
    assert_eq!(control_epoch(&pair.follower)?, created.epoch + 1);
    // At most one follow-up reload observes the completion commit; then the epoch is settled.
    pair.follower.containers(Kind::Bucket)?;
    assert_eq!(pair.follower.stale_control_epoch()?, None);
    pair.follower.containers(Kind::Bucket)?;
    assert_eq!(
        pair.follower.epoch.load(Ordering::Acquire),
        created.epoch + 1
    );
    Ok(())
}

#[test]
fn every_catalog_write_advances_control_epoch_in_the_same_commit() -> Result<()> {
    let pair = Pair::open()?;
    let before = control_epoch(&pair.primary)?;
    let committed = pair.primary.records.commit(|_| Ok(Vec::new()))?;
    assert_eq!(committed.epoch, before + 1);
    assert_eq!(control_epoch(&pair.primary)?, before + 1);
    // `control` is owned by `CatalogKv::commit`; a caller can never overwrite it directly.
    let smuggled = pair
        .primary
        .records
        .commit(|_| Ok(vec![put_kv(CONTROL_KEY.into(), Vec::new())]));
    assert!(matches!(smuggled, Err(Error::InvalidArgument(_))));
    assert_eq!(control_epoch(&pair.primary)?, before + 1);

    // Public Directory create/delete each advance the epoch once per durable phase change.
    let created = pair.primary.create(contracts::containers::Create {
        kind: Kind::Bucket,
        name: "epochs".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    assert_eq!(control_epoch(&pair.primary)?, before + 3);
    pair.primary
        .delete(Kind::Bucket, "epochs", created.revision)?;
    assert_eq!(control_epoch(&pair.primary)?, before + 4);
    Ok(())
}
