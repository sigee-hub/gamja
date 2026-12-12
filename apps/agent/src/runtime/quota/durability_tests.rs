//! Deterministic durability, failure-atomicity, concurrent-convergence, retirement-residual,
//! bootstrap, and promotion regression tests for #1014.

use super::AgentQuotaRuntime;
use crate::{
    catalog::Catalog,
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole},
    lifecycle::{ApprovalWorkers, ReplicationCluster, ReplicationOpenParams},
    runtime::microstore_routing::MicroStoreObjectRouter,
};
use contracts::{
    MAX_OBJECT_BATCH,
    agent::{PromotePeer, PromoteTermRequest},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{FileKind, FileSetAttributes, FilesIoPort, FilesMetaPort, ROOT_INODE},
    ops::{QuotaRule, TenantQuota, quota_dataset_bytes_key},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard, PrimaryMicroStoreSpec};
use std::{
    collections::{BTreeSet, VecDeque},
    io::Cursor,
    path::{Path, PathBuf},
    sync::{Arc, Barrier, atomic::AtomicU32},
};
use tempfile::TempDir;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct MultiShardEnv {
    quota: Arc<AgentQuotaRuntime>,
    catalog: Arc<Catalog>,
    router: Arc<MicroStoreRouter>,
    owner: Arc<pool::approval::Owner>,
    workers: ApprovalWorkers,
    _dir: Option<TempDir>,
}

impl MultiShardEnv {
    fn open_in(dir: &Path, shard_count: usize, create: bool) -> Result<Self> {
        let limits = volume::Limits::default();
        let primary_img = dir.join("primary.img");
        if create {
            drop(pool::Pool::create_image(
                &primary_img,
                32 << 20,
                limits.clone(),
            )?);
        }
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let extra_disks: Vec<DiskSpec> = (1..shard_count)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(
            PrimaryMicroStoreSpec {
                config: MicroStoreConfig {
                    limits,
                    ..MicroStoreConfig::default()
                },
                primary_owner: Arc::clone(&owner),
                primary_disk_id: "disk-0".into(),
                primary_media_class: MediaClass::Nvme,
                extra_disks,
                image_capacity: 16 << 20,
                fabric: Some(fabric),
            },
        )?);
        assert_eq!(router.shards().len(), shard_count);
        let shards_guard = router.shards();
        let specs: Vec<(&pool::approval::Owner, usize)> =
            shards_guard.iter().map(|s| (s.owner.as_ref(), 2)).collect();
        let workers = ApprovalWorkers::start(&specs)?;
        drop(shards_guard);

        let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        cfg.datasets.buckets_enabled = true;
        cfg.datasets.shares_enabled = true;
        let catalog = Catalog::open(
            Arc::clone(&owner),
            Arc::clone(&router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let quota = Arc::new(AgentQuotaRuntime::new(
            Arc::clone(&router),
            Arc::clone(&catalog),
        )?);
        Ok(Self {
            quota,
            catalog,
            router,
            owner,
            workers,
            _dir: None,
        })
    }

    fn create(shard_count: usize) -> Result<(Self, TempDir)> {
        let dir = TempDir::new()?;
        let env = Self::open_in(dir.path(), shard_count, true)?;
        Ok((env, dir))
    }

    fn create_owned(shard_count: usize) -> Result<Self> {
        let (mut env, dir) = Self::create(shard_count)?;
        env._dir = Some(dir);
        Ok(env)
    }

    fn create_bucket_with_rev(&self, name: &str) -> Result<(DatasetId, u64)> {
        let c = self.catalog.create(Create {
            kind: ContainerKind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        Ok((DatasetId(c.dataset), c.revision))
    }

    fn create_bucket(&self, name: &str) -> Result<DatasetId> {
        Ok(self.create_bucket_with_rev(name)?.0)
    }

    fn create_share(&self, name: &str) -> Result<DatasetId> {
        let c = self.catalog.create(Create {
            kind: ContainerKind::Share,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        Ok(DatasetId(c.dataset))
    }

    /// Wait until the background approval workers have checkpointed every pending record
    /// (a concurrent manual checkpoint would race them and fail with "busy").
    fn checkpoint_all(&self) -> Result<()> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        for shard in self.router.healthy_shards() {
            while !shard.runtime().pending_status()?.is_empty() {
                assert!(std::time::Instant::now() < deadline, "checkpoint stalled");
                shard
                    .runtime()
                    .wait_checkpoint(std::time::Duration::from_millis(20));
            }
        }
        Ok(())
    }

    fn shutdown(self) -> Result<()> {
        let Self {
            quota,
            catalog,
            router,
            owner,
            mut workers,
            _dir,
        } = self;
        drop(quota);
        drop(catalog);
        drop(router);
        drop(owner);
        workers.shutdown()?;
        drop(_dir);
        Ok(())
    }
}

fn scan_bucket_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    let objects = shard.user_objects();
    let mut total = 0u64;
    let mut after: Option<String> = None;
    loop {
        let page = objects.list_objects(dataset, "", after.as_deref(), MAX_OBJECT_BATCH)?;
        if page.objects.is_empty() {
            break;
        }
        for obj in &page.objects {
            total = total.saturating_add(obj.size);
        }
        after = page.next_cursor;
        if after.is_none() {
            break;
        }
    }
    Ok(total)
}

fn scan_share_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    let files = shard.filesystem(dataset, false)?;
    let mut total = 0u64;
    let mut seen = BTreeSet::new();
    let mut dirs = VecDeque::from([ROOT_INODE]);
    while let Some(dir) = dirs.pop_front() {
        let mut cookie = 0u64;
        loop {
            let page = files.readdir_plus(dir, cookie, 64).map_err(Error::from)?;
            for entry in &page.entries {
                let attrs = match &entry.attrs {
                    Some(a) => a.clone(),
                    None => files.getattr(entry.inode).map_err(Error::from)?,
                };
                match attrs.kind {
                    FileKind::File if attrs.nlink > 0 && seen.insert(attrs.inode) => {
                        total = total.saturating_add(attrs.size);
                    }
                    FileKind::Directory => dirs.push_back(attrs.inode),
                    _ => {}
                }
            }
            if page.eof || page.entries.is_empty() {
                break;
            }
            cookie = page.entries.last().map_or(0, |e| e.cookie);
        }
    }
    Ok(total)
}

#[test]
fn crash_after_owner_commit_before_memory_update_recovers_exact_usage_for_objects_and_files()
-> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let bucket_ds = env.create_bucket("crash-bucket")?;
    let share_ds = env.create_share("crash-share")?;

    // Mutate directly through the owning shards WITHOUT calling AgentQuotaRuntime::refresh_after_commit,
    // simulating a process crash immediately after owner commit and before memory update.
    let bucket_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let objects = bucket_shard.user_objects();
    // 1. Approval-journal OBJ2 put (+300), overwrite larger (+200 => 500), streaming COW put (+700 => 1200)
    objects.put_object_bytes(bucket_ds, "k1", &vec![b'a'; 300], ObjectCondition::Any, &[])?;
    objects.put_object_bytes(bucket_ds, "k1", &vec![b'b'; 500], ObjectCondition::Any, &[])?;
    let mut stream = Cursor::new(vec![b'c'; 700]);
    objects.put_object(bucket_ds, "k2", &mut stream, ObjectCondition::Any, &[])?;
    // 2. Rename k2 -> k3 overwriting k3 (+400 first, then rename frees k3's 400 => 1200)
    objects.put_object_bytes(bucket_ds, "k3", &vec![b'd'; 400], ObjectCondition::Any, &[])?;
    objects.rename_object(bucket_ds, "k2", "k3")?;
    // 3. Delete k1 (-500 => 700), plus one trailing OBJ2 put (+123 => 823) left uncheckpointed.
    objects.delete_object(bucket_ds, "k1", ObjectCondition::Any)?;
    objects.put_object_bytes(bucket_ds, "k4", &[b'e'; 123], ObjectCondition::Any, &[])?;

    // Share mutations directly on owner without memory update:
    let share_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let files = share_shard.filesystem(share_ds, true)?;
    let f1 = files
        .create(
            ROOT_INODE,
            "f1",
            FileKind::File,
            &FileSetAttributes {
                size: Some(256),
                ..Default::default()
            },
            None,
        )
        .map_err(Error::from)?;
    files.write(f1, 200, &[b'x'; 200]).map_err(Error::from)?; // size 256 -> 400
    let f2 = files
        .create(
            ROOT_INODE,
            "f2",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files.write(f2, 0, &vec![b'y'; 500]).map_err(Error::from)?; // size 0 -> 500 (total 900)
    files
        .setattr(
            f2,
            &FileSetAttributes {
                size: Some(150),
                ..Default::default()
            },
        )
        .map_err(Error::from)?; // shrink 500 -> 150 (total 550)
    let f3 = files
        .create(
            ROOT_INODE,
            "f3",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files.write(f3, 0, &[b'z'; 90]).map_err(Error::from)?; // total 640
    files.remove(ROOT_INODE, "f3").map_err(Error::from)?; // back to 550

    // Verify in-memory quota runtime is STILL stale (0) because memory update never ran.
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 0);
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), 0);

    let expected_bucket = scan_bucket_bytes(&bucket_shard, bucket_ds)?;
    let expected_share = scan_share_bytes(&share_shard, share_ds)?;
    assert_eq!(expected_bucket, 823);
    assert_eq!(expected_share, 550);

    // Drop handles (simulating crash/restart) and reopen from disk.
    drop(files);
    drop(share_shard);
    drop(objects);
    drop(bucket_shard);
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(
        reopened.quota.tracked_dataset_bytes(bucket_ds),
        expected_bucket
    );
    assert_eq!(
        reopened.quota.tracked_dataset_bytes(share_ds),
        expected_share
    );
    assert_eq!(
        reopened
            .router
            .shard_for_dataset_healthy(bucket_ds)?
            .durable_dataset_bytes(bucket_ds)?,
        Some(expected_bucket)
    );
    assert_eq!(
        reopened
            .router
            .shard_for_dataset_healthy(share_ds)?
            .durable_dataset_bytes(share_ds)?,
        Some(expected_share)
    );

    // Checkpoint and verify exact equality persists after checkpoint too.
    reopened.checkpoint_all()?;
    assert_eq!(
        reopened
            .router
            .shard_for_dataset_healthy(bucket_ds)?
            .durable_dataset_bytes(bucket_ds)?,
        Some(expected_bucket)
    );
    assert_eq!(
        reopened
            .router
            .shard_for_dataset_healthy(share_ds)?
            .durable_dataset_bytes(share_ds)?,
        Some(expected_share)
    );
    reopened.shutdown()?;
    drop(dir);
    Ok(())
}

#[test]
fn injected_accounting_failure_commits_neither_payload_nor_counter() -> Result<()> {
    let env = MultiShardEnv::create_owned(4)?;
    let bucket_ds = env.create_bucket("fault-bucket")?;
    let share_ds = env.create_share("fault-share")?;

    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let b_key = quota_dataset_bytes_key(bucket_ds);
    let s_key = quota_dataset_bytes_key(share_ds);

    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    let files = env
        .quota
        .wrap_files(share_ds, s_shard.files_port(share_ds, true)?);

    // Seed one baseline object (100 bytes) and one baseline file (128 bytes).
    objects.put_object_bytes(bucket_ds, "seed", &[1u8; 100], ObjectCondition::Any, &[])?;
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 100);
    let seed_inode = files
        .create(
            ROOT_INODE,
            "seed.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files
        .write(seed_inode, 0, &[2u8; 128])
        .map_err(Error::from)?;
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), 128);
    // Let the background checkpoint materialize the seed records first: an armed failure is
    // consumed by the next guarded staging for its key, which must be the injected mutation.
    env.checkpoint_all()?;

    // 1. Inject failure on OBJ2 put_object_bytes: neither object nor counter commits.
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    assert!(
        objects
            .put_object_bytes(
                bucket_ds,
                "fail-obj2",
                &vec![9u8; 250],
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    assert!(matches!(
        objects.head_object(bucket_ds, "fail-obj2"),
        Err(Error::NotFound)
    ));
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(100));
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 100);

    // 2. Inject failure on streaming COW put_object: neither object nor counter commits.
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    let mut body = Cursor::new(vec![8u8; 400]);
    assert!(
        objects
            .put_object(bucket_ds, "fail-cow", &mut body, ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(matches!(
        objects.head_object(bucket_ds, "fail-cow"),
        Err(Error::NotFound)
    ));
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(100));

    // 3. Inject failure on delete_object: seed object MUST remain intact and counter stays 100.
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    assert!(
        objects
            .delete_object(bucket_ds, "seed", ObjectCondition::Any)
            .is_err()
    );
    assert_eq!(objects.head_object(bucket_ds, "seed")?.size, 100);
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(100));

    // 4. Inject failure on approved Files::write: file size stays 128 and counter stays 128.
    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(files.write(seed_inode, 128, &vec![3u8; 256]).is_err());
    assert_eq!(files.getattr(seed_inode).map_err(Error::from)?.size, 128);
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(128));

    // 5. Inject failure on COW Files::setattr grow: file size stays 128 and counter stays 128.
    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(
        files
            .setattr(
                seed_inode,
                &FileSetAttributes {
                    size: Some(1024),
                    ..Default::default()
                },
            )
            .is_err()
    );
    assert_eq!(files.getattr(seed_inode).map_err(Error::from)?.size, 128);
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(128));

    // 6. Inject failure on Files::remove: file remains present and counter stays 128.
    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(files.remove(ROOT_INODE, "seed.bin").is_err());
    assert_eq!(
        files.lookup(ROOT_INODE, "seed.bin").map_err(Error::from)?,
        seed_inode
    );
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(128));

    // Subsequent un-injected mutations succeed cleanly.
    objects.put_object_bytes(bucket_ds, "ok", &[4u8; 50], ObjectCondition::Any, &[])?;
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(150));
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 150);

    pool::clear_guarded_counter_failures(b_shard.store_id());
    pool::clear_guarded_counter_failures(s_shard.store_id());
    drop(files);
    drop(objects);
    drop(s_shard);
    drop(b_shard);
    env.shutdown()?;
    Ok(())
}

#[test]
fn concurrent_writers_property_converges_to_exact_metadata_sum() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let bucket_ds = env.create_bucket("prop-bucket")?;
    let share_ds = env.create_share("prop-share")?;

    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let files = env
        .quota
        .wrap_files(share_ds, s_shard.files_port(share_ds, true)?);
    drop(s_shard);

    // 6 concurrent threads hammering one bucket with mixed OBJ2 puts, COW streaming puts,
    // overwrites, deletes, and renames.
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let objects = Arc::clone(&objects);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<()> {
            let mut rng =
                0x9e37_79b9_7f4a_7c15u64 ^ (tid as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let mut next_u64 = || {
                rng ^= rng >> 12;
                rng ^= rng << 25;
                rng ^= rng >> 27;
                rng.wrapping_mul(0x2545_f491_4f6c_dd1d)
            };
            barrier.wait();
            for _ in 0..30 {
                let op = next_u64() % 10;
                let key = format!("k-{}", next_u64() % 12);
                let size = ((next_u64() % 1024) + 1) as usize;
                match op {
                    0..=4 => {
                        let _ = objects.put_object_bytes(
                            bucket_ds,
                            &key,
                            &vec![tid as u8; size],
                            ObjectCondition::Any,
                            &[],
                        );
                    }
                    5..=6 => {
                        let mut cur = Cursor::new(vec![tid as u8; size]);
                        let _ = objects.put_object(
                            bucket_ds,
                            &key,
                            &mut cur,
                            ObjectCondition::Any,
                            &[],
                        );
                    }
                    7..=8 => {
                        let _ = objects.delete_object(bucket_ds, &key, ObjectCondition::Any);
                    }
                    _ => {
                        let dst = format!("k-{}", next_u64() % 12);
                        let _ = objects.rename_object(bucket_ds, &key, &dst);
                    }
                }
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join().expect("bucket worker panicked")?;
    }

    // 6 concurrent threads hammering one share with creates, approved/COW writes, truncates,
    // removes, and renames.
    let barrier = Arc::new(Barrier::new(threads));
    let mut f_handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let files = Arc::clone(&files);
        let barrier = Arc::clone(&barrier);
        f_handles.push(std::thread::spawn(move || -> Result<()> {
            let mut rng =
                0xd1b5_4a32_d192_ed03u64 ^ (tid as u64 + 1).wrapping_mul(0x94d0_49bb_1331_11eb);
            let mut next_u64 = || {
                rng ^= rng >> 12;
                rng ^= rng << 25;
                rng ^= rng >> 27;
                rng.wrapping_mul(0x2545_f491_4f6c_dd1d)
            };
            barrier.wait();
            for _ in 0..24 {
                let name = format!("f-{}", next_u64() % 8);
                match next_u64() % 5 {
                    0 => {
                        let init = (next_u64() % 300) + 1;
                        let _ = files.create(
                            ROOT_INODE,
                            &name,
                            FileKind::File,
                            &FileSetAttributes {
                                size: Some(init),
                                ..Default::default()
                            },
                            None,
                        );
                    }
                    1..=2 => {
                        if let Ok(inode) = files.lookup(ROOT_INODE, &name) {
                            let off = next_u64() % 512;
                            let len = ((next_u64() % 256) + 1) as usize;
                            let _ = files.write(inode, off, &vec![tid as u8; len]);
                        }
                    }
                    3 => {
                        if let Ok(inode) = files.lookup(ROOT_INODE, &name) {
                            let new_sz = next_u64() % 600;
                            let _ = files.setattr(
                                inode,
                                &FileSetAttributes {
                                    size: Some(new_sz),
                                    ..Default::default()
                                },
                            );
                        }
                    }
                    _ => {
                        let _ = files.remove(ROOT_INODE, &name);
                    }
                }
            }
            Ok(())
        }));
    }
    for h in f_handles {
        h.join().expect("share worker panicked")?;
    }

    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let bucket_sum = scan_bucket_bytes(&b_shard, bucket_ds)?;
    let share_sum = scan_share_bytes(&s_shard, share_ds)?;
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(bucket_sum));
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), bucket_sum);
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(share_sum));
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), share_sum);

    // Checkpoint and verify exact equality.
    env.checkpoint_all()?;
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(bucket_sum));
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(share_sum));

    // Restart and verify exact equality.
    drop(files);
    drop(objects);
    drop(b_shard);
    drop(s_shard);
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(reopened.quota.tracked_dataset_bytes(bucket_ds), bucket_sum);
    assert_eq!(reopened.quota.tracked_dataset_bytes(share_ds), share_sum);
    reopened.shutdown()?;
    drop(dir);
    Ok(())
}

#[test]
fn retirement_deletes_counter_and_counts_residual_on_failure_across_four_shards() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    // Create enough buckets so we get at least one on Shard 0 and one on a secondary shard (k > 0).
    let mut shard0_bucket = None;
    let mut secondary_bucket = None;
    for i in 0..32 {
        let name = format!("retire-b-{i}");
        let (ds, rev) = env.create_bucket_with_rev(&name)?;
        let shard = env.router.shard_for_dataset_healthy(ds)?;
        if shard.shard_id == 0 && shard0_bucket.is_none() {
            shard0_bucket = Some((name, ds, rev));
        } else if shard.shard_id > 0 && secondary_bucket.is_none() {
            secondary_bucket = Some((name, ds, rev));
        }
        if shard0_bucket.is_some() && secondary_bucket.is_some() {
            break;
        }
    }
    let (s0_name, s0_ds, s0_rev) = shard0_bucket.expect("expected bucket on shard 0");
    let (sk_name, sk_ds, sk_rev) = secondary_bucket.expect("expected bucket on secondary shard");

    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    // Write then delete objects so both buckets are empty (deletable via Catalog::delete) while
    // retaining persisted QUOTA_DATASET_BYTES counter keys on Shard 0 and secondary Shard k.
    objects.put_object_bytes(s0_ds, "a", &vec![1u8; 320], ObjectCondition::Any, &[])?;
    objects.delete_object(s0_ds, "a", ObjectCondition::Any)?;
    objects.put_object_bytes(sk_ds, "b", &vec![2u8; 640], ObjectCondition::Any, &[])?;
    objects.delete_object(sk_ds, "b", ObjectCondition::Any)?;
    env.checkpoint_all()?;
    assert_eq!(
        env.router
            .shard_for_dataset_healthy(s0_ds)?
            .durable_dataset_bytes(s0_ds)?,
        Some(0)
    );
    assert_eq!(
        env.router
            .shard_for_dataset_healthy(sk_ds)?
            .durable_dataset_bytes(sk_ds)?,
        Some(0)
    );

    // 1. Retire Shard 0 bucket: counter deleted in the EXACT same CatalogKv finalization batch.
    env.catalog
        .delete(ContainerKind::Bucket, &s0_name, s0_rev)?;
    let (steps, finalized) = env.catalog.retire_all_with_finalized(128)?;
    assert!(steps > 0);
    assert_eq!(finalized, vec![s0_ds]);
    let s0_shard = env.router.shard_for_dataset_healthy(s0_ds)?;
    let s0_residuals = s0_shard.pool().dataset_residual_counts(s0_ds)?;
    assert!(
        s0_residuals.is_zero(),
        "expected zero residuals: {s0_residuals:?}"
    );
    assert!(!s0_residuals.quota_counter_present);
    assert!(
        s0_shard
            .snapshot()?
            .get(&quota_dataset_bytes_key(s0_ds))?
            .is_none()
    );
    env.quota.evict_dataset(s0_ds);
    assert_eq!(env.quota.tracked_dataset_bytes(s0_ds), 0);

    // 2. Retire secondary shard bucket: verify quota counter counts as residual BEFORE finalization,
    //    and a failed delete (simulated by putting the secondary shard in follower mode) blocks
    //    finalization and leaves quota_counter_present == true!
    env.catalog
        .delete(ContainerKind::Bucket, &sk_name, sk_rev)?;
    let sk_shard = env.router.shard_for_dataset_healthy(sk_ds)?;
    // Advance through DrainPayload + PurgeMetadata until storage_is_zero() while quota_counter_present == true.
    for _ in 0..64 {
        let res = sk_shard.pool().dataset_residual_counts(sk_ds)?;
        if res.storage_is_zero() {
            assert!(
                res.quota_counter_present,
                "quota counter should still be present before Finalize"
            );
            assert!(
                !res.is_zero(),
                "residuals must be non-zero while quota counter remains"
            );
            break;
        }
        assert!(env.catalog.retire_step_once()?);
    }
    // Fail the quota counter delete on the secondary shard by switching it to follower mode;
    // advancing retirement through Finalize MUST fail closed and leave quota_counter_present == true.
    sk_shard.runtime().set_follower_mode();
    assert!(
        env.catalog.retire_all_with_finalized(128).is_err(),
        "failed quota counter delete must fail Finalize"
    );
    let failed_res = sk_shard.pool().dataset_residual_counts(sk_ds)?;
    assert!(failed_res.quota_counter_present);
    assert!(!failed_res.is_zero());

    // Reopen (restoring writable mode across restart) and finish retirement: counter is deleted
    // and residuals reach exact 0.
    drop(s0_shard);
    drop(sk_shard);
    drop(objects);
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    let (_, finalized) = reopened.catalog.retire_all_with_finalized(128)?;
    assert_eq!(finalized, vec![sk_ds]);
    let sk_shard = reopened.router.shard_for_dataset_healthy(sk_ds)?;
    let final_res = sk_shard.pool().dataset_residual_counts(sk_ds)?;
    assert!(
        final_res.is_zero(),
        "expected zero residuals: {final_res:?}"
    );
    assert!(
        sk_shard
            .snapshot()?
            .get(&quota_dataset_bytes_key(sk_ds))?
            .is_none()
    );
    reopened.quota.evict_dataset(sk_ds);
    assert_eq!(reopened.quota.tracked_dataset_bytes(sk_ds), 0);

    drop(sk_shard);
    reopened.shutdown()?;
    drop(dir);
    Ok(())
}

#[test]
fn legacy_store_without_baseline_marker_initializes_counters_once_at_pool_open() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let bucket_ds = env.create_bucket("preexisting-bucket")?;
    let share_ds = env.create_share("preexisting-share")?;

    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    b_shard.user_objects().put_object_bytes(
        bucket_ds,
        "a",
        &vec![1u8; 400],
        ObjectCondition::Any,
        &[],
    )?;
    b_shard.user_objects().put_object_bytes(
        bucket_ds,
        "b",
        &vec![2u8; 250],
        ObjectCondition::Any,
        &[],
    )?;

    let files = s_shard.filesystem(share_ds, true)?;
    let inode = files
        .create(
            ROOT_INODE,
            "file1",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files
        .write(inode, 0, &vec![3u8; 512])
        .map_err(Error::from)?;
    // Hard link to the same inode must NOT be double-counted during share bootstrap!
    files
        .link(inode, ROOT_INODE, "file1-link")
        .map_err(Error::from)?;
    drop(files);
    env.checkpoint_all()?;

    // Simulate pre-#1014 stores: no counters and no baseline-ready marker.
    b_shard.runtime().delete_dataset_quota_counter(bucket_ds)?;
    s_shard.runtime().delete_dataset_quota_counter(share_ds)?;
    for (shard, ds) in [(&b_shard, bucket_ds), (&s_shard, share_ds)] {
        contracts::storage::KvDurabilityPort::commit_replicated_batch(
            shard.runtime().as_ref(),
            ds.0,
            &[contracts::storage::KvBatchOp::Delete(
                contracts::ops::QUOTA_BASELINE_READY_KEY,
            )],
            64,
        )?;
    }
    assert!(b_shard.durable_dataset_bytes(bucket_ds)?.is_none());
    assert!(s_shard.durable_dataset_bytes(share_ds)?.is_none());
    // Fail closed: an absent counter without the marker is never treated as a zero baseline.
    assert!(matches!(
        b_shard.user_objects().put_object_bytes(
            bucket_ds,
            "gated",
            &[7u8; 10],
            ObjectCondition::Any,
            &[],
        ),
        Err(Error::Corruption(_))
    ));

    drop(b_shard);
    drop(s_shard);
    env.shutdown()?;

    // Reopen: Pool open writes both baselines from checkpointed state, then the marker.
    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(reopened.quota.tracked_dataset_bytes(bucket_ds), 650);
    assert_eq!(reopened.quota.tracked_dataset_bytes(share_ds), 512);
    let b_shard = reopened.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = reopened.router.shard_for_dataset_healthy(share_ds)?;
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(650));
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(512));
    assert!(
        b_shard
            .snapshot()?
            .get(&quota_dataset_bytes_key(bucket_ds))?
            .is_some()
    );
    assert!(
        s_shard
            .snapshot()?
            .get(&quota_dataset_bytes_key(share_ds))?
            .is_some()
    );
    drop(b_shard);
    drop(s_shard);
    reopened.shutdown()?;
    drop(dir);
    Ok(())
}

#[test]
fn no_extra_commit_round_trip_for_approved_object_and_file_writes() -> Result<()> {
    let env = MultiShardEnv::create_owned(1)?;
    let bucket_ds = env.create_bucket("rt-bucket")?;
    let share_ds = env.create_share("rt-share")?;

    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    let before_obj = env.owner.runtime().last_order();
    objects.put_object_bytes(bucket_ds, "one", &vec![7u8; 256], ObjectCondition::Any, &[])?;
    let after_obj = env.owner.runtime().last_order();
    assert_eq!(
        after_obj,
        before_obj + 1,
        "approved object PUT must not emit a second commit record"
    );

    let shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let files = env
        .quota
        .wrap_files(share_ds, shard.files_port(share_ds, true)?);
    let inode = files
        .create(
            ROOT_INODE,
            "one.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    let before_file = env.owner.runtime().last_order();
    files
        .write(inode, 0, &vec![5u8; 512])
        .map_err(Error::from)?;
    let after_file = env.owner.runtime().last_order();
    assert_eq!(
        after_file,
        before_file + 1,
        "approved file WRITE must not emit a second commit record"
    );

    drop(files);
    drop(shard);
    drop(objects);
    env.shutdown()?;
    Ok(())
}

#[test]
fn promotion_reloads_durable_counters_before_serving_writes() -> Result<()> {
    const TOKEN: &str = "promote-quota-test-bearer-token-32bytes-ok";
    let dir = TempDir::new()?;
    let group = ReplicaGroupId([77; 16]);
    let primary_id = ReplicaId([1; 16]);
    let follower_id = ReplicaId([2; 16]);
    let limits = volume::Limits::default();

    let open_node = |sub: &str| -> Result<(
        Arc<pool::approval::Owner>,
        Arc<MicroStoreRouter>,
        ApprovalWorkers,
        PathBuf,
    )> {
        let base = dir.path().join(sub);
        std::fs::create_dir_all(&base)?;
        let img = base.join("primary.img");
        drop(pool::Pool::create_image(&img, 32 << 20, limits.clone())?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img],
            limits.clone(),
        )?);
        let router = Arc::new(MicroStoreRouter::for_primary_owner(Arc::clone(&owner))?);
        let workers = ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
        Ok((owner, router, workers, base))
    };

    let (p_owner, p_router, mut p_workers, p_base) = open_node("primary")?;
    let (f_owner, f_router, mut f_workers, f_base) = open_node("follower")?;

    let make_fabric = |replica: ReplicaId,
                       node: &str,
                       router: &MicroStoreRouter|
     -> Result<(
        Arc<replication::SlabFabric>,
        Arc<replication::BlockTransport>,
    )> {
        let local = Arc::new(replication::BlockTransport::new());
        local.register_container(replica, router.primary_shard().block_container());
        let target = placement::replication::ReplicaTarget {
            replica,
            pool: replica.to_hex(),
            node: node.into(),
            zone: None,
            rack: Some("r1".into()),
            backing_devices: Vec::new(),
            capacity_bytes: 32 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: placement::TierRole::default(),
            labels: Default::default(),
            primary_affinity: placement::default_primary_affinity(),
            draining: false,
            unhealthy: false,
        };
        let fabric = Arc::new(replication::SlabFabric::new(
            replication::SlabConfig::new(vec![target]),
            Arc::clone(&local) as Arc<dyn replication::ShardTransport>,
        )?);
        Ok((fabric, local))
    };

    // Start Follower replication cluster & RPC listener first so Primary can replicate to it.
    let (f_fabric, f_local) = make_fabric(follower_id, "follower", &f_router)?;
    let f_cfg = ReplicationConfig {
        replica_id: follower_id,
        group_id: group,
        role: ReplicationRole::Follower,
        term: 1,
        catchup_directory: f_base.join("clog"),
        max_catchup_bytes: 1 << 20,
        rpc_timeout_ms: 5_000,
        backing_devices: Vec::new(),
        peers: Vec::new(),
        reconcile: Default::default(),
    };
    let f_cluster = ReplicationCluster::open(ReplicationOpenParams {
        node_id: "follower",
        config: &f_cfg,
        ec: &EcSettings::default(),
        microstore_router: Arc::clone(&f_router),
        tls: None,
        bearer: Some(TOKEN),
        heartbeat_wake: ShutdownSignal::new(),
        rebalance_throttle_mbps: Arc::new(AtomicU32::new(0)),
        slab_fabric: f_fabric,
        local_shards: f_local as Arc<dyn replication::ShardTransport>,
    })?;
    let f_srv = transport::start_replication(
        transport::ServerConfig::loopback(0, TOKEN),
        Some(f_cluster.quorum_service()),
    )?;

    // Start Primary replication cluster pointing to Follower.
    let (p_fabric, p_local) = make_fabric(primary_id, "primary", &p_router)?;
    let p_cfg = ReplicationConfig {
        replica_id: primary_id,
        group_id: group,
        role: ReplicationRole::Primary,
        term: 1,
        catchup_directory: p_base.join("clog"),
        max_catchup_bytes: 1 << 20,
        rpc_timeout_ms: 5_000,
        backing_devices: Vec::new(),
        peers: vec![ReplicationPeer {
            replica_id: follower_id,
            node: "follower".into(),
            rack: None,
            pool: None,
            address: f_srv.address(),
            quorum: true,
            backing_devices: Vec::new(),
            capacity_bytes: 32 << 20,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        }],
        reconcile: Default::default(),
    };
    let p_cluster = ReplicationCluster::open(ReplicationOpenParams {
        node_id: "primary",
        config: &p_cfg,
        ec: &EcSettings::default(),
        microstore_router: Arc::clone(&p_router),
        tls: None,
        bearer: Some(TOKEN),
        heartbeat_wake: ShutdownSignal::new(),
        rebalance_throttle_mbps: Arc::new(AtomicU32::new(0)),
        slab_fabric: p_fabric,
        local_shards: p_local as Arc<dyn replication::ShardTransport>,
    })?;
    let p_srv = transport::start_replication(
        transport::ServerConfig::loopback(0, TOKEN),
        Some(p_cluster.quorum_service()),
    )?;

    // Open Catalog + AgentQuotaRuntime on both nodes (Follower has stale 0 usage + hard cap 1000).
    let mut agent_cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    agent_cfg.datasets.buckets_enabled = true;
    let p_catalog = Catalog::open(
        Arc::clone(&p_owner),
        Arc::clone(&p_router),
        &agent_cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let p_quota = Arc::new(AgentQuotaRuntime::new(
        Arc::clone(&p_router),
        Arc::clone(&p_catalog),
    )?);
    p_cluster.set_quota_runtime(Arc::clone(&p_quota));

    let f_catalog = Catalog::open(
        Arc::clone(&f_owner),
        Arc::clone(&f_router),
        &agent_cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let f_quota = Arc::new(AgentQuotaRuntime::new(
        Arc::clone(&f_router),
        Arc::clone(&f_catalog),
    )?);
    f_quota.sync_from_quotas(&[TenantQuota {
        tenant_id: "bucket:promo-b".into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 1_000,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;
    f_cluster.set_quota_runtime(Arc::clone(&f_quota));

    // Create bucket and write 900 bytes on Primary (replicated to Follower).
    let bucket = p_catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: "promo-b".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(bucket.dataset);
    let p_objects =
        p_quota.wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(&p_router))));
    p_objects.put_object_bytes(ds, "obj-1", &vec![b'p'; 900], ObjectCondition::Any, &[])?;
    assert_eq!(p_quota.tracked_dataset_bytes(ds), 900);
    // Follower's in-memory quota cache is STILL 0 before promotion!
    assert_eq!(f_quota.tracked_dataset_bytes(ds), 0);

    // Promote Follower to Primary at term 2: install_primary_lanes MUST reload durable counters
    // BEFORE serving writes!
    let promoted = f_cluster.promote_term(PromoteTermRequest {
        group,
        new_term: AuthorityTerm(2),
        min_required_order: p_owner.runtime().last_order(),
        peers: vec![PromotePeer {
            replica: primary_id,
            node: "primary".into(),
            rpc_addr: p_srv.address().to_string(),
        }],
        force_subquorum: false,
    })?;
    assert_eq!(promoted.term, AuthorityTerm(2));
    assert_eq!(promoted.leader, follower_id);

    // Immediately after promotion, Follower serves exact usage (900) and rejects a 200-byte write
    // that would breach the 1000-byte hard cap!
    assert_eq!(f_quota.tracked_dataset_bytes(ds), 900);
    let f_objects =
        f_quota.wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(&f_router))));
    let err = f_objects
        .put_object_bytes(ds, "too-big", &[b'x'; 200], ObjectCondition::Any, &[])
        .unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(_)),
        "expected hard quota rejection right after promotion, got: {err}"
    );
    // A 50-byte write (total 950 <= 1000) succeeds and updates usage to 950.
    f_objects.put_object_bytes(ds, "fits", &[b'y'; 50], ObjectCondition::Any, &[])?;
    assert_eq!(f_quota.tracked_dataset_bytes(ds), 950);

    drop(f_objects);
    drop(p_objects);
    drop(p_srv);
    drop(f_srv);
    drop(p_cluster);
    drop(f_cluster);
    drop(p_quota);
    drop(f_quota);
    drop(p_catalog);
    drop(f_catalog);
    drop(p_router);
    drop(f_router);
    drop(p_owner);
    drop(f_owner);
    p_workers.shutdown()?;
    f_workers.shutdown()?;
    Ok(())
}

#[test]
fn failed_post_commit_refresh_reports_success_and_resyncs_the_stale_cache() -> Result<()> {
    let env = MultiShardEnv::create_owned(4)?;
    let bucket_ds = env.create_bucket("refresh-bucket")?;
    let share_ds = env.create_share("refresh-share")?;
    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    let files = env
        .quota
        .wrap_files(share_ds, s_shard.files_port(share_ds, true)?);
    let inject = || {
        env.quota
            .inject_refresh_failure
            .store(true, std::sync::atomic::Ordering::Release)
    };

    objects.put_object_bytes(bucket_ds, "seed", &[1u8; 100], ObjectCondition::Any, &[])?;
    let scope = pool::QuotaScope::bucket("refresh-bucket");
    let rule = |tenant_id: &str, hard_bytes| TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            hard_bytes,
            soft_bytes: 0,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    };
    env.quota
        .sync_from_quotas(&[rule("bucket:refresh-bucket", 450)])?;
    let hold = env
        .quota
        .admit_known_write(bucket_ds, std::slice::from_ref(&scope), 25, 0)?;
    // A write the cache never saw (another writer), so the fallback delta below is
    // observably different from the durable total.
    b_shard.user_objects().put_object_bytes(
        bucket_ds,
        "unseen",
        &[2u8; 40],
        ObjectCondition::Any,
        &[],
    )?;

    // The put commits; its post-commit durable refresh fails. The caller must see success,
    // never a pre-commit style rejection for a write that is already durable.
    inject();
    objects.put_object_bytes(bucket_ds, "after", &[3u8; 250], ObjectCondition::Any, &[])?;
    assert_eq!(objects.head_object(bucket_ds, "after")?.size, 250);
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(390));
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 350);
    assert_eq!(env.quota.stale_dataset_count(), 1);

    // Same for an approved Files write.
    let inode = files
        .create(
            ROOT_INODE,
            "f",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    inject();
    assert_eq!(
        files.write(inode, 0, &[4u8; 128]).map_err(Error::from)?,
        128
    );
    assert_eq!(files.getattr(inode).map_err(Error::from)?.size, 128);
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), 128);
    assert_eq!(env.quota.stale_dataset_count(), 2);

    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 350);
    // Installing another enforcing scope while the dataset cache is stale repairs the
    // existing scope and seeds the new one from the durable totals, not the approximation.
    let global = pool::QuotaScope::tenant("*");
    env.quota
        .sync_from_quotas(&[rule("bucket:refresh-bucket", 450), rule("*", 1_000)])?;
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 390);
    assert_eq!(env.quota.enforcer().usage(&global)?.logical_bytes, 518);
    assert_eq!(env.quota.enforcer().reserved_bytes(&scope), 25);
    assert!(matches!(
        objects.put_object_bytes(bucket_ds, "too-big", &[0; 36], ObjectCondition::Any, &[]),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        objects.head_object(bucket_ds, "too-big"),
        Err(Error::NotFound)
    ));
    drop(hold);
    assert_eq!(env.quota.stale_dataset_count(), 0);
    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 390);
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), 128);

    // A later maintenance repair also updates already-installed scopes.
    b_shard
        .user_objects()
        .delete_object(bucket_ds, "unseen", ObjectCondition::Any)?;
    inject();
    objects.delete_object(bucket_ds, "seed", ObjectCondition::Any)?;
    assert_eq!(env.quota.stale_dataset_count(), 1);
    assert_eq!(env.quota.resync_stale_dataset_caches(), 1);
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 250);
    assert_eq!(env.quota.enforcer().usage(&global)?.logical_bytes, 378);
    assert_eq!(env.quota.enforcer().reserved_bytes(&scope), 0);
    drop((files, objects, b_shard, s_shard));
    env.shutdown()?;
    Ok(())
}

#[test]
fn failed_colocated_finalize_keeps_the_route_pin_until_the_counter_is_deleted() -> Result<()> {
    // A bucket colocated with the catalog (shard 0) whose unpinned placement moves to another
    // shard once a fifth shard is mounted, so recovery would miss the counter without its pin.
    let probe = MultiShardEnv::create_owned(5)?;
    let (env, dir) = MultiShardEnv::create(4)?;
    let mut chosen = None;
    for i in 0..64 {
        let name = format!("moved-{i}");
        let (ds, rev) = env.create_bucket_with_rev(&name)?;
        if env.router.shard_for_dataset_healthy(ds)?.shard_id == 0
            && probe.router.shard_for_dataset_healthy(ds)?.shard_id != 0
        {
            chosen = Some((name, ds, rev));
            break;
        }
    }
    probe.shutdown()?;
    let (name, ds, rev) = chosen.expect("expected a colocated bucket whose placement moves");
    let counter_key = quota_dataset_bytes_key(ds);

    let objects = env
        .quota
        .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
            &env.router,
        ))));
    objects.put_object_bytes(ds, "a", &[1u8; 320], ObjectCondition::Any, &[])?;
    objects.delete_object(ds, "a", ObjectCondition::Any)?;
    env.checkpoint_all()?;
    let owner = env.router.shard_for_dataset_healthy(ds)?;
    assert_eq!(owner.durable_dataset_bytes(ds)?, Some(0));
    let pins = env.router.pinned_route_count();

    env.catalog.delete(ContainerKind::Bucket, &name, rev)?;
    for _ in 0..64 {
        if env.catalog.next_retire_step_is_finalize()? {
            break;
        }
        assert!(env.catalog.retire_step_once()?);
    }
    assert!(env.catalog.next_retire_step_is_finalize()?);

    // The colocated Finalize batch (record + counter delete) fails: the counter AND the route
    // pin both survive, so the retry still resolves the original owner.
    env.catalog.fail_next_finalize_commit(ds);
    assert!(env.catalog.retire_step_once().is_err());
    assert!(env.catalog.next_retire_step_is_finalize()?);
    assert!(owner.snapshot()?.get(&counter_key)?.is_some());
    assert_eq!(env.router.pinned_route_count(), pins);

    drop((owner, objects));
    env.shutdown()?;

    // Recover with a different current placement for `ds`.
    let reopened = MultiShardEnv::open_in(dir.path(), 5, false)?;
    let pinned = reopened.router.shard_for_dataset_healthy(ds)?;
    assert_eq!(
        pinned.shard_id, 0,
        "the pin must still route to the original owner"
    );
    let pins = reopened.router.pinned_route_count();
    // A promoted follower has replicated residuals, but no old-primary local route pins.
    // Remove just that node-local pin and use the exact promotion rebuild path.
    reopened.router.unpin_dataset(ds)?;
    assert_ne!(reopened.router.shard_for_dataset_healthy(ds)?.shard_id, 0);
    reopened.router.reconcile_routes()?;
    assert_eq!(reopened.router.shard_for_dataset_healthy(ds)?.shard_id, 0);
    assert_eq!(reopened.router.pinned_route_count(), pins);
    let (_, finalized) = reopened.catalog.retire_all_with_finalized(128)?;
    assert_eq!(finalized, vec![ds]);
    assert!(pinned.snapshot()?.get(&counter_key)?.is_none());
    let residuals = pinned.pool().dataset_residual_counts(ds)?;
    assert!(
        residuals.is_zero(),
        "expected zero residuals: {residuals:?}"
    );
    assert_eq!(reopened.router.pinned_route_count(), pins - 1);
    for shard in reopened.router.healthy_shards() {
        assert!(shard.snapshot()?.get(&counter_key)?.is_none());
    }

    drop(pinned);
    reopened.shutdown()?;
    drop(dir);
    Ok(())
}

#[test]
fn legacy_baseline_migration_resumes_fenced_share_after_namespace_purge() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let mut retiring = None;
    let mut live = None;
    for n in 0..64 {
        let name = format!("migration-share-{n}");
        let ds = env.create_share(&name)?;
        let shard = env.router.shard_for_dataset_healthy(ds)?;
        if shard.shard_id == 0 {
            continue;
        }
        match retiring.as_ref() {
            None => retiring = Some((name, ds, shard.shard_id)),
            Some((_, _, owner)) if *owner == shard.shard_id => {
                live = Some(ds);
                break;
            }
            _ => {}
        }
    }
    let (name, ds, owner) = retiring.expect("secondary retirement share");
    let live = live.expect("live share on the same shard");
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    let live_fs = shard.filesystem(live, true)?;
    let inode = live_fs.create_node(
        ROOT_INODE,
        "live",
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )?;
    live_fs.write(inode, 0, &[9; 73])?;
    drop(live_fs);
    let files = shard.filesystem(ds, true)?;
    files.suspend_reclamation();
    use contracts::files::EntryCondition;
    use filesystem::model::{TreeEdit, TreeEntry};
    files.create_node(
        ROOT_INODE,
        "replacement",
        FileKind::Directory,
        &FileSetAttributes::default(),
        None,
    )?;
    let detached = files.create_node(
        ROOT_INODE,
        "detached",
        FileKind::Directory,
        &FileSetAttributes::default(),
        None,
    )?;
    let inode = files.create_node(
        detached,
        "child",
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )?;
    files.write(inode, 0, &[1; 32])?;
    files.link(inode, detached, "child-link")?;
    files.rename_tree_condition(TreeEdit {
        source: TreeEntry {
            parent: ROOT_INODE,
            name: "replacement",
            condition: EntryCondition::Any,
        },
        target: TreeEntry {
            parent: ROOT_INODE,
            name: "detached",
            condition: EntryCondition::Any,
        },
        epoch: files.live_epoch()?,
        recursive: true,
    })?;
    files.remove(ROOT_INODE, "detached")?;
    let rev = env
        .catalog
        .containers(ContainerKind::Share)?
        .into_iter()
        .find(|entry| entry.dataset == ds.0)
        .expect("share")
        .revision;
    env.checkpoint_all()?;
    env.catalog.delete(ContainerKind::Share, &name, rev)?;
    // Interrupt the legacy drain after removing a retired child inode while its
    // directory entries and the filesystem registration still exist.
    for _ in 0..16 {
        assert!(files.drain_for_retirement_batch(1)? > 0);
        if files.getattr(inode).is_err() {
            break;
        }
    }
    assert!(files.getattr(inode).is_err());
    assert!(shard.pool().contains_filesystem(ds)?);
    drop(files);
    let clear_baseline = |shard: &MicroStoreShard| -> Result<()> {
        for dataset in [ds, live] {
            shard.runtime().delete_dataset_quota_counter(dataset)?;
        }
        contracts::storage::KvDurabilityPort::commit_replicated_batch(
            shard.runtime().as_ref(),
            ds.0,
            &[contracts::storage::KvBatchOp::Delete(
                contracts::ops::QUOTA_BASELINE_READY_KEY,
            )],
            64,
        )
    };
    clear_baseline(&shard)?;
    drop(shard);
    env.shutdown()?;
    let env = MultiShardEnv::open_in(dir.path(), 4, false)?;
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    assert_eq!(shard.durable_dataset_bytes(live)?, Some(73));

    // Leave the durable fence intact while the owner has removed inode rows, then
    // stop just before catalogue deletion, once namespace table registries are gone.
    for _ in 0..64 {
        let residual = shard.pool().dataset_residual_counts(ds)?;
        if residual.filesystem_keys == 0 && residual.catalogue_present {
            break;
        }
        assert!(env.catalog.retire_step_once()?);
    }
    let residual = shard.pool().dataset_residual_counts(ds)?;
    assert_eq!(residual.filesystem_keys, 0);
    assert!(residual.catalogue_present);
    clear_baseline(&shard)?;
    drop(shard);
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    let shard = reopened.router.shard_for_dataset_healthy(ds)?;
    assert_eq!(shard.shard_id, owner);
    assert_eq!(shard.durable_dataset_bytes(live)?, Some(73));
    let (_, finalized) = reopened.catalog.retire_all_with_finalized(128)?;
    assert_eq!(finalized, vec![ds]);
    assert!(shard.pool().dataset_residual_counts(ds)?.is_zero());
    drop(shard);
    reopened.shutdown()?;
    Ok(())
}

#[test]
fn promoted_follower_discovers_counter_only_retirement_on_old_owner() -> Result<()> {
    use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
    use std::time::Duration;
    let primary = MultiShardEnv::create_owned(4)?;
    let follower = MultiShardEnv::create_owned(4)?;
    let dir = TempDir::new()?;
    let group = ReplicaGroupId([91; 16]);
    let primary_id = ReplicaId([1; 16]);
    let follower_id = ReplicaId([2; 16]);
    // Use the existing routed-shard quorum contract: one elected log carries every shard's
    // owner mutations, and the follower reconstructs its node-local pins on promotion.
    let make_applier = |env: &MultiShardEnv, tag: &str, replica| -> Result<_> {
        env.router.project_secondary_tails()?;
        env.router.install_shard_replication_router();
        let shard = env.router.primary_shard();
        let state = Arc::new(shard.repl_state());
        let log = Arc::new(shard.open_catchup_log(dir.path().join(tag), 1 << 20)?);
        let applier = Arc::new(ReplicaApplier::new(
            group,
            replica,
            shard.runtime().clone(),
            Arc::clone(&state),
            log,
        )?);
        Ok((applier, state))
    };
    let (p_applier, p_state) = make_applier(&primary, "primary", primary_id)?;
    let (f_applier, _) = make_applier(&follower, "follower", follower_id)?;
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, primary_id, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: follower_id,
            node: "follower".into(),
            client: f_applier.clone(),
        }],
        p_state,
        p_applier.replicated_log().clone(),
    )?;
    p_applier.attach_coordinator(&coord);
    primary.router.attach_quorum_all(&coord)?;
    follower.router.set_all_follower_mode();

    let mut retired = None;
    for n in 0..32 {
        let name = format!("promo-retired-{n}");
        let (ds, rev) = primary.create_bucket_with_rev(&name)?;
        if follower.router.shard_for_dataset_healthy(ds)?.shard_id != 0 {
            primary.catalog.delete(ContainerKind::Bucket, &name, rev)?;
            retired = Some(ds);
            break;
        }
    }
    let retired = retired.expect("dataset whose current placement differs from old shard 0");
    for _ in 0..64 {
        if primary.catalog.next_retire_step_is_finalize()? {
            break;
        }
        assert!(primary.catalog.retire_step_once()?);
    }
    assert!(primary.catalog.next_retire_step_is_finalize()?);
    // Counter-only residual left on its former owner after all storage keys were purged.
    // This is the durable state that a follower sees when placement changed since creation.
    let key = quota_dataset_bytes_key(retired);
    contracts::storage::KvDurabilityPort::commit_replicated_batch(
        primary.owner.runtime().as_ref(),
        retired.0,
        &[contracts::storage::KvBatchOp::Put(
            &key,
            &0u64.to_be_bytes(),
        )],
        64,
    )?;
    for shard in primary.router.shards().iter() {
        shard.runtime().read_fence()?;
    }
    let residual = follower
        .router
        .primary_shard()
        .pool()
        .dataset_residual_counts(retired)?;
    assert!(
        residual.storage_is_zero() && residual.quota_counter_present,
        "{residual:?}"
    );
    assert_ne!(
        follower.router.shard_for_dataset_healthy(retired)?.shard_id,
        0
    );

    let (_, final_order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    primary.router.demote_all_shards_to_follower();
    coord.shutdown();
    f_applier.promote_to_term(AuthorityTerm(2), final_order)?;
    let next = f_applier.assume_leadership(
        QuorumConfig::new(group, follower_id, AuthorityTerm(2)),
        vec![QuorumPeer {
            replica: primary_id,
            node: "old-primary".into(),
            client: p_applier.clone(),
        }],
    )?;
    f_applier.attach_coordinator(&next);
    follower.router.replace_quorum_all(&next)?;
    follower.router.reconcile_routes()?;
    assert_eq!(
        follower.router.shard_for_dataset_healthy(retired)?.shard_id,
        0
    );
    assert_eq!(
        follower.catalog.retire_all_with_finalized(128)?.1,
        vec![retired]
    );
    for shard in follower.router.healthy_shards() {
        assert!(shard.pool().dataset_residual_counts(retired)?.is_zero());
    }
    next.shutdown();
    drop((next, coord, p_applier, f_applier));
    primary.shutdown()?;
    follower.shutdown()?;
    Ok(())
}

#[test]
fn retired_inode_writes_and_shared_links_account_exactly_across_owner_restart() -> Result<()> {
    use contracts::files::{
        EntryCondition, FilesTreePort, TreeEditKind, TreeEditRequest, TreeEntrySpec,
    };
    use std::sync::atomic::AtomicBool;
    let (env, dir) = MultiShardEnv::create(4)?;
    let ds = env.create_share("retained-handles")?;
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    let fs = shard.filesystem(ds, true)?;
    fs.suspend_reclamation();
    let create = |parent, name: &str, kind| {
        fs.create_node(parent, name, kind, &FileSetAttributes::default(), None)
    };
    let src = create(ROOT_INODE, "src", FileKind::Directory)?;
    let dst = create(ROOT_INODE, "dst", FileKind::Directory)?;
    let source = create(src, "source", FileKind::File)?;
    let old = create(dst, "old", FileKind::File)?;
    let shared = create(dst, "shared", FileKind::File)?;
    fs.write(source, 0, &[1; 20])?;
    fs.write(old, 0, &[2; 30])?;
    fs.write(shared, 0, &[3; 40])?;
    fs.link(shared, ROOT_INODE, "outside")?;
    for n in 0..70 {
        fs.link(old, dst, &format!("internal-{n}"))?;
    }
    fs.open_inode(old)?;
    // The target's >64 internal hard links free the old inode's size exactly once.
    // A copy that reduces live usage must succeed even at the current hard limit.
    env.quota.reload_durable_counters()?;
    assert_eq!(env.quota.tracked_dataset_bytes(ds), 90);
    env.quota.sync_from_quotas(&[TenantQuota {
        tenant_id: "volume:retained-handles".into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 90,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;
    let port = env.quota.wrap_files(ds, fs.clone());
    port.tree_edit(
        &TreeEditRequest {
            kind: TreeEditKind::CopyTree,
            source: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "src".into(),
                condition: EntryCondition::Any,
            },
            target: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "dst".into(),
                condition: EntryCondition::Any,
            },
            epoch: fs.live_epoch()?,
            recursive: true,
        },
        &AtomicBool::new(false),
    )?;
    assert_eq!(
        env.quota
            .enforcer()
            .usage(&pool::QuotaScope::Volume("retained-handles".into()))?
            .logical_bytes,
        80
    );
    drop(port);
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    // A retained, no-longer-reachable inode takes barriered COW instead of an
    // accounted approval; the shared inode remains visible through its outside link.
    fs.write(old, 100, &[4; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    fs.write(shared, 40, &[5; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(92));
    env.checkpoint_all()?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(92));
    drop((fs, shard));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    let shard = reopened.router.shard_for_dataset_healthy(ds)?;
    let fs = shard.filesystem(ds, false)?;
    fs.open_inode(old)?;
    fs.write(old, 200, &[6; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(92));
    fs.remove(ROOT_INODE, "outside")?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(40));
    // The last visible name is gone, but the legacy retired link still protects the inode.
    fs.write(shared, 300, &[7; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(40));
    let quota_port = reopened.quota.wrap_files(ds, fs.clone());
    quota_port.link(shared, ROOT_INODE, "restored")?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(352));
    assert_eq!(reopened.quota.tracked_dataset_bytes(ds), 352);
    quota_port.remove(ROOT_INODE, "restored")?;
    assert_eq!(reopened.quota.tracked_dataset_bytes(ds), 40);
    drop(quota_port);
    fs.close_inode(old)?;
    fs.resume_reclamation();
    for _ in 0..8 {
        fs.reap_orphans(None, 32)?;
    }
    assert!(fs.getattr(old).is_err());
    assert!(fs.getattr(shared).is_err());
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(40));
    drop((fs, shard));
    reopened.shutdown()?;
    Ok(())
}

#[test]
fn visibility_changing_link_enforces_hard_limit_and_precondition_while_ordinary_link_succeeds()
-> Result<()> {
    use contracts::files::{
        EntryCondition, FilesError, FilesTreePort, TreeEditKind, TreeEditRequest, TreeEntrySpec,
    };
    use std::sync::atomic::AtomicBool;
    let (env, _dir) = MultiShardEnv::create(4)?;
    let ds = env.create_share("link-admission")?;
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    let fs = shard.filesystem(ds, true)?;
    fs.suspend_reclamation();
    let create = |parent, name: &str, kind| {
        fs.create_node(parent, name, kind, &FileSetAttributes::default(), None)
    };
    let visible = create(ROOT_INODE, "visible", FileKind::File)?;
    let src = create(ROOT_INODE, "src", FileKind::Directory)?;
    let dst = create(ROOT_INODE, "dst", FileKind::Directory)?;
    let source = create(src, "source", FileKind::File)?;
    let shared = create(dst, "shared", FileKind::File)?;
    fs.write(visible, 0, &[1; 40])?;
    fs.write(source, 0, &[2; 20])?;
    fs.write(shared, 0, &[3; 100])?;
    fs.link(shared, ROOT_INODE, "outside")?;
    let port = env.quota.wrap_files(ds, fs.clone());
    port.tree_edit(
        &TreeEditRequest {
            kind: TreeEditKind::CopyTree,
            source: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "src".into(),
                condition: EntryCondition::Any,
            },
            target: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "dst".into(),
                condition: EntryCondition::Any,
            },
            epoch: fs.live_epoch()?,
            recursive: true,
        },
        &AtomicBool::new(false),
    )?;
    // Remove the last live link to `shared`; its retired link in `dst` retains the inode.
    // Live files are `visible` (40) + `src/source` (20) + copied `dst/source` (20) = 80 bytes.
    port.remove(ROOT_INODE, "outside")?;
    env.quota.reload_durable_counters()?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    assert_eq!(env.quota.tracked_dataset_bytes(ds), 80);

    // Enforce hard limit right at current live usage (80 bytes).
    let scope = pool::QuotaScope::Volume("link-admission".into());
    env.quota.sync_from_quotas(&[TenantQuota {
        tenant_id: "volume:link-admission".into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 80,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;

    // 1. Ordinary hard link of an already-visible file adds 0 bytes and succeeds at hard limit.
    port.link(visible, ROOT_INODE, "visible-hardlink")?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 80);

    // 2. Visibility-changing link of retained `shared` (100 bytes) must be rejected at hard limit.
    assert!(matches!(
        port.link(shared, ROOT_INODE, "restored-blocked"),
        Err(FilesError::NoSpace)
    ));
    assert!(matches!(
        fs.lookup(ROOT_INODE, "restored-blocked"),
        Err(FilesError::NotFound)
    ));
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 80);

    // 3. Owner-side precondition rejects a concurrent size change between pre-check and commit.
    let stale_precondition = fs.link_byte_precondition(shared, ROOT_INODE)?;
    assert_eq!(stale_precondition.add_bytes, 100);
    fs.write(shared, 100, &[4; 20])?;
    assert!(matches!(
        fs.link_with_precondition(shared, ROOT_INODE, "stale-precond", stale_precondition),
        Err(filesystem::model::Error::Conflict)
    ));
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));

    // 4. Stale-usage fence blocks a visibility-changing link even when the hard limit has headroom.
    env.quota.sync_from_quotas(&[TenantQuota {
        tenant_id: "volume:link-admission".into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes: 500,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }])?;
    env.quota.stale_datasets.lock().insert(ds);
    env.quota
        .inject_refresh_failure
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(matches!(
        port.link(shared, ROOT_INODE, "stale-fenced"),
        Err(FilesError::NoSpace)
    ));
    assert!(matches!(
        fs.lookup(ROOT_INODE, "stale-fenced"),
        Err(FilesError::NotFound)
    ));
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));

    // 5. After refresh recovers and headroom exists, the visibility-changing link succeeds.
    env.quota
        .inject_refresh_failure
        .store(false, std::sync::atomic::Ordering::Release);
    port.link(shared, ROOT_INODE, "restored-ok")?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(200));
    assert_eq!(env.quota.tracked_dataset_bytes(ds), 200);
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 200);

    drop(port);
    fs.resume_reclamation();
    drop((fs, shard));
    env.shutdown()?;
    Ok(())
}
