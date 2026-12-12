//! Multi-shard Tier-1 replication lifecycle helpers on [`super::MicroStoreRouter`].
#![forbid(unsafe_code)]

use super::MicroStoreRouter;
use model::{Error, Result};
use std::sync::Arc;

impl MicroStoreRouter {
    /// Install the multi-shard `GJS1` projection hook on Shard `0`'s [`crate::approval::Runtime`]
    /// using a `Weak` back-reference (zero `Arc` cycle) so committed secondary-shard entries
    /// project deterministically onto `shard_by_id(shard_id)`.
    pub fn install_shard_replication_router(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let hook: crate::approval::ShardProjectHook = Arc::new(move |shard_id, entry| {
            let router = weak.upgrade().ok_or_else(|| {
                Error::OutcomeUnknown("MicroStoreRouter closed during shard projection".into())
            })?;
            let shard = router.shard_by_id(shard_id).ok_or_else(|| {
                Error::Conflict(
                    format!("routed Tier-1 entry targets unknown MicroStoreShard {shard_id}")
                        .into(),
                )
            })?;
            shard.owner.runtime().apply_routed_entry(entry)
        });
        let weak_sup = Arc::downgrade(self);
        let supersede_hook: crate::approval::ShardSupersedeHook =
            Arc::new(move |shard_id, commands| {
                let router = weak_sup.upgrade().ok_or_else(|| {
                    Error::OutcomeUnknown(
                        "MicroStoreRouter closed during descriptor supersede".into(),
                    )
                })?;
                let shard = router.shard_by_id(shard_id).ok_or_else(|| {
                    Error::Conflict(
                        format!(
                            "routed SupersedeDescriptor targets unknown MicroStoreShard {shard_id}"
                        )
                        .into(),
                    )
                })?;
                shard
                    .owner
                    .runtime()
                    .apply_supersede_descriptors_routed(commands)
            });
        let weak_stamp = Arc::downgrade(self);
        let stamp_hook: crate::approval::ShardStampHook = Arc::new(move |shard_id| {
            let router = weak_stamp.upgrade().ok_or_else(|| {
                Error::OutcomeUnknown("MicroStoreRouter closed during descriptor stamp".into())
            })?;
            let shard = router.shard_by_id(shard_id).ok_or_else(|| {
                Error::Conflict(
                    format!(
                        "routed StampDescriptorFormat targets unknown MicroStoreShard {shard_id}"
                    )
                    .into(),
                )
            })?;
            shard
                .owner
                .runtime()
                .apply_descriptor_format_stamp_routed(shard_id)
        });
        let primary = self.primary_shard();
        let primary_rt = primary.owner.runtime();
        primary_rt.set_shard_project_hook(hook);
        primary_rt.set_shard_supersede_hooks(supersede_hook, stamp_hook);
    }

    /// Refresh the attached S3 object-event subscriber snapshot before exposing a promoted Primary.
    pub fn refresh_s3_event_subscribers(&self) -> Result<()> {
        if let Some(lookup) = self.s3_event_subscribers.get() {
            lookup.refresh()?;
        }
        Ok(())
    }

    /// Run stateless v1 -> v2 S3 approval descriptor migration on every writable shard (`0..K-1`).
    pub fn migrate_s3_descriptors_all(&self) -> Result<()> {
        for shard in &self.topology.load().shards {
            let rt = shard.owner.runtime();
            if !rt.is_follower() {
                let _ = rt.migrate_s3_descriptors()?;
            }
        }
        Ok(())
    }

    /// Project any committed unprojected local tail on secondary shards (`shard_id > 0`) after
    /// restart (secondary shards only ever persist entries already committed by Raft).
    pub fn project_secondary_tails(&self) -> Result<()> {
        for shard in &self.topology.load().shards {
            if shard.shard_id > 0 {
                let rt = shard.owner.runtime();
                let last = rt.last_order();
                if last > rt.projected_order() {
                    rt.project_through(last)?;
                }
            }
        }
        Ok(())
    }

    /// Fence all shards (`0..K-1`) into Tier-1 Follower mode.
    pub fn set_all_follower_mode(&self) {
        for shard in &self.topology.load().shards {
            shard.owner.runtime().set_follower_mode();
        }
    }

    /// Attach a Tier-1 Primary [`replication::QuorumCoordinator`] to every shard (`0..K-1`).
    pub fn attach_quorum_all(&self, coord: &Arc<replication::QuorumCoordinator>) -> Result<()> {
        for shard in &self.topology.load().shards {
            shard.owner.runtime().attach_quorum(Arc::clone(coord))?;
        }
        Ok(())
    }

    /// Atomically install/hot-swap `coord` across all shards (`0..K-1`), returning Shard `0`'s
    /// previous coordinator if any.
    pub fn replace_quorum_all(
        &self,
        coord: &Arc<replication::QuorumCoordinator>,
    ) -> Result<Option<Arc<replication::QuorumCoordinator>>> {
        let mut prev_primary = None;
        for shard in &self.topology.load().shards {
            let old = shard.owner.runtime().replace_quorum(Arc::clone(coord))?;
            if shard.shard_id == 0 {
                prev_primary = old;
            }
        }
        Ok(prev_primary)
    }

    /// Demote all shards (`0..K-1`) to Tier-1 Follower mode, returning every previously attached
    /// shard coordinator (`shard_id`, `QuorumCoordinator`) for retirement.
    pub fn demote_all_shards_to_follower(&self) -> Vec<(u32, Arc<replication::QuorumCoordinator>)> {
        let mut retired = Vec::new();
        for shard in &self.topology.load().shards {
            if let Some(old) = shard.owner.runtime().demote_to_follower() {
                retired.push((shard.shard_id, old));
            }
        }
        retired
    }

    /// Demote all shards (`0..K-1`) to Tier-1 Follower mode, returning Shard `0`'s previous
    /// coordinator if any.
    pub fn demote_all_to_follower(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        self.demote_all_shards_to_follower()
            .into_iter()
            .find_map(|(sid, coord)| (sid == 0).then_some(coord))
    }
}
