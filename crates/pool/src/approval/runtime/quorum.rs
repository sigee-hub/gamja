use super::{Action, QuorumMode, Runtime};
use crate::{
    approval::{Footprint, Resource, table_kv},
    backup::worm::retention_change,
};
use bytes::Bytes;
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};

impl Runtime {
    pub(super) fn quorum_mode(&self) -> Result<QuorumMode> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.quorum
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))
    }

    /// Place this runtime in Tier 1 Follower mode so local client mutations fail closed
    /// while replicated batches from the Primary are still appended and committed.
    ///
    /// Every role change is a WORM retention change (see `backup::worm::fence`): retention
    /// records replicated while this runtime follows must invalidate lock views read before it.
    pub fn set_follower_mode(&self) {
        let _retention = retention_change();
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return;
        };
        *guard = QuorumMode::Follower;
    }

    /// Atomically demote an active Primary runtime to Follower mode, returning the detached
    /// [`replication::QuorumCoordinator`] if one was attached.
    pub fn demote_to_follower(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        let _retention = retention_change();
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Follower) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    /// Attach a Tier 1 Primary [`replication::QuorumCoordinator`] to this live runtime.
    pub fn attach_quorum(&self, coordinator: Arc<replication::QuorumCoordinator>) -> Result<()> {
        self.require_healthy()?;
        let _retention = retention_change();
        let mut guard = self
            .quorum
            .write()
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))?;
        if matches!(*guard, QuorumMode::Primary(_)) {
            return Err(Error::Conflict(
                "Tier 1 quorum coordinator is already attached".into(),
            ));
        }
        self.bound.pool.metadata.reconcile_s3_event_sequence()?;
        *guard = QuorumMode::Primary(coordinator);
        Ok(())
    }

    /// Atomically install or hot-swap the active Tier 1 Primary [`replication::QuorumCoordinator`]
    /// during live promotion/failover, returning any previously attached coordinator for cleanup.
    pub fn replace_quorum(
        &self,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Result<Option<Arc<replication::QuorumCoordinator>>> {
        self.require_healthy()?;
        let _retention = retention_change();
        let mut guard = self
            .quorum
            .write()
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))?;
        self.bound.pool.metadata.reconcile_s3_event_sequence()?;
        Ok(
            match std::mem::replace(&mut *guard, QuorumMode::Primary(coordinator)) {
                QuorumMode::Primary(old) => Some(old),
                QuorumMode::Standalone | QuorumMode::Follower => None,
            },
        )
    }

    /// Builder-style variant of [`Self::attach_quorum`].
    pub fn with_quorum(
        self: Arc<Self>,
        coordinator: Arc<replication::QuorumCoordinator>,
    ) -> Result<Arc<Self>> {
        self.attach_quorum(coordinator)?;
        Ok(self)
    }

    /// Return the attached Tier 1 Primary coordinator, or `None` in standalone / follower mode.
    pub fn quorum(&self) -> Option<Arc<replication::QuorumCoordinator>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => Some(coord),
            Ok(QuorumMode::Standalone | QuorumMode::Follower) | Err(_) => None,
        }
    }

    /// Whether this runtime is currently fenced as a Tier 1 Follower.
    pub fn is_follower(&self) -> bool {
        matches!(self.quorum_mode(), Ok(QuorumMode::Follower))
    }

    /// Verify this runtime is healthy and holds write authority (Standalone or active Primary).
    pub fn require_writable(&self) -> Result<()> {
        self.require_healthy()?;
        match self.quorum_mode()? {
            QuorumMode::Standalone => Ok(()),
            QuorumMode::Follower => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            QuorumMode::Primary(coord) => {
                let _ = coord.begin_batch()?;
                Ok(())
            }
        }
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at the current committed order.
    /// Zero overhead (`Ok(())`) when quorum replication is not attached.
    pub fn read_fence(&self) -> Result<()> {
        self.require_healthy()?;
        if let QuorumMode::Primary(coord) = self.quorum_mode()? {
            let dedicated_shard_quorum =
                coord.repl_state().store().id() == self.bound.pool.store.id();
            let order = if self.shard_id() == 0 || dedicated_shard_quorum {
                self.last_order()
            } else {
                coord.committed_order()
            };
            coord.read_fence(order)?;
        }
        Ok(())
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at `order`.
    pub fn read_fence_at(&self, order: u64) -> Result<()> {
        self.require_healthy()?;
        if let QuorumMode::Primary(coord) = self.quorum_mode()? {
            coord.read_fence(order)?;
        }
        Ok(())
    }

    /// Atomically commit a `TKV1` raw-KV mutation batch.
    pub fn commit_table_kv_batch(&self, table_id: u64, encoded_ops: Bytes) -> Result<()> {
        let _ = self.commit_table_kv_batch_conditional(table_id, encoded_ops)?;
        Ok(())
    }

    /// Atomically commit a conditional `TKV1` raw-KV batch, evaluating any `AssertAbsent` /
    /// `AssertEq` preconditions at exact quorum commit order (or `Store` epoch order in
    /// `QuorumMode::Standalone`).
    ///
    /// Returns `Ok(true)` when all preconditions held and mutations were applied, or `Ok(false)`
    /// when a precondition failed at commit order (zero mutations applied on Primary and Followers).
    pub fn commit_table_kv_batch_conditional(
        &self,
        table_id: u64,
        encoded_ops: Bytes,
    ) -> Result<bool> {
        self.require_writable()?;
        let store = &self.bound.pool.store;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return table_kv::apply_tkv1_bytes(store, &encoded_ops);
        }
        let batch = table_kv::ValidatedTableKvBatch::new(store, encoded_ops)?;
        if batch.is_empty() {
            return Ok(true);
        }
        let applied = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::TableKv(table_id),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, batch.payload_len())?;
        pending
            .submit(
                Action::TableKvBatch(table_id, batch, Arc::clone(&applied)),
                0,
            )?
            .blocking_wait()?;
        Ok(applied.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Returns `true` once the v2 S3 approval descriptor format stamp is durably persisted.
    pub fn is_s3_descriptor_v2_stamped(&self) -> Result<bool> {
        crate::objects::journal::migration::is_v2_stamped(&self.bound.pool.store)
    }

    /// Run stateless v1 -> v2 S3 approval descriptor migration across all lanes, followed by
    /// the separate replicated format stamp write once zero v1 slots remain.
    pub fn migrate_s3_descriptors(
        &self,
    ) -> Result<crate::objects::journal::migration::MigrationReport> {
        crate::objects::journal::migration::migrate_runtime(self)
    }

    /// Apply a batch of replace-at-slot `SupersedeDescriptor` commands locally and replicate
    /// them to quorum when running as a Tier 1 Primary.
    pub fn execute_supersede_batch(
        &self,
        commands: &[contracts::replication::SupersedeDescriptor],
    ) -> Result<Vec<contracts::replication::SupersedeOutcome>> {
        self.require_writable()?;
        let outcomes =
            crate::objects::journal::migration::apply_supersede_descriptors(self, commands)?;
        if let Some(coord) = self.quorum() {
            coord.replicate_supersede_descriptors(commands.to_vec())?;
        }
        Ok(outcomes)
    }

    /// Apply a replicated `SupersedeDescriptor` batch locally (routing secondary shards if needed).
    pub fn apply_supersede_descriptors_routed(
        &self,
        commands: &[contracts::replication::SupersedeDescriptor],
    ) -> Result<Vec<contracts::replication::SupersedeOutcome>> {
        let local_shard = self.shard_id();
        if commands.iter().all(|cmd| cmd.shard_id == local_shard) {
            return crate::objects::journal::migration::apply_supersede_descriptors(self, commands);
        }
        let hook = self.shard_supersede_hook();
        let mut outcomes = Vec::with_capacity(commands.len());
        for cmd in commands {
            if cmd.shard_id == local_shard {
                outcomes.extend(
                    crate::objects::journal::migration::apply_supersede_descriptors(
                        self,
                        std::slice::from_ref(cmd),
                    )?,
                );
            } else {
                let Some(ref route) = hook else {
                    return Err(Error::Conflict(
                        format!(
                            "received routed SupersedeDescriptor for shard {} without shard router",
                            cmd.shard_id
                        )
                        .into(),
                    ));
                };
                outcomes.extend(route(cmd.shard_id, std::slice::from_ref(cmd))?);
            }
        }
        Ok(outcomes)
    }

    /// Apply a replicated v2 format stamp locally (routing secondary shards if needed).
    pub fn apply_descriptor_format_stamp_routed(&self, shard_id: u32) -> Result<u32> {
        if shard_id == self.shard_id() {
            return crate::objects::journal::migration::apply_format_stamp(self);
        }
        let Some(route) = self.shard_stamp_hook() else {
            return Err(Error::Conflict(
                format!(
                    "received routed StampDescriptorFormat for shard {shard_id} without shard router"
                )
                .into(),
            ));
        };
        route(shard_id)
    }
}

impl contracts::storage::KvDurabilityPort for Runtime {
    fn tkv1_transfer_limit(&self) -> Option<usize> {
        Some(
            crate::approval::table_kv::tkv1_limits_for_store(&self.bound.pool.store)
                .max_transfer_bytes,
        )
    }

    fn read_fence(&self, _scope_id: u64, _key_hint: Option<&[u8]>) -> Result<()> {
        if self.is_follower() {
            return Err(Error::Conflict(
                "Tier 1 replica is a Follower; reads must route to the active Primary".into(),
            ));
        }
        Runtime::read_fence(self)
    }

    fn before_write(&self, _scope_id: u64) -> Result<()> {
        self.require_writable()
    }

    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.commit_table_kv_batch(scope_id, Bytes::copy_from_slice(encoded_ops))?;
        Ok(true)
    }

    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<contracts::storage::KvCommitStatus> {
        let applied =
            self.commit_table_kv_batch_conditional(scope_id, Bytes::copy_from_slice(encoded_ops))?;
        Ok(if applied {
            contracts::storage::KvCommitStatus::Committed
        } else {
            contracts::storage::KvCommitStatus::ConditionFailed
        })
    }
}

impl replication::ApprovalApplyPort for Runtime {
    fn last_order(&self) -> u64 {
        Runtime::last_order(self)
    }

    fn last_term(&self) -> u64 {
        Runtime::last_term(self)
    }

    fn projected_order(&self) -> u64 {
        Runtime::projected_order(self)
    }

    fn append_replicated_batch(
        &self,
        records: &[volume::journal::approval::ReplicatedRecord<'_>],
    ) -> Result<usize> {
        Runtime::append_replicated_batch(self, records)
    }

    fn append_barrier(&self, term: u64) -> Result<u64> {
        Runtime::append_leadership_barrier(self, term)
    }

    fn project_through(&self, order: u64) -> Result<u64> {
        Runtime::project_through(self, order)
    }

    fn project_through_skipping_routed(&self, order: u64, skip_routed_from: u64) -> Result<u64> {
        Runtime::project_through_skipping_routed(self, order, skip_routed_from)
    }

    fn truncate_after(&self, order: u64) -> Result<()> {
        Runtime::truncate_replicated_after(self, order)
    }

    fn read_log(
        &self,
        after_order: u64,
        cursor: Option<volume::journal::approval::LogReadCursor>,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<volume::journal::approval::LogRead> {
        Runtime::read_replicated_log(
            self,
            after_order,
            cursor,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    fn term_at(&self, order: u64) -> Result<Option<u64>> {
        Runtime::replicated_term_at(self, order)
    }

    fn checkpoint_batch_limit(&self) -> usize {
        Runtime::checkpoint_batch_limit(self)
    }

    fn checkpoint(&self, maximum: usize) -> Result<usize> {
        Runtime::checkpoint(self, maximum)
    }

    fn notify_checkpoint_if_needed(&self) {
        Runtime::notify_checkpoint_if_needed(self);
    }

    fn supersede_descriptors(
        &self,
        commands: &[contracts::replication::SupersedeDescriptor],
    ) -> Result<Vec<contracts::replication::SupersedeOutcome>> {
        self.apply_supersede_descriptors_routed(commands)
    }

    fn stamp_descriptor_format(&self, shard_id: u32) -> Result<u32> {
        self.apply_descriptor_format_stamp_routed(shard_id)
    }
}
