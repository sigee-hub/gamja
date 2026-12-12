//! Term-fenced `ReplicaApplier` handlers for replace-at-slot `SupersedeDescriptor`
//! and separate `StampDescriptorFormat` replicated writes.

use crate::ReplicaApplier;
use contracts::{
    controller::{VoteReply, VoteRequest},
    replication::{
        FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId,
        ReplicateReply, ReplicatedBatch, StampDescriptorFormatReply, StampDescriptorFormatRequest,
        SupersedeDescriptorsReply, SupersedeDescriptorsRequest,
    },
};
use model::{Error, Result};

impl QuorumReplica for ReplicaApplier {
    fn replica_id(&self) -> ReplicaId {
        self.replica_id()
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.apply_batch_rpc(batch, None)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.read_fence_rpc(request)
    }

    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        self.request_vote_rpc(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        request.validate()?;
        if request.group != self.group() {
            return Err(Error::InvalidArgument("FetchLog group mismatch".into()));
        }
        let meta = self
            .repl_state()
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if request.min_term > meta.current_term {
            return Err(Error::Conflict(
                format!(
                    "FetchLog min_term {} exceeds local current_term {}",
                    request.min_term, meta.current_term
                )
                .into(),
            ));
        }
        let slice = self.replicated_log().read(
            request.after_order,
            request.max_entries as usize,
            request.max_bytes as usize,
        )?;
        Ok(FetchLogReply {
            term: meta.current_term,
            leader_commit: self.committed_order(),
            earliest_retained_order: slice.earliest_retained_order,
            batches: slice.batches,
            has_more: slice.has_more,
        })
    }

    fn supersede_descriptors(
        &self,
        request: &SupersedeDescriptorsRequest,
    ) -> Result<SupersedeDescriptorsReply> {
        self.apply_supersede_descriptors(request)
    }

    fn stamp_descriptor_format(
        &self,
        request: StampDescriptorFormatRequest,
    ) -> Result<StampDescriptorFormatReply> {
        self.apply_stamp_descriptor_format(request)
    }
}

impl ReplicaApplier {
    pub(crate) fn apply_supersede_descriptors(
        &self,
        request: &SupersedeDescriptorsRequest,
    ) -> Result<SupersedeDescriptorsReply> {
        request.validate()?;
        if request.group != self.group() {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptors group mismatch".into(),
            ));
        }
        self.with_term_checked(
            request.term,
            |current_term| Ok(SupersedeDescriptorsReply::StaleTerm { current_term }),
            |term, runtime| {
                let outcomes = runtime.supersede_descriptors(&request.commands)?;
                Ok(SupersedeDescriptorsReply::Applied { term, outcomes })
            },
        )
    }

    pub(crate) fn apply_stamp_descriptor_format(
        &self,
        request: StampDescriptorFormatRequest,
    ) -> Result<StampDescriptorFormatReply> {
        request.validate()?;
        if request.group != self.group() {
            return Err(Error::InvalidArgument(
                "StampDescriptorFormat group mismatch".into(),
            ));
        }
        self.with_term_checked(
            request.term,
            |current_term| Ok(StampDescriptorFormatReply::StaleTerm { current_term }),
            |term, runtime| {
                // A missing slot is indistinguishable from a checkpointed slot in the
                // format scan alone. Require the immutable prefix to be present and projected
                // under the same apply lock that admits log appends and stamps.
                let log = self.replicated_log();
                let committed_order = log.committed_floor()?;
                if committed_order < request.through_order {
                    return Ok(StampDescriptorFormatReply::LogBehind {
                        term,
                        committed_order,
                    });
                }
                if runtime.projected_order() < request.through_order
                    && log.commit_through(request.through_order)? < request.through_order
                {
                    return Err(Error::Conflict(
                        "descriptor stamp prefix is not fully projected".into(),
                    ));
                }
                let remaining = runtime.stamp_descriptor_format(request.shard_id)?;
                if remaining == 0 {
                    Ok(StampDescriptorFormatReply::Stamped { term })
                } else {
                    Ok(StampDescriptorFormatReply::V1SlotsRemaining { term, remaining })
                }
            },
        )
    }
}
