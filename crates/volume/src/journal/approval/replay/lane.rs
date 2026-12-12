//! Physical lane claiming and single/replicated group-commit approval execution.

use super::{
    ApprovalJournal, BARRIER, BatchRecord, Decision, HEADER, Lane, MAGIC, Payload,
    REPLICATED_HEADER, ReplicatedRecord, merge::stamp_gja2,
};
use crate::journal::{
    BatchPayload, MAX_MUTATION_BYTES, PublishedRecord, Record, approval::MAX_BATCH,
};
use crate::{
    Error, Result,
    fault::{WritePhase, must_fence},
};
use std::sync::atomic::Ordering;

impl ApprovalJournal {
    /// Durably append a pre-ordered replicated batch onto lane 0 for a Tier 1 follower.
    ///
    /// The records become durable log entries only: they are projected into read views (and so
    /// become checkpointable) once [`Self::project_through`] learns they are committed, and until
    /// then [`Self::truncate_after`] can still remove them.
    pub fn append_replicated(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.healthy()?;
        let (_lane, free) = self.claim_lane_zero()?;
        self.append_on_lane_zero(records, free)
    }

    /// Durably append a leadership barrier in `term` onto lane 0 and return its order.
    ///
    /// A new leader appends the barrier before admitting writes so that quorum on an entry of its
    /// own term commits the earlier-term tail it holds. Like any replicated record the barrier
    /// stays uncommitted (unprojected, removable) until commit is learned; it carries this lane's
    /// identity as its origin.
    pub fn append_barrier(&self, term: u64) -> Result<u64> {
        if term == 0 {
            return Err(Error::InvalidArgument(
                "leadership barrier term must be nonzero".into(),
            ));
        }
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.healthy()?;
        let (_lane, free) = self.claim_lane_zero()?;
        if term < self.term.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "leadership barrier term precedes journal term".into(),
            ));
        }
        let order = self
            .order
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
        let origin_sequence = self.lanes[0]
            .state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        let barrier = ReplicatedRecord {
            order,
            epoch: 0,
            term,
            origin_incarnation: self.lanes[0].identity.incarnation,
            origin_sequence,
            mutation: BARRIER,
            payload: &[],
        };
        self.append_on_lane_zero(&[barrier], free)?;
        Ok(order)
    }

    /// Append `records` on the claimed lane 0 (`free` slots) under the replication gate.
    fn append_on_lane_zero(&self, records: &[ReplicatedRecord<'_>], free: usize) -> Result<usize> {
        let count = records.len();
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "replicated approval batch size outside lane bound".into(),
            ));
        }
        if count > free {
            return Err(ApprovalJournal::checkpoint_space_exhausted(
                ApprovalJournal::LANE_NEEDS_CHECKPOINT_SPACE,
            ));
        }

        let current_order = self.order.load(Ordering::Acquire);
        let current_term = self.term.load(Ordering::Acquire);
        let (total_encoded, final_order, final_term) =
            validate_replicated_batch(records, current_order, current_term)?;

        let _scratch = self.store().reserve_memory(total_encoded)?;
        let mut buf = vec![0u8; total_encoded];
        let published = self.publish_replicated_batch(records, &mut buf)?;
        self.term.store(final_term, Ordering::Release);
        self.order.store(final_order, Ordering::Release);
        Ok(published.len())
    }

    fn publish_replicated_batch(
        &self,
        records: &[ReplicatedRecord<'_>],
        buf: &mut [u8],
    ) -> Result<Vec<PublishedRecord>> {
        let count = records.len();
        let mut slices: Vec<&mut [u8]> = Vec::with_capacity(count);
        let mut rest = buf;
        for record in records {
            let encoded_len = REPLICATED_HEADER + record.mutation.len();
            let (slot, tail) = rest.split_at_mut(encoded_len);
            rest = tail;
            stamp_gja2(
                slot,
                record.order,
                record.epoch,
                record.term,
                record.origin_incarnation,
                record.origin_sequence,
            );
            slot[REPLICATED_HEADER..].copy_from_slice(record.mutation);
            slices.push(slot);
        }

        let mut frame_storage: [[&[u8]; 1]; MAX_BATCH] = [[&[]]; MAX_BATCH];
        let mut payloads = Vec::with_capacity(count);
        for ((slot, record), frame_buf) in slices
            .into_iter()
            .zip(records.iter())
            .zip(frame_storage[..count].iter_mut())
        {
            let frames: &[&[u8]] = if record.payload.is_empty() {
                &[]
            } else {
                frame_buf[0] = record.payload;
                &frame_buf[..1]
            };
            payloads.push(BatchPayload {
                encoded: slot,
                descriptor: &[],
                frames,
            });
        }

        self.lanes[0]
            .publish_batch(&mut payloads, |_| self.healthy())
            .inspect_err(|error| {
                if must_fence(error, WritePhase::Staged) {
                    self.fence();
                }
            })
    }

    fn claim_lane_zero(&self) -> Result<(Lane<'_>, usize)> {
        self.healthy()?;
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current & 1 == 0).then_some(current | 1)
            })
            .map_err(|_| Error::ResourceExhausted("Store approval lane 0 is busy".into()))?;
        let lane = Lane {
            journal: self,
            index: 0,
        };
        let free = self.lanes[0].free_slots()?;
        Ok((lane, free))
    }

    #[cfg(test)]
    pub(in crate::journal::approval) fn approve_batch(
        &self,
        records: &mut [BatchRecord<'_>],
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let (lane, free) = self.claim_lane()?;
        if records.len() > free {
            return Err(ApprovalJournal::checkpoint_space_exhausted(
                ApprovalJournal::LANE_NEEDS_CHECKPOINT_SPACE,
            ));
        }
        lane.approve_batch(records, project)
    }

    pub(in crate::journal::approval) fn claim_lane(&self) -> Result<(Lane<'_>, usize)> {
        self.healthy()?;
        let mut candidates = (1 << self.lanes.len()) - 1;
        while candidates != 0 {
            let previous = self
                .active
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    let available = !current & candidates;
                    (available != 0).then(|| current | (1 << available.trailing_zeros()))
                })
                .map_err(|_| Error::ResourceExhausted("Store approval lanes are busy".into()))?;
            let index = (!previous & candidates).trailing_zeros() as usize;
            let lane = Lane {
                journal: self,
                index,
            };
            let free = self.lanes[index].free_slots()?;
            if free > 0 {
                return Ok((lane, free));
            }
            candidates &= !(1 << index);
        }
        Err(ApprovalJournal::checkpoint_space_exhausted(
            ApprovalJournal::LANES_NEED_CHECKPOINT_SPACE,
        ))
    }
}

impl Lane<'_> {
    pub(in crate::journal::approval) fn operation_id_at(
        &self,
        offset: usize,
        part: u8,
    ) -> Result<u128> {
        self.journal.lanes[self.index].operation_id_at(offset, part)
    }

    pub(in crate::journal::approval) fn origin_identity(&self) -> Result<([u8; 16], u64)> {
        let shard = &self.journal.lanes[self.index];
        let next_seq = shard
            .state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        Ok((shard.identity.incarnation, next_seq))
    }

    pub(in crate::journal::approval) fn approve_batch(
        &self,
        records: &mut [BatchRecord<'_>],
        mut project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let count = records.len();
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "approval batch size outside lane bound".into(),
            ));
        }
        let mut epochs = [0u64; MAX_BATCH];
        for (idx, record) in records.iter().enumerate() {
            if !(HEADER + 1..=MAX_MUTATION_BYTES).contains(&record.encoded.len()) {
                return Err(Error::InvalidArgument(
                    "approval decision outside proof size bound".into(),
                ));
            }
            epochs[idx] = record.epoch;
        }
        let shard = &self.journal.lanes[self.index];
        let mut payloads = Vec::with_capacity(count);
        for record in records.iter_mut() {
            payloads.push(BatchPayload {
                encoded: record.encoded,
                descriptor: record.descriptor,
                frames: record.frames,
            });
        }
        let published = shard
            .publish_batch(&mut payloads, |staged| {
                let count_u64 = staged.len() as u64;
                let base_order = self
                    .journal
                    .order
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |order| {
                        order.checked_add(count_u64)
                    })
                    .map_err(|_| {
                        Error::ResourceExhausted("Store approval order exhausted".into())
                    })?;
                for (idx, item) in staged.iter_mut().enumerate() {
                    let order = base_order + 1 + idx as u64;
                    item.encoded[..4].copy_from_slice(MAGIC);
                    item.encoded[4..12].copy_from_slice(&order.to_be_bytes());
                    item.encoded[12..HEADER].copy_from_slice(&epochs[idx].to_be_bytes());
                }
                self.journal.healthy()
            })
            .inspect_err(|error| {
                if must_fence(error, WritePhase::Staged) {
                    self.journal.fence();
                }
            })?;
        for (idx, record) in published.iter().enumerate() {
            project(
                idx,
                Payload {
                    lane: self.index,
                    shard,
                    extent: record.extent(),
                    sequence: record.sequence(),
                    override_payload: None,
                },
                record,
            )
            .map_err(|error| {
                self.journal.fence();
                Error::OutcomeUnknown(
                    format!("approval is durable but needs projection replay: {error}").into(),
                )
            })?;
        }
        // Publish the lane's contiguous visibility frontier once all batch items are projected.
        let last = published
            .last()
            .ok_or_else(|| Error::OutcomeUnknown("published approval batch empty".into()))?;
        let last_order = Decision::decode(last)?.order;
        self.journal.visible[self.index].store(last.sequence(), Ordering::SeqCst);
        self.journal
            .projected
            .fetch_max(last_order, Ordering::AcqRel);
        Ok((self.index, published))
    }

    /// Publish a primary batch in `term`, replicate it through `after_local_durable`, then make
    /// it visible.
    ///
    /// The lane may still hold an uncommitted replicated tail (earlier-term entries, or this
    /// leader's barrier). Nothing is projected before the quorum hook returns: once it does, the
    /// batch is committed and with it every earlier entry, so `project_committed` first projects
    /// that tail in global order and `project` then projects the batch itself.
    pub(in crate::journal::approval) fn approve_batch_replicated(
        &self,
        term: u64,
        records: &mut [BatchRecord<'_>],
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<()>,
        mut project_committed: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
        mut project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let count = records.len();
        if term == 0 {
            return Err(Error::InvalidArgument(
                "replicated approval term must be nonzero".into(),
            ));
        }
        if count == 0 || count > MAX_BATCH {
            return Err(Error::InvalidArgument(
                "approval batch size outside lane bound".into(),
            ));
        }
        let mut epochs = [0u64; MAX_BATCH];
        let mut total_encoded = 0usize;
        for (idx, record) in records.iter().enumerate() {
            if record.encoded.len() <= HEADER {
                return Err(Error::InvalidArgument(
                    "approval decision outside proof size bound".into(),
                ));
            }
            let logical_len = record.encoded.len() - HEADER;
            let replicated_len = REPLICATED_HEADER
                .checked_add(logical_len)
                .filter(|&len| len <= MAX_MUTATION_BYTES)
                .ok_or(Error::InvalidArgument(
                    "replicated approval decision exceeds proof size bound".into(),
                ))?;
            total_encoded =
                total_encoded
                    .checked_add(replicated_len)
                    .ok_or(Error::InvalidArgument(
                        "replicated approval batch size overflow".into(),
                    ))?;
            epochs[idx] = record.epoch;
        }

        let _gate = self.journal.replication_gate.lock().map_err(|_| {
            self.journal.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.journal.healthy()?;
        if term < self.journal.term.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "replicated approval term precedes journal term".into(),
            ));
        }

        let shard = &self.journal.lanes[self.index];
        let base_sequence = shard.state()?.committed.sequence;
        let incarnation = shard.identity.incarnation;
        base_sequence
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;

        let _scratch = self.journal.store().reserve_memory(total_encoded)?;
        let mut buf = vec![0u8; total_encoded];
        let mut slices: Vec<&mut [u8]> = Vec::with_capacity(count);
        let mut rest = buf.as_mut_slice();
        for record in records.iter() {
            let logical = &record.encoded[HEADER..];
            let (slot, tail) = rest.split_at_mut(REPLICATED_HEADER + logical.len());
            rest = tail;
            slot[REPLICATED_HEADER..].copy_from_slice(logical);
            slices.push(slot);
        }

        let mut payloads = Vec::with_capacity(count);
        for (slot, record) in slices.into_iter().zip(records.iter()) {
            payloads.push(BatchPayload {
                encoded: slot,
                descriptor: record.descriptor,
                frames: record.frames,
            });
        }

        let base_order = self.journal.order.load(Ordering::Acquire);
        let final_order = base_order
            .checked_add(count as u64)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;

        let published = shard
            .publish_batch(&mut payloads, |staged| {
                for (idx, item) in staged.iter_mut().enumerate() {
                    let order = base_order + 1 + idx as u64;
                    let origin_seq = base_sequence + 1 + idx as u64;
                    stamp_gja2(
                        item.encoded,
                        order,
                        epochs[idx],
                        term,
                        incarnation,
                        origin_seq,
                    );
                }
                self.journal.healthy()
            })
            .inspect_err(|error| {
                if must_fence(error, WritePhase::Staged) {
                    self.journal.fence();
                }
            })?;

        // The records are durable log entries now: the log end covers them before the quorum hook
        // runs, so committing them (archive, projection) can read them back.
        self.journal.term.store(term, Ordering::Release);
        self.journal.order.store(final_order, Ordering::Release);

        // Replicate to Tier 1 quorum BEFORE projecting into read views or advancing `visible[lane]`.
        if let Err(error) = after_local_durable(self.index, &published) {
            self.journal.fence();
            return Err(match error {
                Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message),
                other => Error::OutcomeUnknown(
                    format!("approval is locally durable but quorum replication failed: {other}")
                        .into(),
                ),
            });
        }

        // Quorum on this current-term batch committed every entry before it.
        let committed_tail = self
            .journal
            .project_locked(base_order, &mut project_committed)
            .and_then(|projected| {
                if projected != base_order
                    || self.journal.visible[self.index].load(Ordering::SeqCst) != base_sequence
                {
                    return Err(Error::Corruption(
                        "committed approval tail did not project contiguously".into(),
                    ));
                }
                Ok(())
            });
        if let Err(error) = committed_tail {
            self.journal.fence();
            return Err(Error::OutcomeUnknown(
                format!("approval is committed but its log tail needs projection replay: {error}")
                    .into(),
            ));
        }

        for (idx, record) in published.iter().enumerate() {
            project(
                idx,
                Payload {
                    lane: self.index,
                    shard,
                    extent: record.extent(),
                    sequence: record.sequence(),
                    override_payload: None,
                },
                record,
            )
            .map_err(|error| {
                self.journal.fence();
                Error::OutcomeUnknown(
                    format!("approval is durable but needs projection replay: {error}").into(),
                )
            })?;
        }
        let last_seq = published
            .last()
            .ok_or_else(|| Error::OutcomeUnknown("published approval batch empty".into()))?
            .sequence();
        self.journal.visible[self.index].store(last_seq, Ordering::SeqCst);
        self.journal
            .projected
            .fetch_max(final_order, Ordering::AcqRel);
        Ok((self.index, published))
    }
}

fn validate_replicated_batch(
    records: &[ReplicatedRecord<'_>],
    current_order: u64,
    current_term: u64,
) -> Result<(usize, u64, u64)> {
    let mut prev_term = current_term;
    let mut total_encoded = 0usize;
    for (idx, record) in records.iter().enumerate() {
        let expected_order = current_order
            .checked_add(1 + idx as u64)
            .ok_or_else(|| Error::ResourceExhausted("Store approval order exhausted".into()))?;
        if record.order != expected_order {
            return Err(Error::Conflict(
                "replicated approval batch does not continue local order".into(),
            ));
        }
        if record.term == 0 || record.term < prev_term {
            return Err(Error::Conflict(
                "replicated approval batch term regressed".into(),
            ));
        }
        prev_term = record.term;
        if record.origin_incarnation == [0; 16] || record.origin_sequence == 0 {
            return Err(Error::InvalidArgument(
                "replicated approval origin identity must be nonzero".into(),
            ));
        }
        let encoded_len = REPLICATED_HEADER
            .checked_add(record.mutation.len())
            .filter(|&len| len > REPLICATED_HEADER && len <= MAX_MUTATION_BYTES)
            .ok_or(Error::InvalidArgument(
                "replicated approval mutation outside proof size bound".into(),
            ))?;
        total_encoded = total_encoded
            .checked_add(encoded_len)
            .ok_or(Error::InvalidArgument(
                "replicated batch size overflow".into(),
            ))?;
    }
    let last_record = records.last().ok_or(Error::InvalidArgument(
        "replicated approval batch size outside lane bound".into(),
    ))?;
    Ok((total_encoded, last_record.order, last_record.term))
}
