//! Zero-free-slot in-place journal slot inspection and atomic COW replacement.
//!
//! Used by descriptor migration to supersede v1 slots in place without consuming any free
//! ring slot, preserving exact lane, sequence, global order, term, and operation identity.

use super::{
    ApprovalJournal, Decision, HEADER, MAGIC, REPLICATED_HEADER, REPLICATED_MAGIC,
    merge::{checkpoint_key, decode_checkpoint_cursor},
};
use crate::{
    Error, Result,
    journal::{
        MAX_MUTATION_BYTES, Record,
        override_slot::{MAX_OVERRIDE_PAYLOAD_BYTES, SlotOverride},
    },
};
use std::time::Duration;

const REPLACE_WRITER_WAIT: Duration = Duration::from_secs(5);

/// Snapshot of one active (uncheckpointed) approval journal slot across either lane.
#[derive(Clone, Debug)]
pub struct ActiveSlot {
    pub lane: u8,
    pub sequence: u64,
    pub order: u64,
    pub epoch: u64,
    pub term: u64,
    pub origin: Option<([u8; 16], u64)>,
    pub operation_id: u128,
    /// Full `Record.mutation()` bytes (including the `GJA1` or `GJA2` envelope header).
    pub raw_mutation: Vec<u8>,
    /// Byte length of the envelope header (`20` for `GJA1`, `52` for `GJA2`).
    pub header_len: usize,
    /// Effective payload bytes (from COW override if installed, otherwise from `Segments`).
    pub payload: Vec<u8>,
    /// `true` when this slot currently has a durable COW override installed.
    pub overridden: bool,
    /// BLAKE3 digest of the underlying physical (pre-override) segment payload.
    pub physical_payload_digest: [u8; 32],
}

impl ActiveSlot {
    /// Logical mutation bytes after the `GJA1`/`GJA2` header.
    pub fn logical_mutation(&self) -> &[u8] {
        &self.raw_mutation[self.header_len..]
    }
}

/// Planned in-place replacement for one active journal slot.
#[derive(Clone, Debug)]
pub struct SlotReplacement {
    pub lane: u8,
    pub sequence: u64,
    /// Replacement logical mutation bytes (excluding the `GJA1`/`GJA2` header, which is preserved).
    pub logical_mutation: Vec<u8>,
    /// Replacement payload bytes.
    pub payload: Vec<u8>,
}

/// Verify that an override mutation preserves the exact `GJA1`/`GJA2` envelope of `physical`.
pub(super) fn verify_same_decision_envelope(
    physical: &Record,
    override_mutation: &[u8],
) -> Result<()> {
    let orig = physical.mutation();
    let header_len = envelope_header_len(orig)?;
    if override_mutation.len() <= header_len
        || override_mutation.len() > MAX_MUTATION_BYTES
        || override_mutation[..header_len] != orig[..header_len]
    {
        return Err(Error::corruption(
            "journal slot override envelope disagrees with physical record",
        ));
    }
    Ok(())
}

fn envelope_header_len(mutation: &[u8]) -> Result<usize> {
    if mutation.len() > HEADER && &mutation[..4] == MAGIC {
        Ok(HEADER)
    } else if mutation.len() > REPLICATED_HEADER && &mutation[..4] == REPLICATED_MAGIC {
        Ok(REPLICATED_HEADER)
    } else {
        Err(Error::corruption("invalid Store approval decision header"))
    }
}

impl ApprovalJournal {
    /// Scan all uncheckpointed slots across both lanes under the checkpoint scan lock.
    ///
    /// Returns `(checkpoint_order, [lane0_checkpointed_seq, lane1_checkpointed_seq], slots)`
    /// ordered by ascending global approval `order`.
    pub fn scan_active_slots(&self) -> Result<(u64, [u64; 2], Vec<ActiveSlot>)> {
        self.healthy()?;
        let _scan = self.scan_lock()?;
        self.scan_active_slots_locked()
    }

    /// Execute `f` while holding both the replication gate and checkpoint scan lock so
    /// scanning active slots and committing a format stamp are atomic with respect to
    /// checkpoints, appends, and supersedes.
    pub fn with_slot_scan_gate<R>(
        &self,
        f: impl FnOnce(u64, [u64; 2], &[ActiveSlot]) -> Result<R>,
    ) -> Result<R> {
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        let _scan = self.scan_lock()?;
        self.healthy()?;
        let (checkpoint_order, checkpointed_seqs, slots) = self.scan_active_slots_locked()?;
        f(checkpoint_order, checkpointed_seqs, &slots)
    }

    /// Inspect all active slots under both `replication_gate` and `checkpoint` locks, plan
    /// replacements via `plan`, and persist all replacements atomically in the COW `Store`
    /// without consuming any free journal ring slot.
    pub fn apply_slot_replacements<R>(
        &self,
        plan: impl FnOnce(u64, [u64; 2], &[ActiveSlot]) -> Result<(Vec<SlotReplacement>, R)>,
    ) -> Result<R> {
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        let _scan = self.scan_lock()?;
        self.healthy()?;
        let (checkpoint_order, checkpointed_seqs, slots) = self.scan_active_slots_locked()?;
        let (replacements, result) = plan(checkpoint_order, checkpointed_seqs, &slots)?;
        if replacements.is_empty() {
            return Ok(result);
        }

        let mut encoded_writes = Vec::with_capacity(replacements.len());
        for rep in replacements {
            let lane_idx = usize::from(rep.lane);
            let shard = self
                .lanes
                .get(lane_idx)
                .ok_or_else(|| Error::InvalidArgument("invalid approval lane index".into()))?;
            let state = shard.state()?;
            if rep.sequence <= state.checkpointed.sequence
                || rep.sequence > state.committed.sequence
            {
                return Err(Error::Conflict(
                    "slot replacement target is outside active journal window".into(),
                ));
            }
            let physical = shard
                .record(rep.sequence, state.checkpointed.sequence)?
                .ok_or_else(|| Error::corruption("slot replacement physical record missing"))?;
            let header_len = envelope_header_len(physical.mutation())?;
            let total_mut_len = header_len
                .checked_add(rep.logical_mutation.len())
                .ok_or_else(|| {
                    Error::InvalidArgument("slot replacement mutation length overflow".into())
                })?;
            if rep.logical_mutation.is_empty()
                || total_mut_len > MAX_MUTATION_BYTES
                || rep.payload.len() > MAX_OVERRIDE_PAYLOAD_BYTES
            {
                return Err(Error::InvalidArgument(
                    "slot replacement exceeds journal bounds".into(),
                ));
            }
            let mut full_mutation = Vec::with_capacity(total_mut_len);
            full_mutation.extend_from_slice(&physical.mutation()[..header_len]);
            full_mutation.extend_from_slice(&rep.logical_mutation);
            let ov = SlotOverride {
                incarnation: shard.identity.incarnation,
                sequence: rep.sequence,
                mutation: full_mutation,
                payload: rep.payload,
            };
            let key = shard.identity.slot_override_key(rep.sequence);
            let value = ov.encode()?;
            encoded_writes.push((lane_idx, rep.sequence, key, value));
        }

        // Persist overrides in bounded atomic COW transactions respecting Store write limits.
        let limits = self.store().limits().write_limit();
        let mut cursor = 0usize;
        while cursor < encoded_writes.len() {
            let mut end = cursor;
            let mut ops = 0usize;
            let mut bytes = 0usize;
            while end < encoded_writes.len() {
                let entry_bytes = encoded_writes[end].2.len() + encoded_writes[end].3.len();
                if end > cursor
                    && (ops + 1 > limits.operations || bytes + entry_bytes > limits.bytes)
                {
                    break;
                }
                ops += 1;
                bytes += entry_bytes;
                end += 1;
            }
            let chunk = &encoded_writes[cursor..end];
            self.store()
                .transaction_wait(REPLACE_WRITER_WAIT, |tx| {
                    for (_, _, key, value) in chunk {
                        tx.put(key, value)?;
                    }
                    Ok(())
                })
                .inspect_err(|_| self.fence())?;
            for &(lane_idx, seq, _, _) in chunk {
                self.lanes[lane_idx].note_override_installed(seq);
            }
            cursor = end;
        }
        Ok(result)
    }

    fn scan_active_slots_locked(&self) -> Result<(u64, [u64; 2], Vec<ActiveSlot>)> {
        let snapshot = self.store().snapshot()?;
        let (checkpoint_order, _) =
            decode_checkpoint_cursor(snapshot.get(&checkpoint_key(&self.lanes))?.as_deref())?;
        drop(snapshot);

        let mut checkpointed_seqs = [0u64; 2];
        let mut slots = Vec::new();
        for (lane_idx, shard) in self.lanes.iter().enumerate() {
            let (checkpointed, committed) = {
                let state = shard.state()?;
                (state.checkpointed.sequence, state.committed.sequence)
            };
            checkpointed_seqs[lane_idx] = checkpointed;
            for sequence in checkpointed + 1..=committed {
                let physical = shard
                    .record(sequence, checkpointed)?
                    .ok_or_else(|| Error::corruption("Store approval proof missing on scan"))?;
                let physical_payload_digest = physical.extent().hash();
                let header_len = envelope_header_len(physical.mutation())?;
                let (raw_mutation, payload, overridden) =
                    if let Some(ov) = shard.read_slot_override(sequence)? {
                        verify_same_decision_envelope(&physical, &ov.mutation)?;
                        (ov.mutation, ov.payload, true)
                    } else {
                        let size = usize::try_from(physical.payload_bytes()).map_err(|_| {
                            Error::Corruption("approval payload exceeds platform width".into())
                        })?;
                        let mut buf = vec![0u8; size];
                        if size > 0 {
                            shard.read_payload(physical.extent(), &mut buf)?;
                        }
                        (physical.mutation().to_vec(), buf, false)
                    };
                let decision = Decision::decode(&physical)?;
                let operation_id = match decision.origin {
                    Some((inc, seq)) => super::merge::derive_operation_id(inc, seq, 0),
                    None => shard.operation_id(sequence, 0),
                };
                slots.push(ActiveSlot {
                    lane: lane_idx as u8,
                    sequence,
                    order: decision.order,
                    epoch: decision.epoch,
                    term: decision.term,
                    origin: decision.origin,
                    operation_id,
                    raw_mutation,
                    header_len,
                    payload,
                    overridden,
                    physical_payload_digest,
                });
            }
        }
        slots.sort_unstable_by_key(|slot| slot.order);
        Ok((checkpoint_order, checkpointed_seqs, slots))
    }
}
