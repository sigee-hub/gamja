//! The approval journal as the single durable authority of the Tier 1 replicated log.
//!
//! Every replicated entry (its order, creation term, origin and payload) lives in exactly one
//! place: the journal lanes. Entries above [`ApprovalJournal::projected_order`] are durable but
//! uncommitted: they are invisible to readers, never checkpointed, and remain removable by
//! [`ApprovalJournal::truncate_after`]. Commit makes them visible through
//! [`ApprovalJournal::project_through`], after which they are immutable.

use super::{
    ApprovalJournal, Decision, Payload,
    merge::{Replay, checkpoint_key, decode_checkpoint_cursor, merge, merge_from},
};
use crate::journal::{Record, Shard, format::Cursor};
use crate::{Error, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence shared with the checkpoint lock.
use std::sync::{MutexGuard, atomic::Ordering};

/// One durable replicated journal entry read back for log matching and shipping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub order: u64,
    pub epoch: u64,
    /// Authority term the entry was created in.
    pub term: u64,
    pub origin_incarnation: [u8; 16],
    pub origin_sequence: u64,
    pub mutation: Vec<u8>,
    pub payload_hash: [u8; 32],
    /// Payload bytes, present only when the read asked for them.
    pub payload: Option<Vec<u8>>,
}

/// Opaque journal-owned position after a sequential log read, allowing the next
/// read to resume directly at both lanes without rescanning from the checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogReadCursor {
    order: u64,
    term: u64,
    instance: u64,
    generation: u64,
    incarnations: [[u8; 16]; 2],
    lanes: [Cursor; 2],
}

impl LogReadCursor {
    /// Highest approval order covered by this cursor.
    pub fn order(&self) -> u64 {
        self.order
    }

    /// Creation term of [`Self::order`].
    pub fn term(&self) -> u64 {
        self.term
    }
}

/// One sequential page of replicated log entries and the cursor after its last entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRead {
    pub entries: Vec<LogEntry>,
    pub cursor: Option<LogReadCursor>,
}

/// Replay streams over every durable (committed-to-disk) record of both lanes.
///
/// Each lane's state lock is released before the next is taken: both share one lock level.
pub(super) fn durable_streams(lanes: &[Shard; 2]) -> Result<[Replay<'_>; 2]> {
    let first = lanes[0].state()?.committed.sequence;
    let second = lanes[1].state()?.committed.sequence;
    Ok([
        Replay::new(&lanes[0], first)?,
        Replay::new(&lanes[1], second)?,
    ])
}

/// Highest durable `(order, term)` across both lanes, or `base` (the checkpoint) when empty.
pub(super) fn log_end(lanes: &[Shard; 2], base: (u64, u64)) -> Result<(u64, u64)> {
    let mut streams = durable_streams(lanes)?;
    let (count, order, term, _) = merge(&mut streams, usize::MAX, |_, _, _| Ok(true))?;
    Ok(if count == 0 {
        base
    } else {
        (base.0.max(order), base.1.max(term))
    })
}

impl ApprovalJournal {
    /// Highest approval order projected into read views (the locally known committed prefix).
    pub fn projected_order(&self) -> u64 {
        self.projected.load(Ordering::Acquire)
    }

    /// Project every durable record with order `<= order` that is not yet visible, in global
    /// order, and return the new projected order.
    ///
    /// The caller asserts the records are committed. Leadership barriers commit without reaching
    /// `project`. A projection failure after any record was projected fences the journal
    /// ([`Error::OutcomeUnknown`]), as on the primary path.
    pub fn project_through(
        &self,
        order: u64,
        mut project: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        self.project_locked(order, &mut project)
    }

    /// [`Self::project_through`] for a caller already holding the replication gate.
    pub(super) fn project_locked(
        &self,
        order: u64,
        project: &mut impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<u64> {
        let _scan = self.scan_lock()?;
        self.healthy()?;
        let target = order.min(self.order.load(Ordering::Acquire));
        let before = self.projected.load(Ordering::Acquire);
        if target <= before {
            return Ok(before);
        }
        let visible = self.visible_sequences();
        let mut advanced = visible;
        let mut projected = before;
        let mut streams = self.streams()?;
        let result = merge(&mut streams, usize::MAX, |payload, record, decision| {
            let lane = payload.lane();
            if record.sequence() <= visible[lane] {
                return Ok(true);
            }
            if decision.order > target {
                return Ok(false);
            }
            let order = decision.order;
            if !decision.is_barrier() {
                project(payload, record, decision)?;
            }
            advanced[lane] = record.sequence();
            projected = order;
            Ok(true)
        });
        if let Err(error) = result {
            if projected == before {
                return Err(error);
            }
            self.fence();
            return Err(Error::OutcomeUnknown(
                format!("committed approval needs projection replay: {error}").into(),
            ));
        }
        for (lane, sequence) in advanced.into_iter().enumerate() {
            self.visible[lane].store(sequence, Ordering::SeqCst);
        }
        self.projected.store(projected, Ordering::Release);
        Ok(projected)
    }

    /// Read up to `max_entries` durable replicated entries with order `> after_order`.
    ///
    /// When `cursor` matches `after_order` and remains within the current durable, non-truncated
    /// window, the read resumes directly from both lane cursors instead of scanning from the
    /// checkpoint. Payload bytes are read only when `with_payload` is set, bounded by
    /// `max_payload_bytes` (the first entry is always returned). Entries at or below the
    /// checkpoint are no longer held by the journal and are not returned.
    pub fn read_log(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<LogRead> {
        self.healthy()?;
        let _scan = self.scan_lock()?;
        if max_entries == 0 || after_order >= self.order.load(Ordering::Acquire) {
            return Ok(LogRead {
                entries: Vec::new(),
                cursor: None,
            });
        }
        let generation = self.truncation_generation.load(Ordering::Acquire);
        let incarnations = self.lane_incarnations();
        let (mut streams, resumed) =
            self.streams_from(after_order, cursor, generation, incarnations)?;
        let (maximum, start_order, start_term) = match resumed {
            Some(valid) => (max_entries, valid.order, valid.term),
            None => (usize::MAX, 0, 0),
        };
        let mut entries = Vec::new();
        let mut payload_bytes = 0usize;
        let (_, last_order, last_term, ends) = merge_from(
            &mut streams,
            maximum,
            start_order,
            start_term,
            |payload, record, decision| {
                if decision.order <= after_order {
                    return Ok(true);
                }
                if entries.len() >= max_entries {
                    return Ok(false);
                }
                let (origin_incarnation, origin_sequence) = decision.origin.ok_or_else(|| {
                    Error::Conflict("approval journal record is not a replicated entry".into())
                })?;
                let bytes = if with_payload {
                    let size = usize::try_from(record.payload_bytes()).map_err(|_| {
                        Error::Corruption("approval payload exceeds platform width".into())
                    })?;
                    if !entries.is_empty() && payload_bytes.saturating_add(size) > max_payload_bytes
                    {
                        return Ok(false);
                    }
                    let mut buffer = vec![0; size];
                    payload.read(&mut buffer)?;
                    payload_bytes = payload_bytes.saturating_add(size);
                    Some(buffer)
                } else {
                    None
                };
                entries.push(LogEntry {
                    order: decision.order,
                    epoch: decision.epoch,
                    term: decision.term,
                    origin_incarnation,
                    origin_sequence,
                    mutation: decision.mutation.to_vec(),
                    payload_hash: record.extent().hash(),
                    payload: bytes,
                });
                Ok(true)
            },
        )?;
        let next_cursor = (!entries.is_empty()).then_some(LogReadCursor {
            order: last_order,
            term: last_term,
            instance: self.instance,
            generation,
            incarnations,
            lanes: ends,
        });
        Ok(LogRead {
            entries,
            cursor: next_cursor,
        })
    }

    /// Creation term of the durable entry at `order` (`Some(0)` for the empty prefix), or `None`
    /// when the entry is not held: beyond the log end, or retired below the checkpoint.
    ///
    /// Terms never decrease along the log, so the checkpointed term is the term of the entry at
    /// exactly the checkpoint order.
    pub fn term_at(&self, order: u64) -> Result<Option<u64>> {
        if order == 0 {
            return Ok(Some(0));
        }
        self.healthy()?;
        let _scan = self.scan_lock()?;
        let (checkpoint_order, checkpoint_term) = self.checkpoint_cursor()?;
        if order == checkpoint_order {
            return Ok(Some(checkpoint_term));
        }
        if order < checkpoint_order || order > self.order.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut found = None;
        let mut streams = self.streams()?;
        merge(&mut streams, usize::MAX, |_, _, decision| {
            if decision.order >= order {
                found = (decision.order == order).then_some(decision.term);
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }

    /// Remove every durable record with order `> order`, on both lanes.
    ///
    /// Only the unprojected (uncommitted) suffix is removable: `order` below
    /// [`Self::projected_order`] is rejected with [`Error::Conflict`]. The removal is crash-safe
    /// (see [`Shard::trim_after`]); a failure part-way fences the journal.
    pub fn truncate_after(&self, order: u64) -> Result<()> {
        self.healthy()?;
        let _gate = self.replication_gate.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval replication gate poisoned".into())
        })?;
        let _scan = self.scan_lock()?;
        self.healthy()?;
        if order >= self.order.load(Ordering::Acquire) {
            return Ok(());
        }
        if order < self.projected.load(Ordering::Acquire) {
            return Err(Error::Conflict(
                "cannot truncate committed approval records".into(),
            ));
        }
        let mut cuts: [Option<u64>; 2] = [None, None];
        {
            let mut streams = self.streams()?;
            merge(&mut streams, usize::MAX, |payload, record, decision| {
                let lane = payload.lane();
                if decision.order > order && cuts[lane].is_none() {
                    cuts[lane] = Some(record.sequence());
                }
                Ok(true)
            })?;
        }
        self.truncation_generation.fetch_add(1, Ordering::Release);
        let visible = self.visible_sequences();
        for (lane, cut) in cuts.into_iter().enumerate() {
            let Some(first_removed) = cut else {
                continue;
            };
            if first_removed <= visible[lane] {
                self.fence();
                return Err(Error::Corruption(
                    "uncommitted approval record is already visible".into(),
                ));
            }
            self.lanes[lane]
                .trim_after(first_removed - 1)
                .map_err(|error| {
                    self.fence();
                    Error::OutcomeUnknown(
                        format!("approval truncation interrupted: {error}").into(),
                    )
                })?;
        }
        let (last_order, last_term) = log_end(&self.lanes, self.checkpoint_cursor()?)?;
        self.term.store(last_term, Ordering::Release);
        self.order.store(last_order, Ordering::Release);
        Ok(())
    }

    /// Hold the checkpoint lock so no proof slot of the scanned window is reused mid-read.
    #[allow(clippy::disallowed_types)]
    pub(super) fn scan_lock(&self) -> Result<MutexGuard<'_, ()>> {
        self.checkpoint.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("approval checkpoint lock poisoned".into())
        })
    }

    fn streams(&self) -> Result<[Replay<'_>; 2]> {
        durable_streams(&self.lanes)
    }

    fn lane_incarnations(&self) -> [[u8; 16]; 2] {
        [
            self.lanes[0].identity.incarnation,
            self.lanes[1].identity.incarnation,
        ]
    }

    fn streams_from(
        &self,
        after_order: u64,
        cursor: Option<LogReadCursor>,
        generation: u64,
        incarnations: [[u8; 16]; 2],
    ) -> Result<([Replay<'_>; 2], Option<LogReadCursor>)> {
        let Some(candidate) = cursor else {
            return Ok((self.streams()?, None));
        };
        if candidate.order != after_order
            || candidate.instance != self.instance
            || candidate.generation != generation
            || candidate.incarnations != incarnations
        {
            return Ok((self.streams()?, None));
        }
        let first = {
            let state = self.lanes[0].state()?;
            (state.checkpointed.sequence, state.committed.sequence)
        };
        let second = {
            let state = self.lanes[1].state()?;
            (state.checkpointed.sequence, state.committed.sequence)
        };
        let bounds = [first, second];
        let in_window =
            bounds
                .iter()
                .zip(candidate.lanes.iter())
                .all(|(&(checkpointed, committed), lane)| {
                    (checkpointed..=committed).contains(&lane.sequence)
                });
        if !in_window {
            return Ok((self.streams()?, None));
        }
        Ok((
            [
                Replay::from_cursor(&self.lanes[0], candidate.lanes[0], bounds[0].1)?,
                Replay::from_cursor(&self.lanes[1], candidate.lanes[1], bounds[1].1)?,
            ],
            Some(candidate),
        ))
    }

    fn checkpoint_cursor(&self) -> Result<(u64, u64)> {
        let snapshot = self.store().snapshot()?;
        decode_checkpoint_cursor(snapshot.get(&checkpoint_key(&self.lanes))?.as_deref())
    }
}
