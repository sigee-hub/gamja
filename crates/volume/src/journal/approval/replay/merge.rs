//! Dual-lane order-preserving merge stream, checkpoint cursor coding, and `GJA2` header helpers.

use super::{
    Decision, Payload, REPLICATED_HEADER, REPLICATED_MAGIC,
    supersede::verify_same_decision_envelope,
};
use crate::journal::{Record, Shard, format::Cursor};
use crate::{Error, Result};
use std::{borrow::Cow, sync::Arc};

type ReplayHead = (Record, Option<Arc<[u8]>>);

pub(super) struct Replay<'a> {
    shard: &'a Shard,
    checkpoint: u64,
    pub(super) cursor: Cursor,
    end: u64,
}

impl<'a> Replay<'a> {
    pub(super) fn new(shard: &'a Shard, end: u64) -> Result<Self> {
        let state = shard.state()?;
        if !(state.checkpointed.sequence..=state.committed.sequence).contains(&end) {
            return Err(Error::Corruption(
                "approval cut outside durable prefix".into(),
            ));
        }
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: state.checkpointed,
            end,
        })
    }

    pub(super) fn from_cursor(shard: &'a Shard, start: Cursor, end: u64) -> Result<Self> {
        let state = shard.state()?;
        if !(state.checkpointed.sequence..=state.committed.sequence).contains(&end)
            || !(state.checkpointed.sequence..=end).contains(&start.sequence)
        {
            return Err(Error::Corruption(
                "approval cursor outside durable prefix".into(),
            ));
        }
        if (start.sequence == state.checkpointed.sequence && start.tail != state.checkpointed.tail)
            || (start.sequence == state.committed.sequence && start.tail != state.committed.tail)
        {
            return Err(Error::Corruption(
                "approval cursor tail disagrees with lane boundary".into(),
            ));
        }
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: start,
            end,
        })
    }

    fn read(&mut self) -> Result<Option<ReplayHead>> {
        if self.cursor.sequence == self.end {
            return Ok(None);
        }
        let seq = self.cursor.sequence + 1;
        let mut record = self.shard.record(seq, self.checkpoint)?.ok_or_else(|| {
            Error::Corruption("Store approval proof missing from recovered lane".into())
        })?;
        // Advance the physical segment cursor using the original on-disk extent.
        self.cursor = self.shard.advance(self.cursor, record.extent())?;
        record.cut = self.cursor;
        let override_payload = if let Some(ov) = self.shard.read_slot_override(seq)? {
            verify_same_decision_envelope(&record, &ov.mutation)?;
            record.mutation = Cow::Owned(ov.mutation);
            record.bytes = ov.payload.len() as u64;
            record.payload_hash = *blake3::hash(&ov.payload).as_bytes();
            Some(Arc::from(ov.payload))
        } else {
            None
        };
        Ok(Some((record, override_payload)))
    }
}

pub(super) fn merge(
    streams: &mut [Replay<'_>; 2],
    maximum: usize,
    apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<bool>,
) -> Result<(usize, u64, u64, [Cursor; 2])> {
    merge_from(streams, maximum, 0, 0, apply)
}

pub(super) fn merge_from(
    streams: &mut [Replay<'_>; 2],
    maximum: usize,
    start_order: u64,
    start_term: u64,
    mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<bool>,
) -> Result<(usize, u64, u64, [Cursor; 2])> {
    let mut ends = streams.each_ref().map(|stream| stream.cursor);
    let mut heads = [streams[0].read()?, streams[1].read()?];
    let mut count = 0;
    let mut last_order = start_order;
    let mut last_term = start_term;
    while count < maximum {
        let Some(lane) = next_lane(&heads)? else {
            break;
        };
        let Some((record, override_payload)) = heads[lane].take() else {
            return Err(Error::Corruption("missing selected approval record".into()));
        };
        let decision = Decision::decode(&record)?;
        if decision.order <= last_order {
            return Err(Error::Corruption(
                "Store approval order repeated or reversed".into(),
            ));
        }
        if decision.term < last_term {
            return Err(Error::Corruption("Store approval term reversed".into()));
        }
        let order = decision.order;
        let term = decision.term;
        let payload = Payload {
            lane,
            shard: streams[lane].shard,
            extent: record.extent(),
            sequence: record.sequence(),
            override_payload,
        };
        if !apply(payload, &record, decision)? {
            break;
        }
        last_order = order;
        last_term = term;
        ends[lane] = record.cut;
        drop(record);
        count += 1;
        if count < maximum {
            heads[lane] = streams[lane].read()?;
        }
    }
    Ok((count, last_order, last_term, ends))
}

pub(super) fn stamp_gja2(
    dst: &mut [u8],
    order: u64,
    epoch: u64,
    term: u64,
    origin_incarnation: [u8; 16],
    origin_sequence: u64,
) {
    dst[..4].copy_from_slice(REPLICATED_MAGIC);
    dst[4..12].copy_from_slice(&order.to_be_bytes());
    dst[12..20].copy_from_slice(&epoch.to_be_bytes());
    dst[20..28].copy_from_slice(&term.to_be_bytes());
    dst[28..44].copy_from_slice(&origin_incarnation);
    dst[44..REPLICATED_HEADER].copy_from_slice(&origin_sequence.to_be_bytes());
}

pub(super) fn derive_operation_id(incarnation: [u8; 16], sequence: u64, part: u8) -> u128 {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/journal/operation/v1");
    hash.update(&incarnation);
    hash.update(&sequence.to_be_bytes());
    if part != 0 {
        hash.update(&[part]);
    }
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    u128::from_be_bytes(first16) >> 1
}

pub(super) const APPROVAL_CHECKPOINT_KEY_BYTES: usize = 32;

pub(super) fn checkpoint_key(lanes: &[Shard; 2]) -> [u8; APPROVAL_CHECKPOINT_KEY_BYTES] {
    let mut key = *b"\x80volume/approval-checkpoint/\x00\x00\x00\x00";
    let mut ids = lanes.each_ref().map(|lane| lane.identity.shard);
    ids.sort_unstable();
    key[28..30].copy_from_slice(&ids[0].to_be_bytes());
    key[30..].copy_from_slice(&ids[1].to_be_bytes());
    key
}

pub(super) fn decode_checkpoint_cursor(value: Option<&[u8]>) -> Result<(u64, u64)> {
    let Some(value) = value else {
        return Ok((0, 0));
    };
    match value.len() {
        8 => {
            let order = model::binary::read_u64_be(value)?;
            if order == 0 {
                return Err(Error::Corruption(
                    "invalid approval checkpoint order".into(),
                ));
            }
            Ok((order, 0))
        }
        16 => {
            let order = model::binary::read_u64_be(&value[..8])?;
            let term = model::binary::read_u64_be(&value[8..])?;
            if order == 0 || term == 0 {
                return Err(Error::Corruption(
                    "invalid replicated approval checkpoint cursor".into(),
                ));
            }
            Ok((order, term))
        }
        _ => Err(Error::Corruption(
            "invalid approval checkpoint order".into(),
        )),
    }
}

fn next_lane(heads: &[Option<ReplayHead>; 2]) -> Result<Option<usize>> {
    match heads {
        [Some((left, _)), Some((right, _))] => {
            let left = Decision::decode(left)?.order;
            let right = Decision::decode(right)?.order;
            if left == right {
                return Err(Error::Corruption("Store approval order repeated".into()));
            }
            Ok(Some(usize::from(left > right)))
        }
        [Some(_), None] => Ok(Some(0)),
        [None, Some(_)] => Ok(Some(1)),
        [None, None] => Ok(None),
    }
}
