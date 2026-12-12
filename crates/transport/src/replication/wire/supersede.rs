//! Binary wire codecs for Tier 1 `SupersedeDescriptors` and `StampDescriptorFormat` RPCs.

use super::{CMD_STAMP_DESCRIPTOR_FORMAT, CMD_SUPERSEDE_DESCRIPTORS};
use crate::wire::{Decoder, Encoder};
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, MAX_SUPERSEDE_BATCH, MAX_SUPERSEDE_DESCRIPTOR_BYTES, ReplicaGroupId, ReplicaId,
    StampDescriptorFormatReply, StampDescriptorFormatRequest, SupersedeDescriptor,
    SupersedeDescriptorsReply, SupersedeDescriptorsRequest, SupersedeOutcome, SupersedeStaleReason,
};
use model::{Error, Result, binary::read_bytes};

pub(crate) fn encode_supersede_request(req: &SupersedeDescriptorsRequest) -> Result<Encoder> {
    req.validate()?;
    let mut e = Encoder::request(CMD_SUPERSEDE_DESCRIPTORS);
    e.fixed(&req.group.0);
    e.u64(req.term.0);
    e.fixed(&req.leader.0);
    let count = model::binary::checked_u32_len(req.commands.len(), "supersede command count")?;
    e.u32(count);
    for cmd in &req.commands {
        e.u32(cmd.shard_id);
        e.u8(cmd.lane);
        e.u64(cmd.slot);
        e.u64(cmd.order);
        e.fixed(&cmd.expected_v1_digest);
        let len = model::binary::checked_u32_len(cmd.v2_bytes.len(), "supersede v2 bytes")?;
        e.u32(len);
        e.raw_slice(&cmd.v2_bytes);
    }
    Ok(e)
}

pub(crate) fn decode_supersede_request(d: &mut Decoder<'_>) -> Result<SupersedeDescriptorsRequest> {
    let group = ReplicaGroupId(read_bytes(d.take(16)?)?);
    let term = AuthorityTerm(d.u64()?);
    let leader = ReplicaId(read_bytes(d.take(16)?)?);
    let count = usize::try_from(d.u32()?)
        .map_err(|_| Error::Corruption("supersede command count exceeds usize".into()))?;
    if count == 0 || count > MAX_SUPERSEDE_BATCH {
        return Err(Error::InvalidArgument(
            "SupersedeDescriptorsRequest command count outside bound".into(),
        ));
    }
    let mut commands = Vec::with_capacity(count);
    for _ in 0..count {
        let shard_id = d.u32()?;
        let lane = d.u8()?;
        let slot = d.u64()?;
        let order = d.u64()?;
        let expected_v1_digest = read_bytes(d.take(32)?)?;
        let len = usize::try_from(d.u32()?)
            .map_err(|_| Error::Corruption("supersede v2 bytes length exceeds usize".into()))?;
        if len == 0 || len > MAX_SUPERSEDE_DESCRIPTOR_BYTES {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptor v2 bytes outside bound".into(),
            ));
        }
        let v2_bytes = Bytes::copy_from_slice(d.take(len)?);
        commands.push(SupersedeDescriptor {
            shard_id,
            lane,
            slot,
            order,
            expected_v1_digest,
            v2_bytes,
        });
    }
    let req = SupersedeDescriptorsRequest {
        group,
        term,
        leader,
        commands,
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn encode_supersede_reply(reply: &SupersedeDescriptorsReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        SupersedeDescriptorsReply::Applied { term, outcomes } => {
            e.u8(0);
            e.u64(term.0);
            let count = model::binary::checked_u32_len(outcomes.len(), "supersede outcome count")?;
            e.u32(count);
            for &outcome in outcomes {
                match outcome {
                    SupersedeOutcome::Applied => e.u8(0),
                    SupersedeOutcome::AlreadySuperseded => e.u8(1),
                    SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::Checkpointed,
                    } => e.u8(2),
                    SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::SlotMissing,
                    } => e.u8(3),
                    SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::DigestMismatch,
                    } => e.u8(4),
                }
            }
        }
        SupersedeDescriptorsReply::StaleTerm { current_term } => {
            e.u8(1);
            e.u64(current_term.0);
        }
    }
    e.finish()
}

pub(crate) fn decode_supersede_reply(d: &mut Decoder<'_>) -> Result<SupersedeDescriptorsReply> {
    match d.u8()? {
        0 => {
            let term = AuthorityTerm(d.u64()?);
            let count = usize::try_from(d.u32()?)
                .map_err(|_| Error::Corruption("supersede outcome count exceeds usize".into()))?;
            if count > MAX_SUPERSEDE_BATCH {
                return Err(Error::Corruption(
                    "supersede outcome count exceeds bound".into(),
                ));
            }
            let mut outcomes = Vec::with_capacity(count);
            for _ in 0..count {
                let outcome = match d.u8()? {
                    0 => SupersedeOutcome::Applied,
                    1 => SupersedeOutcome::AlreadySuperseded,
                    2 => SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::Checkpointed,
                    },
                    3 => SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::SlotMissing,
                    },
                    4 => SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::DigestMismatch,
                    },
                    _ => return Err(Error::Corruption("invalid SupersedeOutcome tag".into())),
                };
                outcomes.push(outcome);
            }
            Ok(SupersedeDescriptorsReply::Applied { term, outcomes })
        }
        1 => Ok(SupersedeDescriptorsReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        _ => Err(Error::Corruption(
            "invalid SupersedeDescriptorsReply tag".into(),
        )),
    }
}

pub(crate) fn encode_stamp_request(req: StampDescriptorFormatRequest) -> Result<Encoder> {
    req.validate()?;
    let mut e = Encoder::request(CMD_STAMP_DESCRIPTOR_FORMAT);
    e.fixed(&req.group.0);
    e.u64(req.term.0);
    e.fixed(&req.leader.0);
    e.u32(req.shard_id);
    e.u64(req.through_order);
    Ok(e)
}

pub(crate) fn decode_stamp_request(d: &mut Decoder<'_>) -> Result<StampDescriptorFormatRequest> {
    let req = StampDescriptorFormatRequest {
        group: ReplicaGroupId(read_bytes(d.take(16)?)?),
        term: AuthorityTerm(d.u64()?),
        leader: ReplicaId(read_bytes(d.take(16)?)?),
        shard_id: d.u32()?,
        through_order: d.u64()?,
    };
    req.validate()?;
    Ok(req)
}

pub(crate) fn encode_stamp_reply(reply: StampDescriptorFormatReply) -> Result<Vec<u8>> {
    let mut e = Encoder::response();
    match reply {
        StampDescriptorFormatReply::Stamped { term } => {
            e.u8(0);
            e.u64(term.0);
        }
        StampDescriptorFormatReply::V1SlotsRemaining { term, remaining } => {
            e.u8(1);
            e.u64(term.0);
            e.u32(remaining);
        }
        StampDescriptorFormatReply::StaleTerm { current_term } => {
            e.u8(2);
            e.u64(current_term.0);
        }
        StampDescriptorFormatReply::LogBehind {
            term,
            committed_order,
        } => {
            e.u8(3);
            e.u64(term.0);
            e.u64(committed_order);
        }
    }
    e.finish()
}

pub(crate) fn decode_stamp_reply(d: &mut Decoder<'_>) -> Result<StampDescriptorFormatReply> {
    match d.u8()? {
        0 => Ok(StampDescriptorFormatReply::Stamped {
            term: AuthorityTerm(d.u64()?),
        }),
        1 => Ok(StampDescriptorFormatReply::V1SlotsRemaining {
            term: AuthorityTerm(d.u64()?),
            remaining: d.u32()?,
        }),
        2 => Ok(StampDescriptorFormatReply::StaleTerm {
            current_term: AuthorityTerm(d.u64()?),
        }),
        3 => Ok(StampDescriptorFormatReply::LogBehind {
            term: AuthorityTerm(d.u64()?),
            committed_order: d.u64()?,
        }),
        _ => Err(Error::Corruption(
            "invalid StampDescriptorFormatReply tag".into(),
        )),
    }
}
