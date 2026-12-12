//! Replicated replace-at-slot migration from v1 to v2 S3 approval descriptors.
//!
//! This module is the **single** owner of the v1 descriptor decoder and the v2 format stamp.
//! Until the format stamp is durably written, readers decode v1 descriptors exclusively through
//! [`decode_unstamped_v1_descriptor`]. Once the stamp is persisted (only after a scan of all lanes
//! observes zero v1 slots), any v1 descriptor encountered fails closed with [`Error::Corruption`].

use super::{
    OBJ2_MAGIC,
    entry::{
        DESCRIPTOR_V2, Descriptor, Entry, HAS_S3_SOURCE, MAX_BUCKET_BYTES, MUTATION_BYTES,
        decode_ptrs, encode_descriptor, key_hash, parse_v2_descriptor_parts,
    },
};
use crate::approval::Runtime;
use bytes::Bytes;
use contracts::{
    replication::{
        MAX_SUPERSEDE_BATCH, MAX_SUPERSEDE_BATCH_BYTES, SupersedeDescriptor, SupersedeOutcome,
        SupersedeStaleReason,
    },
    s3_events::{ObjectCreatedKind, S3EventOwner, S3EventPublicationSource},
    shield::MAX_CALLER_PRINCIPAL_BYTES,
    slab::ExtentPtr,
};
use model::{
    Error, MAX_RESULT_BYTES, ObjectInfo, ObjectReference, OperationId, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic},
    decode_publication_result,
};
use replication::StampQuorumOutcome;
use std::{collections::HashMap, time::Duration};
use volume::{
    Store,
    budget::MemoryLease,
    journal::approval::{ActiveSlot, SlotReplacement},
};

/// Durable COW Store key holding the sealed v2 descriptor format stamp.
pub const S3_DESCRIPTOR_V2_STAMP_KEY: &[u8] = b"\x80pool/s3-descriptor-v2-stamp";

const STAMP_MAGIC: &[u8; 8] = &Magic::PoolS3DescriptorV2Stamp.as_8();
const STAMP_VERSION: u16 = 2;
const STAMP_BODY_BYTES: usize = 8 + 2;
const STAMP_TOTAL_BYTES: usize = STAMP_BODY_BYTES + 32;
const STAMP_WRITER_WAIT: Duration = Duration::from_secs(5);
const MAX_MIGRATION_PASSES: usize = 128;

/// Summary returned by [`migrate_runtime`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub already_stamped: bool,
    pub superseded: usize,
    pub already_superseded: usize,
    pub stale: usize,
    pub stamped: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FormatStamp {
    version: u16,
}

impl FormatStamp {
    fn encode(&self) -> Result<Vec<u8>> {
        if self.version != STAMP_VERSION {
            return Err(Error::InvalidArgument(
                "invalid S3 descriptor format stamp version".into(),
            ));
        }
        let mut writer = BinaryWriter::with_capacity(STAMP_TOTAL_BYTES);
        writer.write_bytes(STAMP_MAGIC);
        writer.write_u16(self.version, Endian::Big);
        let digest = *blake3::hash(writer.as_bytes()).as_bytes();
        writer.write_bytes(&digest);
        Ok(writer.into_bytes())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != STAMP_TOTAL_BYTES {
            return Err(Error::corruption(
                "invalid S3 descriptor format stamp length",
            ));
        }
        let (body, trailer) = bytes.split_at(STAMP_BODY_BYTES);
        if blake3::hash(body).as_bytes() != trailer {
            return Err(Error::corruption(
                "S3 descriptor format stamp digest mismatch",
            ));
        }
        let mut reader = BinaryReader::new(body, "S3 descriptor format stamp");
        reader.expect_magic(STAMP_MAGIC)?;
        let version = reader.read_u16(Endian::Big)?;
        reader.finish()?;
        if version != STAMP_VERSION {
            return Err(Error::corruption(
                "unsupported S3 descriptor format stamp version",
            ));
        }
        Ok(Self { version })
    }
}

/// Returns `true` when `store` carries the durable v2 S3 approval descriptor format stamp.
pub fn is_v2_stamped(store: &Store) -> Result<bool> {
    let Some(raw) = store.snapshot()?.get(S3_DESCRIPTOR_V2_STAMP_KEY)? else {
        return Ok(false);
    };
    let _ = FormatStamp::decode(&raw)?;
    Ok(true)
}

/// Decode a v1 S3 approval descriptor **only** while the store has not yet been v2-stamped.
///
/// Any v1 descriptor encountered after the v2 format stamp is persisted fails closed with
/// [`Error::Corruption`].
pub(super) fn decode_unstamped_v1_descriptor(
    store: &Store,
    bytes: &[u8],
    expected_key_hash: [u8; 32],
    memory: MemoryLease,
) -> Result<Descriptor> {
    if is_v2_stamped(store)? {
        return Err(Error::corruption(
            "v1 S3 approval descriptor encountered after v2 format stamp",
        ));
    }
    let (object, source, ptrs) = decode_v1_descriptor_raw(bytes, expected_key_hash)?;
    Ok(Descriptor {
        object,
        source,
        ptrs,
        memory,
    })
}

/// The sole v1 S3 approval descriptor decoder in the codebase.
fn decode_v1_descriptor_raw(
    bytes: &[u8],
    expected_key_hash: [u8; 32],
) -> Result<(ObjectInfo, Option<S3EventPublicationSource>, Vec<ExtentPtr>)> {
    let (size_raw, contents) = bytes.split_first_chunk::<4>().ok_or_else(|| {
        Error::corruption("Native S3 v1 journal object descriptor length differs")
    })?;
    let flags = u32::from_be_bytes(*size_raw);
    if flags & DESCRIPTOR_V2 != 0 {
        return Err(Error::corruption(
            "expected v1 S3 approval descriptor, found v2",
        ));
    }
    let size = (flags & !HAS_S3_SOURCE) as usize;
    let (object_bytes, tail) = contents
        .split_at_checked(size)
        .filter(|_| size <= MAX_RESULT_BYTES)
        .ok_or_else(|| {
            Error::corruption("Native S3 v1 journal object descriptor length differs")
        })?;
    let object = decode_publication_result(object_bytes)?;
    let mut tail = BinaryReader::new(tail, "S3 v1 approval descriptor");
    let source = if flags & HAS_S3_SOURCE != 0 {
        let kind = ObjectCreatedKind::from_tag(tail.read_u8()?)?;
        let bucket = tail.read_str_u16(MAX_BUCKET_BYTES, "S3 bucket", Endian::Big)?;
        let principal =
            tail.read_str_u16(MAX_CALLER_PRINCIPAL_BYTES, "S3 principal", Endian::Big)?;
        Some(S3EventPublicationSource {
            kind,
            bucket: bucket.to_owned(),
            principal: principal.to_owned(),
            owner: S3EventOwner::Unverified,
        })
    } else {
        None
    };
    let ptrs = decode_ptrs(tail.remaining())?;
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::corruption(
            "Native S3 v1 journal descriptor is not a Blob",
        ));
    };
    if key_hash(object.dataset_id, &object.key) != expected_key_hash
        || object.size != ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum::<u64>()
        || object.size > contracts::MAX_BUFFERED_PUT_BYTES as u64
        || object.content_hash != Some(receipt.content_hash)
    {
        return Err(Error::corruption(
            "Native S3 v1 journal descriptor identity differs",
        ));
    }
    Ok((object, source, ptrs))
}

fn transcode_v1_to_v2(
    v1_bytes: &[u8],
    expected_key_hash: [u8; 32],
    expected_operation_id: OperationId,
) -> Result<Vec<u8>> {
    let (object, source, ptrs) = decode_v1_descriptor_raw(v1_bytes, expected_key_hash)?;
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::corruption(
            "Native S3 v1 journal descriptor has no Blob identity",
        ));
    };
    if receipt.operation_id != expected_operation_id {
        return Err(Error::corruption(
            "Native S3 v1 journal descriptor operation differs from its lane",
        ));
    }
    encode_descriptor(&object, &ptrs, source.as_ref())
}

fn is_v1_obj2_slot(slot: &ActiveSlot) -> bool {
    slot.logical_mutation().starts_with(OBJ2_MAGIC)
        && slot.logical_mutation().len() == MUTATION_BYTES
        && slot
            .payload
            .first_chunk::<4>()
            .is_some_and(|raw| (u32::from_be_bytes(*raw) & DESCRIPTOR_V2) == 0)
}

fn obj2_key_hash(logical_mutation: &[u8]) -> Result<[u8; 32]> {
    if logical_mutation.len() != MUTATION_BYTES || !logical_mutation.starts_with(OBJ2_MAGIC) {
        return Err(Error::corruption("invalid OBJ2 logical mutation"));
    }
    model::binary::read_bytes::<32>(&logical_mutation[4..36])
}

fn descriptor_flags(bytes: &[u8]) -> Option<u32> {
    bytes.first_chunk::<4>().map(|raw| u32::from_be_bytes(*raw))
}

/// Scan all active journal lanes of `runtime` and build one [`SupersedeDescriptor`] per v1 slot.
///
/// Keeps zero progress state: rescanning always yields only the remaining v1 slots.
pub fn scan_v1_slots(runtime: &Runtime) -> Result<Vec<SupersedeDescriptor>> {
    let (_, _, active_slots) = runtime.bound.shared.executor.scan_active_slots()?;
    let shard_id = runtime.shard_id();
    let mut commands = Vec::new();
    for slot in active_slots {
        if !is_v1_obj2_slot(&slot) {
            continue;
        }
        let expected_v1_digest = *blake3::hash(&slot.payload).as_bytes();
        let slot_key_hash = obj2_key_hash(slot.logical_mutation())?;
        let v2_bytes =
            transcode_v1_to_v2(&slot.payload, slot_key_hash, OperationId(slot.operation_id))?;
        commands.push(SupersedeDescriptor {
            shard_id,
            lane: slot.lane,
            slot: slot.sequence,
            order: slot.order,
            expected_v1_digest,
            v2_bytes: Bytes::from(v2_bytes),
        });
    }
    Ok(commands)
}

/// Scan already-superseded (overridden) v2 slots to build idempotent `SupersedeDescriptor`
/// commands for healing lagging followers that missed earlier supersedes.
fn scan_overridden_v2_slots(runtime: &Runtime) -> Result<Vec<SupersedeDescriptor>> {
    let (_, _, active_slots) = runtime.bound.shared.executor.scan_active_slots()?;
    let shard_id = runtime.shard_id();
    let mut commands = Vec::new();
    for slot in active_slots {
        if !slot.overridden
            || !slot.logical_mutation().starts_with(OBJ2_MAGIC)
            || slot.logical_mutation().len() != MUTATION_BYTES
        {
            continue;
        }
        if descriptor_flags(&slot.payload).is_none_or(|f| (f & DESCRIPTOR_V2) == 0) {
            continue;
        }
        commands.push(SupersedeDescriptor {
            shard_id,
            lane: slot.lane,
            slot: slot.sequence,
            order: slot.order,
            expected_v1_digest: slot.physical_payload_digest,
            v2_bytes: Bytes::from(slot.payload),
        });
    }
    Ok(commands)
}

/// Deterministically apply a batch of [`SupersedeDescriptor`] commands to `runtime` without
/// consuming any free journal ring slot.
pub fn apply_supersede_descriptors(
    runtime: &Runtime,
    commands: &[SupersedeDescriptor],
) -> Result<Vec<SupersedeOutcome>> {
    for cmd in commands {
        cmd.validate()?;
    }
    runtime.bound.shared.executor.apply_slot_replacements(
        |checkpoint_order, checkpointed_seqs, active_slots| {
            plan_supersede_batch(checkpoint_order, checkpointed_seqs, active_slots, commands)
        },
    )
}

fn plan_supersede_batch(
    checkpoint_order: u64,
    checkpointed_seqs: [u64; 2],
    active_slots: &[ActiveSlot],
    commands: &[SupersedeDescriptor],
) -> Result<(Vec<SlotReplacement>, Vec<SupersedeOutcome>)> {
    let mut replacements = Vec::new();
    let mut planned_payloads: HashMap<(u8, u64), Vec<u8>> = HashMap::new();
    let mut outcomes = Vec::with_capacity(commands.len());

    for cmd in commands {
        let (v2_object, v2_source, _) = parse_v2_descriptor_parts(&cmd.v2_bytes)?;
        let ObjectReference::Blob(v2_receipt) = &v2_object.reference else {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptor v2 payload has no Blob identity".into(),
            ));
        };
        if v2_source
            .as_ref()
            .is_some_and(|src| src.owner != S3EventOwner::Unverified)
        {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptor v2 owner must be Unverified".into(),
            ));
        }
        let v2_op_id = v2_receipt.operation_id;
        let v2_key_hash = key_hash(v2_object.dataset_id, &v2_object.key);

        let target = locate_target_slot(checkpoint_order, checkpointed_seqs, active_slots, cmd);
        let target = match target {
            SlotLookup::Found(slot) => slot,
            SlotLookup::Stale(reason) => {
                outcomes.push(SupersedeOutcome::Stale { reason });
                continue;
            }
        };

        if !target.logical_mutation().starts_with(OBJ2_MAGIC)
            || target.logical_mutation().len() != MUTATION_BYTES
        {
            outcomes.push(SupersedeOutcome::Stale {
                reason: SupersedeStaleReason::DigestMismatch,
            });
            continue;
        }

        let effective_bytes = planned_payloads
            .get(&(target.lane, target.sequence))
            .map(Vec::as_slice)
            .unwrap_or(&target.payload);

        let Some(flags) = descriptor_flags(effective_bytes) else {
            outcomes.push(SupersedeOutcome::Stale {
                reason: SupersedeStaleReason::DigestMismatch,
            });
            continue;
        };

        if flags & DESCRIPTOR_V2 != 0 {
            let outcome = match parse_v2_descriptor_parts(effective_bytes) {
                Ok((existing_obj, _, _)) => match &existing_obj.reference {
                    ObjectReference::Blob(existing_receipt)
                        if existing_receipt.operation_id == v2_op_id
                            && key_hash(existing_obj.dataset_id, &existing_obj.key)
                                == v2_key_hash =>
                    {
                        SupersedeOutcome::AlreadySuperseded
                    }
                    _ => SupersedeOutcome::Stale {
                        reason: SupersedeStaleReason::DigestMismatch,
                    },
                },
                Err(_) => SupersedeOutcome::Stale {
                    reason: SupersedeStaleReason::DigestMismatch,
                },
            };
            outcomes.push(outcome);
            continue;
        }

        if *blake3::hash(effective_bytes).as_bytes() != cmd.expected_v1_digest {
            outcomes.push(SupersedeOutcome::Stale {
                reason: SupersedeStaleReason::DigestMismatch,
            });
            continue;
        }

        let slot_key_hash = obj2_key_hash(target.logical_mutation())?;
        let expected_v2 = transcode_v1_to_v2(
            effective_bytes,
            slot_key_hash,
            OperationId(target.operation_id),
        )?;
        if expected_v2 != cmd.v2_bytes.as_ref() || v2_op_id != OperationId(target.operation_id) {
            return Err(Error::InvalidArgument(
                "SupersedeDescriptor v2 bytes disagree with v1 slot transcoding".into(),
            ));
        }

        let logical_mutation = Entry::mutation(v2_key_hash, &cmd.v2_bytes)?.to_vec();
        let payload = cmd.v2_bytes.to_vec();
        planned_payloads.insert((target.lane, target.sequence), payload.clone());
        replacements.push(SlotReplacement {
            lane: target.lane,
            sequence: target.sequence,
            logical_mutation,
            payload,
        });
        outcomes.push(SupersedeOutcome::Applied);
    }

    Ok((replacements, outcomes))
}

enum SlotLookup<'a> {
    Found(&'a ActiveSlot),
    Stale(SupersedeStaleReason),
}

fn locate_target_slot<'a>(
    checkpoint_order: u64,
    checkpointed_seqs: [u64; 2],
    active_slots: &'a [ActiveSlot],
    cmd: &SupersedeDescriptor,
) -> SlotLookup<'a> {
    if cmd.order > 0 && cmd.order <= checkpoint_order {
        return SlotLookup::Stale(SupersedeStaleReason::Checkpointed);
    }
    if let Some(exact) = active_slots.iter().find(|slot| {
        slot.lane == cmd.lane
            && slot.sequence == cmd.slot
            && (cmd.order == 0 || slot.order == cmd.order)
    }) {
        return SlotLookup::Found(exact);
    }
    if cmd.order > 0
        && let Some(by_order) = active_slots.iter().find(|slot| slot.order == cmd.order)
    {
        return SlotLookup::Found(by_order);
    }
    if cmd.order == 0 && cmd.slot <= checkpointed_seqs[usize::from(cmd.lane)] {
        return SlotLookup::Stale(SupersedeStaleReason::Checkpointed);
    }
    SlotLookup::Stale(SupersedeStaleReason::SlotMissing)
}

/// Atomically persist the v2 descriptor format stamp if and only if zero v1 slots remain across
/// all journal lanes.
///
/// Returns `Ok(0)` when stamped (or already stamped), or `Ok(remaining)` (`> 0`) without writing
/// the stamp when v1 slots still exist.
pub fn apply_format_stamp(runtime: &Runtime) -> Result<u32> {
    runtime
        .bound
        .shared
        .executor
        .with_slot_scan_gate(|_, _, active_slots| {
            let remaining = active_slots
                .iter()
                .filter(|slot| is_v1_obj2_slot(slot))
                .count();
            if remaining > 0 {
                return Ok(u32::try_from(remaining).unwrap_or(u32::MAX));
            }
            let store = &runtime.bound.pool.store;
            if !is_v2_stamped(store)? {
                let encoded = FormatStamp {
                    version: STAMP_VERSION,
                }
                .encode()?;
                store.transaction_wait(STAMP_WRITER_WAIT, |tx| {
                    tx.put(S3_DESCRIPTOR_V2_STAMP_KEY, &encoded)
                })?;
            }
            Ok(0)
        })
}

/// Run stateless v1 -> v2 descriptor migration across all lanes of `runtime`, followed by the
/// separate replicated format stamp write once zero v1 slots remain.
pub fn migrate_runtime(runtime: &Runtime) -> Result<MigrationReport> {
    migrate_runtime_batched(runtime, MAX_SUPERSEDE_BATCH)
}

/// Same as [`migrate_runtime`] with a caller-bounded commands-per-write batch size (for tests).
pub fn migrate_runtime_batched(
    runtime: &Runtime,
    max_commands_per_write: usize,
) -> Result<MigrationReport> {
    if max_commands_per_write == 0 || max_commands_per_write > MAX_SUPERSEDE_BATCH {
        return Err(Error::InvalidArgument(
            "migration batch size outside bound".into(),
        ));
    }
    runtime.require_writable()?;
    if is_v2_stamped(&runtime.bound.pool.store)? {
        return Ok(MigrationReport {
            already_stamped: true,
            ..MigrationReport::default()
        });
    }

    let mut report = MigrationReport::default();
    for _ in 0..MAX_MIGRATION_PASSES {
        let commands = scan_v1_slots(runtime)?;
        if commands.is_empty() {
            issue_replicated_stamp(runtime, max_commands_per_write)?;
            report.stamped = true;
            return Ok(report);
        }
        for chunk in chunk_commands(&commands, max_commands_per_write) {
            let outcomes = runtime.execute_supersede_batch(chunk)?;
            for outcome in outcomes {
                match outcome {
                    SupersedeOutcome::Applied => report.superseded += 1,
                    SupersedeOutcome::AlreadySuperseded => report.already_superseded += 1,
                    SupersedeOutcome::Stale { .. } => report.stale += 1,
                }
            }
        }
    }
    Err(Error::ResourceExhausted(
        "S3 descriptor migration exceeded maximum scan passes".into(),
    ))
}

fn issue_replicated_stamp(runtime: &Runtime, max_commands_per_write: usize) -> Result<()> {
    if let Some(coord) = runtime.quorum() {
        let shard_id = runtime.shard_id();
        match coord.replicate_stamp_descriptor_format(shard_id)? {
            StampQuorumOutcome::Reached => {}
            StampQuorumOutcome::PeersHaveV1Slots => {
                // The stamp RPC catches peers up through the committed prefix before scanning.
                // Replay overrides for peers that missed supersedes or their original append.
                let heal = scan_overridden_v2_slots(runtime)?;
                for chunk in chunk_commands(&heal, max_commands_per_write) {
                    coord.replicate_supersede_descriptors(chunk.to_vec())?;
                }
                match coord.replicate_stamp_descriptor_format(shard_id)? {
                    StampQuorumOutcome::Reached => {}
                    StampQuorumOutcome::PeersHaveV1Slots => {
                        return Err(Error::Conflict(
                            "quorum peers still report unmigrated v1 S3 descriptors".into(),
                        ));
                    }
                }
            }
        }
    }
    let remaining = apply_format_stamp(runtime)?;
    if remaining != 0 {
        return Err(Error::Conflict(
            format!("cannot write v2 format stamp while {remaining} v1 slots remain").into(),
        ));
    }
    Ok(())
}

fn chunk_commands(
    commands: &[SupersedeDescriptor],
    max_per_batch: usize,
) -> Vec<&[SupersedeDescriptor]> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < commands.len() {
        let mut end = start;
        let mut bytes = 0usize;
        while end < commands.len() && end - start < max_per_batch {
            let next_bytes = bytes.saturating_add(commands[end].v2_bytes.len());
            if end > start && next_bytes > MAX_SUPERSEDE_BATCH_BYTES {
                break;
            }
            bytes = next_bytes;
            end += 1;
        }
        chunks.push(&commands[start..end]);
        start = end;
    }
    chunks
}

#[cfg(test)]
pub(crate) fn encode_v1_descriptor_for_test(
    object: &ObjectInfo,
    ptrs: &[ExtentPtr],
    source: Option<&S3EventPublicationSource>,
) -> Result<Vec<u8>> {
    let object_bytes = model::encode_publication_result(object)?;
    let mut object_len =
        model::binary::checked_u32_len(object_bytes.len(), "v1_journal_object_descriptor")?;
    let mut bytes = BinaryWriter::with_capacity(4 + object_bytes.len() + ptrs.len() * 128 + 512);
    if source.is_some() {
        object_len |= HAS_S3_SOURCE;
    }
    bytes.write_u32(object_len, Endian::Big);
    bytes.as_mut_vec().extend(object_bytes);
    if let Some(source) = source {
        bytes.write_u8(source.kind.tag());
        bytes.write_str_u16(&source.bucket, MAX_BUCKET_BYTES, "S3 bucket", Endian::Big)?;
        bytes.write_str_u16(
            &source.principal,
            MAX_CALLER_PRINCIPAL_BYTES,
            "S3 principal",
            Endian::Big,
        )?;
    }
    for ptr in ptrs {
        ptr.encode_into(bytes.as_mut_vec())?;
    }
    Ok(bytes.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn format_stamp_codec_contract() {
        let sample = FormatStamp {
            version: STAMP_VERSION,
        };
        assert_codec_contract(&sample, FormatStamp::encode, FormatStamp::decode);
        assert_rejects_legacy_json(FormatStamp::decode);
    }
}
