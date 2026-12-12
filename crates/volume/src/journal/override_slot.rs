//! Durable COW slot-override records for in-place journal descriptor replacement.
//!
//! Each override lives under `\x80volume/shard-ov/<shard_be><seq_be>` in the shard's atomic
//! COW `Store`, preserving the physical proof ring and segment ring untouched while atomically
//! replacing a slot's logical mutation and payload bytes without consuming any free ring slot.
//! Overrides are retired atomically inside the same checkpoint COW transaction that advances
//! `shard-cut` past `sequence`, or inside `Shard::trim_after` when an uncommitted suffix is
//! truncated.

use super::{
    MAX_MUTATION_BYTES, Shard,
    format::{Identity, SLOT_OVERRIDE_KEY_BYTES, SLOT_OVERRIDE_PREFIX_BYTES},
    proof_slot,
};
use crate::{Error, Limits, Result, Transaction, budget::WriteCost, tree::ScanPage};
use model::binary::{BinaryReader, BinaryWriter, Endian, Magic, checked_u32_len};
use std::{collections::VecDeque, sync::atomic::Ordering, time::Duration};

const SLOT_OVERRIDE_MAGIC: &[u8; 8] = &Magic::VolumeJournalSlotOverride.as_8();
const TRAILER_BYTES: usize = 32;
const HEADER_BYTES: usize = 8 + 16 + 8 + 4 + 4;
const OVERRIDE_SCAN_PAGE: usize = 16;
const OVERRIDE_WRITER_WAIT: Duration = Duration::from_secs(5);

/// Maximum replacement payload bytes stored in one COW slot override.
pub(crate) const MAX_OVERRIDE_PAYLOAD_BYTES: usize = 32 * 1024;

/// Decoded COW slot override for one active journal sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::journal) struct SlotOverride {
    pub(in crate::journal) incarnation: [u8; 16],
    pub(in crate::journal) sequence: u64,
    pub(in crate::journal) mutation: Vec<u8>,
    pub(in crate::journal) payload: Vec<u8>,
}

/// Durable slot override queued for retirement once checkpoint covers `sequence`.
pub(in crate::journal) struct PendingOverride {
    pub(in crate::journal) sequence: u64,
    pub(in crate::journal) key: [u8; SLOT_OVERRIDE_KEY_BYTES],
}

type OverridePage = (Vec<PendingOverride>, Option<Vec<u8>>);

/// Exact `Transaction` write cost of deleting `count` slot-override keys.
pub(in crate::journal) const fn override_delete_cost(count: usize) -> WriteCost {
    WriteCost {
        operations: count,
        bytes: count.saturating_mul(SLOT_OVERRIDE_KEY_BYTES),
    }
}

fn max_override_deletes_per_tx(limits: &Limits) -> usize {
    limits
        .max_write_operations
        .min(limits.max_write_bytes / SLOT_OVERRIDE_KEY_BYTES)
        .min(OVERRIDE_SCAN_PAGE)
}

impl SlotOverride {
    pub(in crate::journal) fn encode(&self) -> Result<Vec<u8>> {
        if self.incarnation == [0; 16]
            || self.sequence == 0
            || self.mutation.is_empty()
            || self.mutation.len() > MAX_MUTATION_BYTES
            || self.payload.len() > MAX_OVERRIDE_PAYLOAD_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid journal slot override bounds or identity".into(),
            ));
        }
        let mut_len = checked_u32_len(self.mutation.len(), "journal_slot_override_mutation")?;
        let pay_len = checked_u32_len(self.payload.len(), "journal_slot_override_payload")?;
        let mut writer = BinaryWriter::with_capacity(
            HEADER_BYTES + self.mutation.len() + self.payload.len() + TRAILER_BYTES,
        );
        writer.write_bytes(SLOT_OVERRIDE_MAGIC);
        writer.write_bytes(&self.incarnation);
        writer.write_u64(self.sequence, Endian::Big);
        writer.write_u32(mut_len, Endian::Big);
        writer.write_u32(pay_len, Endian::Big);
        writer.write_bytes(&self.mutation);
        writer.write_bytes(&self.payload);
        let digest = *blake3::hash(writer.as_bytes()).as_bytes();
        writer.write_bytes(&digest);
        Ok(writer.into_bytes())
    }

    pub(in crate::journal) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_BYTES + TRAILER_BYTES {
            return Err(Error::corruption("truncated journal slot override"));
        }
        let body_len = bytes.len() - TRAILER_BYTES;
        let (body, trailer) = bytes.split_at(body_len);
        if blake3::hash(body).as_bytes() != trailer {
            return Err(Error::corruption("journal slot override digest mismatch"));
        }
        let mut reader = BinaryReader::new(body, "journal slot override");
        reader.expect_magic(SLOT_OVERRIDE_MAGIC)?;
        let incarnation = reader.read_bytes::<16>()?;
        let sequence = reader.read_u64(Endian::Big)?;
        let mut_len = reader.read_u32(Endian::Big)? as usize;
        let pay_len = reader.read_u32(Endian::Big)? as usize;
        if incarnation == [0; 16]
            || sequence == 0
            || mut_len == 0
            || mut_len > MAX_MUTATION_BYTES
            || pay_len > MAX_OVERRIDE_PAYLOAD_BYTES
        {
            return Err(Error::corruption(
                "invalid journal slot override identity or length",
            ));
        }
        let mutation = reader.read_slice(mut_len)?.to_vec();
        let payload = reader.read_slice(pay_len)?.to_vec();
        reader.finish()?;
        Ok(Self {
            incarnation,
            sequence,
            mutation,
            payload,
        })
    }
}

impl Identity {
    /// Shared COW prefix for every slot override belonging to this shard.
    pub(in crate::journal) fn slot_override_prefix(self) -> [u8; SLOT_OVERRIDE_PREFIX_BYTES] {
        let mut prefix = *b"\x80volume/shard-ov/\x00\x00";
        prefix[17..19].copy_from_slice(&self.shard.to_be_bytes());
        prefix
    }

    /// COW key storing a slot override for `sequence` on this shard.
    pub(in crate::journal) fn slot_override_key(
        self,
        sequence: u64,
    ) -> [u8; SLOT_OVERRIDE_KEY_BYTES] {
        let mut key = [0u8; SLOT_OVERRIDE_KEY_BYTES];
        key[..SLOT_OVERRIDE_PREFIX_BYTES].copy_from_slice(&self.slot_override_prefix());
        key[SLOT_OVERRIDE_PREFIX_BYTES..].copy_from_slice(&sequence.to_be_bytes());
        key
    }

    /// Sequence encoded in `key` when it belongs to this shard's slot-override prefix.
    pub(in crate::journal) fn slot_override_sequence(self, key: &[u8]) -> Option<u64> {
        let prefix = self.slot_override_prefix();
        if key.len() != SLOT_OVERRIDE_KEY_BYTES || key[..SLOT_OVERRIDE_PREFIX_BYTES] != prefix {
            return None;
        }
        model::binary::read_u64_be(&key[SLOT_OVERRIDE_PREFIX_BYTES..]).ok()
    }
}

impl Shard {
    /// Return the active COW slot override for `sequence`, if one is installed.
    pub(in crate::journal) fn read_slot_override(
        &self,
        sequence: u64,
    ) -> Result<Option<SlotOverride>> {
        if sequence == 0 {
            return Ok(None);
        }
        let bit = 1u64 << proof_slot(sequence);
        if (self.override_mask.load(Ordering::Acquire) & bit) == 0 {
            return Ok(None);
        }
        let key = self.identity.slot_override_key(sequence);
        let Some(raw) = self.store.snapshot()?.get(&key)? else {
            return Ok(None);
        };
        let decoded = SlotOverride::decode(&raw)?;
        if decoded.incarnation != self.identity.incarnation || decoded.sequence != sequence {
            return Err(Error::corruption(
                "journal slot override identity disagrees with shard",
            ));
        }
        Ok(Some(decoded))
    }

    /// Mark `sequence`'s ring slot bit as having an active COW override.
    pub(in crate::journal) fn note_override_installed(&self, sequence: u64) {
        let bit = 1u64 << proof_slot(sequence);
        self.override_mask.fetch_or(bit, Ordering::Release);
    }

    /// Clear ring slot bits for overrides retired by checkpoint or truncation.
    pub(in crate::journal) fn clear_override_bits(&self, sequences: &[u64]) {
        let mut mask = 0u64;
        for &seq in sequences {
            if seq > 0 {
                mask |= 1u64 << proof_slot(seq);
            }
        }
        if mask != 0 {
            self.override_mask.fetch_and(!mask, Ordering::Release);
        }
    }

    /// Collect every slot override on this shard with `sequence <= through`, ordered by
    /// `sequence` ascending, without charging `tx` write budget.
    pub(in crate::journal) fn pending_overrides_through(
        &self,
        tx: &Transaction<'_>,
        through: u64,
    ) -> Result<VecDeque<PendingOverride>> {
        if through == 0
            || self.override_mask.load(Ordering::Acquire) == 0
            || !tx.may_contain_prefix(&self.identity.slot_override_prefix())
        {
            return Ok(VecDeque::new());
        }
        let mut pending = Vec::new();
        let mut after = self.identity.slot_override_key(0).to_vec();
        loop {
            let (page_items, next) = {
                let page = tx.scan_unbudgeted(Some(&after), OVERRIDE_SCAN_PAGE)?;
                self.collect_overrides(&page, through)?
            };
            pending.extend(page_items);
            let Some(next) = next else {
                break;
            };
            after = next;
        }
        pending.sort_unstable_by_key(|ov| ov.sequence);
        Ok(pending.into())
    }

    /// Stage deletions of any overrides strictly above `keep` (up to `committed`) inside a
    /// trim transaction, returning their sequences for mask cleanup after commit.
    pub(in crate::journal) fn stage_trim_overrides(
        &self,
        tx: &mut Transaction<'_>,
        keep: u64,
        committed: u64,
    ) -> Result<Vec<u64>> {
        if keep >= committed || self.override_mask.load(Ordering::Acquire) == 0 {
            return Ok(Vec::new());
        }
        let mut trimmed = Vec::new();
        for seq in keep + 1..=committed {
            let key = self.identity.slot_override_key(seq);
            if tx.get_committed(&key)?.is_some() {
                tx.delete(&key)?;
                trimmed.push(seq);
            }
        }
        Ok(trimmed)
    }

    /// Delete overrides already covered by `checkpointed` at recovery and populate `override_mask`
    /// for all surviving overrides strictly above `checkpointed`.
    pub(super) fn retire_residual_overrides(&self, checkpointed: u64) -> Result<()> {
        if !self
            .store
            .snapshot()?
            .may_contain_prefix(&self.identity.slot_override_prefix())
        {
            self.override_mask.store(0, Ordering::Release);
            return Ok(());
        }
        let max_per_tx = max_override_deletes_per_tx(self.store.limits());
        let mut after = self.identity.slot_override_key(0).to_vec();
        let mut live_mask = 0u64;
        loop {
            let page = self.store.scan(Some(&after), OVERRIDE_SCAN_PAGE)?;
            let mut obsolete = Vec::new();
            let mut in_prefix = true;
            for (key, value) in &page.entries {
                let Some(seq) = self.identity.slot_override_sequence(key) else {
                    in_prefix = false;
                    break;
                };
                let decoded = SlotOverride::decode(value)?;
                if decoded.incarnation != self.identity.incarnation || decoded.sequence != seq {
                    return Err(Error::corruption(
                        "journal slot override belongs to another shard",
                    ));
                }
                if seq <= checkpointed {
                    let fixed: [u8; SLOT_OVERRIDE_KEY_BYTES] = key
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::corruption("invalid journal slot override key"))?;
                    obsolete.push(fixed);
                } else {
                    live_mask |= 1u64 << proof_slot(seq);
                }
            }
            if !obsolete.is_empty() {
                if max_per_tx == 0 {
                    override_delete_cost(1).check(self.store.limits().write_limit())?;
                }
                for chunk in obsolete.chunks(max_per_tx) {
                    self.store.transaction_wait(OVERRIDE_WRITER_WAIT, |tx| {
                        chunk.iter().try_for_each(|key| tx.delete(key))
                    })?;
                }
            }
            if !in_prefix {
                break;
            }
            let Some(ref next) = page.next_cursor else {
                break;
            };
            after = next.clone();
        }
        self.override_mask.store(live_mask, Ordering::Release);
        Ok(())
    }

    fn collect_overrides(&self, page: &ScanPage, through: u64) -> Result<OverridePage> {
        let mut items = Vec::new();
        for (key, _) in &page.entries {
            let Some(sequence) = self
                .identity
                .slot_override_sequence(key)
                .filter(|s| *s <= through)
            else {
                return Ok((items, None));
            };
            let fixed_key: [u8; SLOT_OVERRIDE_KEY_BYTES] = key
                .as_slice()
                .try_into()
                .map_err(|_| Error::corruption("invalid journal slot override key"))?;
            items.push(PendingOverride {
                sequence,
                key: fixed_key,
            });
        }
        Ok((items, page.next_cursor.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn slot_override_codec_contract() {
        let sample = SlotOverride {
            incarnation: [0x42; 16],
            sequence: 17,
            mutation: vec![0xAA; 72],
            payload: vec![0x55; 256],
        };
        assert_codec_contract(&sample, SlotOverride::encode, SlotOverride::decode);
        assert_rejects_legacy_json(SlotOverride::decode);
    }
}
