//! Explicit shard header, publication page, and checkpoint cursor encodings.
use crate::{Error, PAGE_BYTES, Result, Transaction};
use std::borrow::Cow;

pub(super) type Page = [u8; PAGE_BYTES];
const PROOF: usize = PAGE_BYTES - 32;
const MUTATION: usize = 96;
pub const MAX_MUTATION_BYTES: usize = PROOF - MUTATION;
const RECORD_MAGIC: &[u8; 8] = &model::binary::Magic::VolumeJournalRecord.as_8();
pub(super) const HEADER: u64 = PAGE_BYTES as u64;
pub(super) const MAX_PAYLOAD_OFFSET: u64 = i64::MAX as u64;
pub(in crate::journal) const CHECKPOINT_KEY_BYTES: usize = 20;
pub(in crate::journal) const CURSOR_VALUE_BYTES: usize = 32;
pub(in crate::journal) const BATCH_HEAD_PREFIX_BYTES: usize = 19;
pub(in crate::journal) const BATCH_HEAD_KEY_BYTES: usize = 27;
pub(in crate::journal) const SLOT_OVERRIDE_PREFIX_BYTES: usize = 19;
pub(in crate::journal) const SLOT_OVERRIDE_KEY_BYTES: usize = 27;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    pub pool: [u8; 16],
    pub incarnation: [u8; 16],
    pub shard: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cursor {
    pub sequence: u64,
    pub tail: u64,
}

impl Cursor {
    pub(super) const EMPTY: Self = Self {
        sequence: 0,
        tail: HEADER,
    };
}

/// Durable in-flight removal of the publication suffix `(keep_through, void_through]`.
///
/// Written before any proof slot is cleared and deleted once the suffix is gone, so recovery can
/// finish a removal that a crash interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Removal {
    pub keep_through: u64,
    pub void_through: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecordData<'a> {
    pub(super) incarnation: [u8; 16],
    pub(super) offset: u64,
    pub(super) bytes: u64,
    pub(super) payload_hash: [u8; 32],
    pub(super) mutation: Cow<'a, [u8]>,
    pub(super) batch_start: u64,
    pub(super) batch_len: u16,
    pub(super) cut: Cursor,
}

pub type Record = RecordData<'static>;

/// Stable payload reference for materialized COW metadata and read snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub(super) incarnation: [u8; 16],
    pub(super) offset: u64,
    pub(super) bytes: u64,
    pub(super) hash: [u8; 32],
}

impl Extent {
    pub const ENCODED_BYTES: usize = 64;

    pub fn bytes(self) -> u64 {
        self.bytes
    }

    pub fn hash(self) -> [u8; 32] {
        self.hash
    }

    pub fn encode(self) -> [u8; Self::ENCODED_BYTES] {
        let mut bytes = [0; Self::ENCODED_BYTES];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..24].copy_from_slice(&self.offset.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.bytes.to_be_bytes());
        bytes[32..].copy_from_slice(&self.hash);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(Error::corruption("invalid journal extent length"));
        }
        let extent = Self {
            incarnation: model::binary::read_bytes(&bytes[..16])?,
            offset: number(bytes, 16)?,
            bytes: number(bytes, 24)?,
            hash: model::binary::read_bytes(&bytes[32..])?,
        };
        if extent.incarnation == [0; 16]
            || extent.offset < PAGE_BYTES as u64
            || !extent.offset.is_multiple_of(HEADER)
            || extent
                .offset
                .checked_add(extent.bytes)
                .is_none_or(|end| end > MAX_PAYLOAD_OFFSET)
        {
            return Err(Error::corruption("invalid journal extent range"));
        }
        Ok(extent)
    }
}

impl<'a> RecordData<'a> {
    pub fn sequence(&self) -> u64 {
        self.cut.sequence
    }

    pub fn batch_start(&self) -> u64 {
        self.batch_start
    }

    pub fn batch_len(&self) -> u16 {
        self.batch_len
    }

    pub fn payload_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn mutation(&self) -> &[u8] {
        &self.mutation
    }

    pub fn extent(&self) -> Extent {
        Extent {
            incarnation: self.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            hash: self.payload_hash,
        }
    }

    pub(super) fn into_owned(self) -> Record {
        RecordData {
            incarnation: self.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            payload_hash: self.payload_hash,
            mutation: Cow::Owned(self.mutation.into_owned()),
            batch_start: self.batch_start,
            batch_len: self.batch_len,
            cut: self.cut,
        }
    }
}

fn seal<const N: usize>(mut p: [u8; N]) -> [u8; N] {
    let proof = N - 32;
    let digest = *blake3::hash(&p[..proof]).as_bytes();
    p[proof..].copy_from_slice(&digest);
    p
}

fn valid(p: &[u8], magic: &[u8; 8]) -> bool {
    let proof = p.len() - 32;
    &p[..8] == magic && blake3::hash(&p[..proof]).as_bytes() == &p[proof..]
}

fn number(p: &[u8], offset: usize) -> Result<u64> {
    let slice = p
        .get(offset..offset + 8)
        .ok_or_else(|| Error::corruption("truncated journal field"))?;
    model::binary::read_u64_be(slice)
}

impl Identity {
    pub(super) fn encode(self, magic: &[u8; 8]) -> Page {
        let mut page = [0; PAGE_BYTES];
        page[..8].copy_from_slice(magic);
        page[8..24].copy_from_slice(&self.pool);
        page[24..40].copy_from_slice(&self.incarnation);
        page[40..42].copy_from_slice(&self.shard.to_be_bytes());
        seal(page)
    }

    pub(super) fn decode(p: &Page, magic: &[u8; 8]) -> Result<Self> {
        if !valid(p, magic) {
            return Err(Error::corruption("invalid shard journal header"));
        }
        let identity = Self {
            pool: model::binary::read_bytes(&p[8..24])?,
            incarnation: model::binary::read_bytes(&p[24..40])?,
            shard: model::binary::read_u16_be(&p[40..42])?,
        };
        if identity.pool == [0; 16]
            || identity.incarnation == [0; 16]
            || identity.encode(magic) != *p
        {
            return Err(Error::corruption("noncanonical shard journal header"));
        }
        Ok(identity)
    }

    pub(super) fn read_cursor(self, bytes: Option<&[u8]>) -> Result<Cursor> {
        let bytes =
            bytes.ok_or_else(|| Error::corruption("shard checkpoint binding disappeared"))?;
        if bytes.len() != 32 || bytes[..16] != self.incarnation {
            return Err(Error::corruption(
                "shard checkpoint belongs to another journal",
            ));
        }
        let cursor = Cursor {
            sequence: number(bytes, 16)?,
            tail: number(bytes, 24)?,
        };
        if !Self::fits(cursor.tail)
            || !cursor.tail.is_multiple_of(HEADER)
            || (cursor.sequence == 0 && cursor != Cursor::EMPTY)
        {
            return Err(Error::corruption("invalid shard checkpoint cursor"));
        }
        Ok(cursor)
    }

    pub(super) fn checkpoint_key(self) -> [u8; CHECKPOINT_KEY_BYTES] {
        Self::checkpoint_key_for(self.shard)
    }

    pub(super) fn checkpoint_key_for(shard: u16) -> [u8; CHECKPOINT_KEY_BYTES] {
        let mut key = *b"\x80volume/shard-cut/\x00\x00";
        key[18..].copy_from_slice(&shard.to_be_bytes());
        key
    }

    /// COW key of this shard's in-flight [`Removal`].
    pub(super) fn removal_key(self) -> [u8; 20] {
        let mut key = *b"\x80volume/shard-trm/\x00\x00";
        key[18..].copy_from_slice(&self.shard.to_be_bytes());
        key
    }

    /// Shared COW prefix for every batch-head override belonging to this shard.
    pub(super) fn batch_head_prefix(self) -> [u8; BATCH_HEAD_PREFIX_BYTES] {
        let mut prefix = *b"\x80volume/shard-hd/\x00\x00";
        prefix[17..19].copy_from_slice(&self.shard.to_be_bytes());
        prefix
    }

    /// COW key recording that the publication batch starting at `batch_start` was cut short.
    pub(super) fn batch_head_key(self, batch_start: u64) -> [u8; BATCH_HEAD_KEY_BYTES] {
        let mut key = [0u8; BATCH_HEAD_KEY_BYTES];
        key[..BATCH_HEAD_PREFIX_BYTES].copy_from_slice(&self.batch_head_prefix());
        key[BATCH_HEAD_PREFIX_BYTES..].copy_from_slice(&batch_start.to_be_bytes());
        key
    }

    /// Batch start encoded in `key` when it is one of this shard's [`Self::batch_head_key`]s.
    pub(super) fn batch_head_start(self, key: &[u8]) -> Option<u64> {
        let prefix = self.batch_head_prefix();
        if key.len() != BATCH_HEAD_KEY_BYTES || key[..BATCH_HEAD_PREFIX_BYTES] != prefix {
            return None;
        }
        model::binary::read_u64_be(&key[BATCH_HEAD_PREFIX_BYTES..]).ok()
    }

    pub(super) fn encode_removal(self, removal: Removal) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..24].copy_from_slice(&removal.keep_through.to_be_bytes());
        bytes[24..].copy_from_slice(&removal.void_through.to_be_bytes());
        bytes
    }

    pub(super) fn decode_removal(self, bytes: Option<&[u8]>) -> Result<Option<Removal>> {
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        if bytes.len() != 32 || bytes[..16] != self.incarnation {
            return Err(Error::corruption(
                "shard removal marker belongs to another journal",
            ));
        }
        let removal = Removal {
            keep_through: number(bytes, 16)?,
            void_through: number(bytes, 24)?,
        };
        if removal.void_through <= removal.keep_through {
            return Err(Error::corruption("invalid shard removal marker"));
        }
        Ok(Some(removal))
    }

    pub(super) fn encode_batch_head(self, members: u16) -> [u8; 18] {
        let mut bytes = [0; 18];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..].copy_from_slice(&members.to_be_bytes());
        bytes
    }

    pub(super) fn decode_batch_head(self, bytes: Option<&[u8]>) -> Result<Option<u16>> {
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        if bytes.len() != 18 || bytes[..16] != self.incarnation {
            return Err(Error::corruption(
                "shard batch head belongs to another journal",
            ));
        }
        let members = model::binary::read_u16_be(&bytes[16..])?;
        if members == 0 {
            return Err(Error::corruption("empty shard batch head"));
        }
        Ok(Some(members))
    }

    pub(super) fn fits(tail: u64) -> bool {
        (HEADER..=MAX_PAYLOAD_OFFSET).contains(&tail)
    }

    pub(super) fn encode_cursor(self, cut: Cursor) -> [u8; CURSOR_VALUE_BYTES] {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&self.incarnation);
        bytes[16..24].copy_from_slice(&cut.sequence.to_be_bytes());
        bytes[24..32].copy_from_slice(&cut.tail.to_be_bytes());
        bytes
    }

    pub(super) fn put_cursor(self, tx: &mut Transaction<'_>, cut: Cursor) -> Result<()> {
        tx.put(&self.checkpoint_key(), &self.encode_cursor(cut))
    }
}

impl<'a> RecordData<'a> {
    pub(super) fn encode(&self) -> Result<Page> {
        if self.mutation.len() > MAX_MUTATION_BYTES {
            return Err(Error::InvalidArgument(
                "publication mutation exceeds page".into(),
            ));
        }
        let mutation_len =
            model::binary::checked_u32_len(self.mutation.len(), "journal_record_mutation")?;
        let mut page = [0; PAGE_BYTES];
        page[..8].copy_from_slice(RECORD_MAGIC);
        page[8..24].copy_from_slice(&self.incarnation);
        page[24..32].copy_from_slice(&self.sequence().to_be_bytes());
        page[32..40].copy_from_slice(&self.offset.to_be_bytes());
        page[40..48].copy_from_slice(&self.bytes.to_be_bytes());
        page[48..80].copy_from_slice(&self.payload_hash);
        page[80..84].copy_from_slice(&mutation_len.to_be_bytes());
        page[84..92].copy_from_slice(&self.batch_start.to_be_bytes());
        page[92..94].copy_from_slice(&self.batch_len.to_be_bytes());
        // Bytes 94..96 are reserved zero padding.
        page[MUTATION..MUTATION + self.mutation.len()].copy_from_slice(&self.mutation);
        Ok(seal(page))
    }
}

impl Record {
    pub(super) fn decode(p: &Page, identity: Identity) -> Result<Option<Self>> {
        if !valid(p, RECORD_MAGIC) {
            return Ok(None);
        }
        if p[8..24] != identity.incarnation {
            return Err(Error::corruption("publication belongs to another shard"));
        }
        let size = model::binary::read_u32_be(&p[80..84])? as usize;
        if size == 0 || size > MAX_MUTATION_BYTES {
            return Err(Error::corruption("publication mutation exceeds page"));
        }
        let batch_start = number(p, 84)?;
        let batch_len = model::binary::read_u16_be(&p[92..94])?;
        if p[94..96] != [0, 0] {
            return Err(Error::corruption(
                "nonzero reserved publication header field",
            ));
        }
        let record = Self {
            incarnation: identity.incarnation,
            offset: number(p, 32)?,
            bytes: number(p, 40)?,
            payload_hash: model::binary::read_bytes(&p[48..80])?,
            mutation: Cow::Owned(p[MUTATION..MUTATION + size].to_vec()),
            batch_start,
            batch_len,
            cut: Cursor {
                sequence: number(p, 24)?,
                ..Cursor::EMPTY
            },
        };
        if record.sequence() == 0
            || record.batch_len == 0
            || u64::from(record.batch_len) > super::SLOTS
            || record.batch_start == 0
            || record.sequence() < record.batch_start
            || record.sequence() - record.batch_start >= u64::from(record.batch_len)
            || record.offset < HEADER
            || !record.offset.is_multiple_of(HEADER)
            || record
                .offset
                .checked_add(record.bytes)
                .is_none_or(|end| end > MAX_PAYLOAD_OFFSET)
            || p[MUTATION + size..PROOF].iter().any(|&v| v != 0)
        {
            return Err(Error::corruption("invalid publication range or sequence"));
        }
        Ok(Some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_encode_rejects_oversized_mutation_without_truncation() {
        let oversized = vec![0xAB; MAX_MUTATION_BYTES + 1];
        let record = RecordData {
            incarnation: [1; 16],
            offset: HEADER,
            bytes: 0,
            payload_hash: [2; 32],
            mutation: Cow::Borrowed(&oversized),
            batch_start: 1,
            batch_len: 1,
            cut: Cursor {
                sequence: 1,
                tail: HEADER,
            },
        };
        assert!(matches!(record.encode(), Err(Error::InvalidArgument(_))));
    }
}
