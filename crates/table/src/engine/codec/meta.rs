//! Binary codecs for vector deltas, SPFresh manifests/maps, split fences, and table counters.

use crate::keys;
use contracts::table::{KeyScalar, SplitSealRole, TableId, TableKey};
use model::{
    Error, Result,
    binary::{ByteCursor, Magic},
};

const VEC_DELTA_TOMBSTONE: u8 = 0x00;
const VEC_DELTA_LIVE: u8 = 0x01;

const MANIFEST_MAGIC: &[u8; 6] = &Magic::TableManifest.as_6();
const SPLIT_MAGIC: &[u8; 6] = &Magic::TableSplit.as_6();
const COUNTERS_MAGIC: &[u8; 6] = &Magic::TableCounters.as_6();

/// Encodes a live `vec_delta` vector entry (`0x01 || dim_u32_be || f32_le...`).
pub fn encode_vec_delta_live(vec: &[f32]) -> Result<Vec<u8>> {
    let dim = u32::try_from(vec.len())
        .map_err(|_| Error::InvalidArgument("vector dimension exceeds u32".into()))?;
    let mut out = Vec::with_capacity(5 + vec.len() * 4);
    out.push(VEC_DELTA_LIVE);
    out.extend_from_slice(&dim.to_be_bytes());
    for &x in vec {
        if !x.is_finite() {
            return Err(Error::InvalidArgument(
                "non-finite f32 in vector delta".into(),
            ));
        }
        out.extend_from_slice(&x.to_le_bytes());
    }
    Ok(out)
}

/// Encodes a tombstone `vec_delta` marker (`0x00`).
pub fn encode_vec_delta_tombstone() -> Vec<u8> {
    vec![VEC_DELTA_TOMBSTONE]
}

/// Decodes a `vec_delta` value into `out`, returning `Ok(false)` for tombstone or `Ok(true)` for live.
pub fn decode_vec_delta_into(raw: &[u8], expected_dim: usize, out: &mut Vec<f32>) -> Result<bool> {
    let (&tag, rest) = raw
        .split_first()
        .ok_or_else(|| Error::corruption("empty vec_delta entry"))?;
    match tag {
        VEC_DELTA_TOMBSTONE if rest.is_empty() => Ok(false),
        VEC_DELTA_LIVE => {
            if rest.len() < 4 {
                return Err(Error::corruption("truncated vec_delta dimension"));
            }
            let dim = model::binary::read_u32_be(&rest[..4])? as usize;
            if dim != expected_dim || rest.len() != 4 + dim * 4 {
                return Err(Error::corruption(
                    "vec_delta dimension or payload length mismatch",
                ));
            }
            out.clear();
            out.reserve(dim);
            let (chunks, _) = rest[4..].as_chunks::<4>();
            for c in chunks {
                let v = f32::from_le_bytes(*c);
                if !v.is_finite() {
                    return Err(Error::corruption("non-finite f32 in vec_delta"));
                }
                out.push(v);
            }
            Ok(true)
        }
        _ => Err(Error::corruption("unknown vec_delta tag")),
    }
}

/// Decodes a `vec_delta` value into `None` (tombstone) or `Some(Vec<f32>)` (live vector).
pub fn decode_vec_delta(raw: &[u8], expected_dim: usize) -> Result<Option<Vec<f32>>> {
    let mut vec = Vec::new();
    if decode_vec_delta_into(raw, expected_dim, &mut vec)? {
        Ok(Some(vec))
    } else {
        Ok(None)
    }
}

/// Persisted SPFresh index manifest for one vector index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VecIndexManifest {
    pub vector_count: u64,
    pub list_count: u32,
    pub total_bytes: u64,
    pub next_record_id: u64,
    pub next_record_version: u64,
}

impl Default for VecIndexManifest {
    fn default() -> Self {
        Self {
            vector_count: 0,
            list_count: 0,
            total_bytes: 0,
            next_record_id: 1,
            next_record_version: 1,
        }
    }
}

impl VecIndexManifest {
    pub fn meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
        keys::meta_key(table_id, format!("vec_manifest/{vidx_id:08x}").as_bytes())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + 8 + 4 + 8 + 8 + 8);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.extend_from_slice(&self.vector_count.to_be_bytes());
        out.extend_from_slice(&self.list_count.to_be_bytes());
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.next_record_id.to_be_bytes());
        out.extend_from_slice(&self.next_record_version.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const PAYLOAD_LEN: usize = 6 + 8 + 4 + 8 + 8 + 8;
        if bytes.len() != PAYLOAD_LEN || &bytes[..6] != MANIFEST_MAGIC {
            return Err(Error::corruption(
                "invalid vec_manifest header or payload length",
            ));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        Ok(Self {
            vector_count: cur.read_u64_be()?,
            list_count: cur.read_u32_be()?,
            total_bytes: cur.read_u64_be()?,
            next_record_id: cur.read_u64_be()?,
            next_record_version: cur.read_u64_be()?,
        })
    }
}

/// Fixed-width mapping entry stored at `spfresh_map/<vidx_id>/<comp_key>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpfreshMapEntry {
    pub record_id: u64,
    pub list_id: u32,
    pub version: u64,
    pub pk_hash: u64,
}

impl SpfreshMapEntry {
    pub const ENCODED_LEN: usize = 8 + 4 + 8 + 8;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&self.record_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.list_id.to_be_bytes());
        out[12..20].copy_from_slice(&self.version.to_be_bytes());
        out[20..28].copy_from_slice(&self.pk_hash.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::corruption("invalid SpfreshMapEntry length"));
        }
        let mut cur = ByteCursor::new(bytes);
        Ok(Self {
            record_id: cur.read_u64_be()?,
            list_id: cur.read_u32_be()?,
            version: cur.read_u64_be()?,
            pk_hash: cur.read_u64_be()?,
        })
    }
}

/// Computes a deterministic 64-bit partition-key hash for `PostingList` metadata pruning.
pub fn pk_hash_u64(pk: &KeyScalar) -> Result<u64> {
    let pk_ord = pk.encode_order_key()?;
    let digest = blake3::hash(&pk_ord);
    model::binary::read_u64_le(&digest.as_bytes()[..8])
}

/// Encodes a `TableKey` for `spfresh_id/<vidx_id>/<id_be>`.
pub fn encode_spfresh_table_key(key: &TableKey) -> Result<Vec<u8>> {
    key.encode_composite_key()
}

/// Decodes a `TableKey` from `spfresh_id/<vidx_id>/<id_be>`.
pub fn decode_spfresh_table_key(bytes: &[u8]) -> Result<TableKey> {
    keys::decode_composite_table_key(bytes)
}

/// Partition split epoch, conditional owner token, retired-operation watermark, and active
/// key-range fence persisted per table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitFenceState {
    /// Active ownership or last retirement, for exact retries after takeover.
    pub role: SplitSealRole,
    pub epoch: u64,
    /// Active split operation owner token (`0` = steady-state unowned, `> 0` = active split op).
    pub owner_token: u64,
    /// Highest monotonic split `op_id` retired (completed, target-sealed, or aborted) on this table.
    pub retired_op_watermark: u64,
    pub start_pk: Vec<u8>,
    pub end_pk: Option<Vec<u8>>,
    /// Original upper bound while acquired (None for infinity). Cleared on exit.
    pub source_end_pk: Option<Vec<u8>>,
}

impl Default for SplitFenceState {
    fn default() -> Self {
        Self {
            role: SplitSealRole::Local,
            source_end_pk: None,
            epoch: 1,
            owner_token: 0,
            retired_op_watermark: 0,
            start_pk: Vec::new(),
            end_pk: None,
        }
    }
}

impl SplitFenceState {
    pub fn contains(&self, pk_ord: &[u8]) -> bool {
        pk_ord >= self.start_pk.as_slice()
            && self
                .end_pk
                .as_ref()
                .is_none_or(|end| pk_ord < end.as_slice())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let start_len = u16::try_from(self.start_pk.len())
            .map_err(|_| Error::InvalidArgument("split start_pk exceeds u16".into()))?;
        let mut out = Vec::with_capacity(6 + 8 + 8 + 8 + 2 + self.start_pk.len() + 3);
        out.extend_from_slice(SPLIT_MAGIC);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.owner_token.to_be_bytes());
        out.extend_from_slice(&self.retired_op_watermark.to_be_bytes());
        out.extend_from_slice(&start_len.to_be_bytes());
        out.extend_from_slice(&self.start_pk);
        // Bit zero indicates an end bound. The upper bits identify the seal role.
        out.push((self.role as u8) << 1 | u8::from(self.end_pk.is_some()));
        let write_end = |out: &mut Vec<u8>, end: &[u8]| -> Result<()> {
            let len = u16::try_from(end.len())
                .map_err(|_| Error::InvalidArgument("split end_pk exceeds u16".into()))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(end);
            Ok(())
        };
        if let Some(end) = &self.end_pk {
            write_end(&mut out, end)?;
        }
        // A mandatory tag distinguishes an unbounded source from a truncated fence.
        if self.role == SplitSealRole::SourceAcquire {
            out.push(u8::from(self.source_end_pk.is_some()));
            if let Some(end) = &self.source_end_pk {
                write_end(&mut out, end)?;
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 33 || &bytes[..6] != SPLIT_MAGIC {
            return Err(Error::corruption("invalid SplitFenceState header"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        let epoch = cur.read_u64_be()?;
        let owner_token = cur.read_u64_be()?;
        let retired_op_watermark = cur.read_u64_be()?;
        let start_len = cur.read_u16_be()? as usize;
        let start_pk = cur.read_slice(start_len)?.to_vec();
        let flags = cur.read_u8()?;
        let role = SplitSealRole::try_from(flags >> 1)?;
        let read_end = |cur: &mut ByteCursor<'_>| -> Result<Vec<u8>> {
            let len = cur.read_u16_be()? as usize;
            Ok(cur.read_slice(len)?.to_vec())
        };
        let end_pk = (flags & 1 != 0).then(|| read_end(&mut cur)).transpose()?;
        let source_end_pk = if role == SplitSealRole::SourceAcquire {
            match cur.read_u8()? {
                0 => None,
                1 => Some(read_end(&mut cur)?),
                _ => return Err(Error::corruption("invalid split source bound flag")),
            }
        } else {
            None
        };
        cur.finish()?;
        Ok(Self {
            role,
            source_end_pk,
            epoch,
            owner_token,
            retired_op_watermark,
            start_pk,
            end_pk,
        })
    }
}

/// Persisted logical table size and CDC backlog counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TableCounters {
    pub item_count: u64,
    pub total_bytes: u64,
    pub cdc_events_pending: u64,
}

impl TableCounters {
    pub fn encode(&self) -> [u8; 30] {
        let mut out = [0u8; 30];
        out[..6].copy_from_slice(COUNTERS_MAGIC);
        out[6..14].copy_from_slice(&self.item_count.to_be_bytes());
        out[14..22].copy_from_slice(&self.total_bytes.to_be_bytes());
        out[22..30].copy_from_slice(&self.cdc_events_pending.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 30 || &bytes[..6] != COUNTERS_MAGIC {
            return Err(Error::corruption("invalid TableCounters record"));
        }
        let mut cur = ByteCursor::new(&bytes[6..]);
        Ok(Self {
            item_count: cur.read_u64_be()?,
            total_bytes: cur.read_u64_be()?,
            cdc_events_pending: cur.read_u64_be()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec_delta_reserves_before_decoding_the_first_value() {
        let mut out = vec![0.0; 8];
        let mut raw = encode_vec_delta_live(&[1.0; 9]).unwrap();
        // Fail before any push can hide an undersized reservation.
        raw[5..9].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(matches!(
            decode_vec_delta_into(&raw, 9, &mut out),
            Err(Error::Corruption(_))
        ));
        assert!(out.is_empty());
        assert!(out.capacity() >= 9);
    }

    #[test]
    fn vec_delta_reuses_exact_capacity_and_rejects_truncation_before_growth() {
        let mut out = vec![0.0; 8];
        let allocation = (out.as_ptr(), out.capacity());
        let values = [1.0; 8];
        let raw = encode_vec_delta_live(&values).unwrap();
        assert!(decode_vec_delta_into(&raw, 8, &mut out).unwrap());
        assert_eq!(out, values);
        assert_eq!((out.as_ptr(), out.capacity()), allocation);

        let mut truncated = encode_vec_delta_live(&[2.0; 9]).unwrap();
        truncated.pop();
        assert!(matches!(
            decode_vec_delta_into(&truncated, 9, &mut out),
            Err(Error::Corruption(_))
        ));
        assert_eq!(out, values);
        assert_eq!((out.as_ptr(), out.capacity()), allocation);
    }
}
