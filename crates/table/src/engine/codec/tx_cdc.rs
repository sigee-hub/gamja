//! Binary codecs for 2PC prepared transaction locks (`GJTL02`), CDC outbox (`GJCD01`), and key helpers.

use crate::{
    engine::{
        codec::{decode_tagged_or_slab, encode_inline_or_slab_tx, encode_item_bytes_with_limit},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::slab::SlabPort;
use contracts::table::{
    AttributeValue, CdcEventKind, Item, KeyScalar, MAX_ITEM_BYTES, MAX_PLATFORM_ITEM_BYTES,
    PartitionId, TableId, TableKey, TableStreamRecord, TransactId, TransactWriteAction,
    decode_transact_action, encode_item_into_with_limit, encode_transact_action_into,
};
use model::{
    Error, Result,
    binary::{ByteCursor, Magic, seal_blake3_frame_with, verify_blake3_frame},
};
use volume::Snapshot;

const LOCK_REC_MAGIC: &[u8; 6] = &Magic::TableLockRecord.as_6();
const CDC_REC_MAGIC: &[u8; 6] = &Magic::TableCdcRecord.as_6();
const MAX_LOCK_KEY_BYTES: usize = 64 * 1024;
const LOCK_HOLDER_BYTES: usize = 16 + 8;

/// Encodes the 24-byte lock-holder payload (`tx_id: 16B || partition_id_be: 8B`) stored at
/// `2pc_lock/<row_key>`.
pub fn encode_lock_holder(tx_id: TransactId, partition_id: PartitionId) -> [u8; LOCK_HOLDER_BYTES] {
    let mut out = [0u8; LOCK_HOLDER_BYTES];
    out[..16].copy_from_slice(&tx_id.0);
    out[16..24].copy_from_slice(&partition_id.get().to_be_bytes());
    out
}

/// Decodes the 24-byte lock-holder payload stored at `2pc_lock/<row_key>`.
pub fn decode_lock_holder(bytes: &[u8]) -> Result<(TransactId, PartitionId)> {
    if bytes.len() != LOCK_HOLDER_BYTES {
        return Err(Error::corruption("invalid 2pc_lock holder payload length"));
    }
    let mut cur = ByteCursor::new(bytes);
    let tx_id = TransactId(cur.read_bytes::<16>()?);
    tx_id.validate()?;
    let partition_id = PartitionId(cur.read_u64_be()?);
    partition_id.validate()?;
    cur.finish()?;
    Ok((tx_id, partition_id))
}

#[derive(Clone, Debug, PartialEq)]
pub struct PreparedTxRecord {
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
    pub table_id: TableId,
    pub row_key: Vec<u8>,
    pub lock_key: Vec<u8>,
    pub action: TransactWriteAction,
    pub schema_version: u64,
    pub incarnation: u64,
    pub max_item_bytes: usize,
    pub update_image: Option<Item>,
    pub expected_old_hash: Option<[u8; 32]>,
    pub expires_at_ms: u64,
}

impl PreparedTxRecord {
    pub(crate) fn store_tx(&self, tx: &mut TableWriteTx, key: &[u8]) -> Result<()> {
        let stored = super::encode_raw_or_slab_owned_tx(tx, self.encode()?, None)?;
        tx.put_value_owned(key, stored)
    }

    pub(crate) fn load_tx(tx: &TableWriteTx, key: &[u8]) -> Result<Option<Self>> {
        tx.with_value(key, |raw| {
            Self::decode(&super::decode_raw_or_slab_tx(tx, raw)?)
        })
    }

    pub(crate) fn delete_tx(tx: &mut TableWriteTx, key: &[u8]) -> Result<()> {
        let stored = tx.get(key)?;
        super::release_slab_blob_tx(tx, stored.as_deref())?;
        tx.delete(key)
    }

    pub fn global_record_key(tx_id: TransactId, partition_id: PartitionId) -> Result<Vec<u8>> {
        let mut suffix = Vec::with_capacity(4 + 16 + 8);
        suffix.extend_from_slice(b"2pc/");
        suffix.extend_from_slice(&tx_id.0);
        suffix.extend_from_slice(&partition_id.get().to_be_bytes());
        keys::global_meta_key(&suffix)
    }

    pub fn global_lock_key(row_key: &[u8]) -> Result<Vec<u8>> {
        let mut suffix = Vec::with_capacity(9 + row_key.len());
        suffix.extend_from_slice(b"2pc_lock/");
        suffix.extend_from_slice(row_key);
        keys::global_meta_key(&suffix)
    }

    /// Encodes this 2PC prepared transaction lock record in BLAKE3-sealed `GJTL02` format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.tx_id.validate()?;
        self.partition_id.validate()?;
        self.table_id.validate()?;
        let row_len = u32::try_from(self.row_key.len())
            .ok()
            .filter(|&n| n as usize <= MAX_LOCK_KEY_BYTES)
            .ok_or(Error::InvalidArgument("2pc row_key exceeds bound".into()))?;
        let lock_len = u32::try_from(self.lock_key.len())
            .ok()
            .filter(|&n| n as usize <= MAX_LOCK_KEY_BYTES)
            .ok_or(Error::InvalidArgument("2pc lock_key exceeds bound".into()))?;

        let body_hint = 128 + self.row_key.len() + self.lock_key.len();
        seal_blake3_frame_with(LOCK_REC_MAGIC, body_hint, |out| {
            out.extend_from_slice(&self.tx_id.0);
            out.extend_from_slice(&self.partition_id.get().to_be_bytes());
            out.extend_from_slice(&self.table_id.get().to_be_bytes());
            out.extend_from_slice(&self.expires_at_ms.to_be_bytes());
            out.extend_from_slice(&row_len.to_be_bytes());
            out.extend_from_slice(&self.row_key);
            out.extend_from_slice(&lock_len.to_be_bytes());
            out.extend_from_slice(&self.lock_key);
            match &self.expected_old_hash {
                None => out.push(0),
                Some(hash) => {
                    out.push(1);
                    out.extend_from_slice(hash);
                }
            }
            out.extend_from_slice(&self.schema_version.to_be_bytes());
            out.extend_from_slice(&self.incarnation.to_be_bytes());
            if matches!(self.action, TransactWriteAction::Update { .. })
                != self.update_image.is_some()
            {
                return Err(Error::corruption("2pc update image mismatch"));
            }
            out.push(match self.max_item_bytes {
                MAX_ITEM_BYTES => 0,
                MAX_PLATFORM_ITEM_BYTES => 1,
                _ => return Err(Error::corruption("invalid prepared item limit")),
            });
            write_opt_item(out, self.update_image.as_ref(), self.max_item_bytes)?;
            let act_len_pos = out.len();
            out.extend_from_slice(&[0u8; 4]);
            let act_start = out.len();
            encode_transact_action_into(&self.action, out)?;
            let act_len = u32::try_from(out.len() - act_start)
                .map_err(|_| Error::InvalidArgument("2pc action exceeds u32".into()))?;
            out[act_len_pos..act_len_pos + 4].copy_from_slice(&act_len.to_be_bytes());
            Ok(())
        })
    }

    /// Decodes a BLAKE3-sealed `GJTL02` 2PC prepared transaction lock record with strict bounds checks.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const MIN_BODY_BYTES: usize = 16 + 8 + 8 + 8 + 4 + 4 + 1 + 4;
        let body = verify_blake3_frame(bytes, LOCK_REC_MAGIC, MIN_BODY_BYTES)?;
        let mut cur = ByteCursor::new(body);
        let tx_id = TransactId(cur.read_bytes::<16>()?);
        tx_id.validate()?;
        let partition_id = PartitionId(cur.read_u64_be()?);
        partition_id.validate()?;
        let table_id = TableId(cur.read_u64_be()?);
        table_id.validate()?;
        let expires_at_ms = cur.read_u64_be()?;

        let row_key = read_bounded_slice(&mut cur, MAX_LOCK_KEY_BYTES, "2pc row_key")?.to_vec();
        let lock_key = read_bounded_slice(&mut cur, MAX_LOCK_KEY_BYTES, "2pc lock_key")?.to_vec();

        let expected_old_hash = match cur.read_u8()? {
            0 => None,
            1 => Some(cur.read_bytes::<32>()?),
            _ => return Err(Error::corruption("invalid 2pc expected_old_hash flag")),
        };

        let schema_version = cur.read_u64_be()?;
        let incarnation = cur.read_u64_be()?;
        let max_item_bytes = match cur.read_u8()? {
            0 => MAX_ITEM_BYTES,
            1 => MAX_PLATFORM_ITEM_BYTES,
            _ => return Err(Error::corruption("invalid prepared item limit")),
        };
        let update_image = read_opt_item(&mut cur, max_item_bytes)?;
        let act_slice = read_bounded_slice(
            &mut cur,
            contracts::table::MAX_WIRE_FRAME_BYTES,
            "2pc action",
        )?;
        let action = decode_transact_action(act_slice)?;
        if matches!(action, TransactWriteAction::Update { .. }) != update_image.is_some() {
            return Err(Error::corruption("2pc update image mismatch"));
        }
        cur.finish()?;
        Ok(Self {
            tx_id,
            partition_id,
            table_id,
            row_key,
            lock_key,
            action,
            schema_version,
            incarnation,
            max_item_bytes,
            update_image,
            expected_old_hash,
            expires_at_ms,
        })
    }
}

fn read_bounded_slice<'a>(
    cur: &mut ByteCursor<'a>,
    max_len: usize,
    label: &str,
) -> Result<&'a [u8]> {
    let len = cur.read_u32_be()? as usize;
    if len > max_len {
        return Err(Error::Corruption(
            format!("{label} length exceeds bound or payload").into(),
        ));
    }
    cur.read_slice(len)
}

/// Non-owning input to the synchronous CDC encoder.
pub(crate) struct CdcRecordRef<'a> {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub kind: CdcEventKind,
    pub key: &'a TableKey,
    pub old_image: Option<&'a Item>,
    pub new_image: Option<&'a Item>,
}

impl<'a> From<&'a TableStreamRecord> for CdcRecordRef<'a> {
    fn from(rec: &'a TableStreamRecord) -> Self {
        Self {
            table_id: rec.table_id,
            partition_id: rec.partition_id,
            sequence: rec.sequence,
            timestamp_ms: rec.timestamp_ms,
            kind: rec.kind,
            key: &rec.key,
            old_image: rec.old_image.as_ref(),
            new_image: rec.new_image.as_ref(),
        }
    }
}

impl CdcRecordRef<'_> {
    pub(crate) fn encode_for_write_tx(
        self,
        tx: &mut TableWriteTx,
        max_item_bytes: usize,
    ) -> Result<Vec<u8>> {
        encode_inline_or_slab_tx(tx, None, |out| {
            encode_cdc_record_into_with_limit(self, max_item_bytes, out)
        })
    }
}

/// Serializes a `TableStreamRecord` for `/cdc/<seq>` B+Tree storage, spilling `>= 4 KiB` to `SlabPort`.
pub fn encode_cdc_for_write_tx(tx: &mut TableWriteTx, rec: &TableStreamRecord) -> Result<Vec<u8>> {
    encode_cdc_for_write_tx_with_limit(tx, rec, MAX_ITEM_BYTES)
}

/// Serializes a `TableStreamRecord` for `/cdc/<seq>` B+Tree storage enforcing `max_item_bytes`.
pub fn encode_cdc_for_write_tx_with_limit(
    tx: &mut TableWriteTx,
    rec: &TableStreamRecord,
    max_item_bytes: usize,
) -> Result<Vec<u8>> {
    CdcRecordRef::from(rec).encode_for_write_tx(tx, max_item_bytes)
}

/// Reads and decodes a stored `/cdc/<seq>` record from a `volume::Snapshot` + `SlabPort`.
pub fn decode_cdc_from_snapshot(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<TableStreamRecord> {
    decode_cdc_from_snapshot_with_limit(snap, slab, raw, MAX_ITEM_BYTES)
}

/// Reads and decodes a stored `/cdc/<seq>` record enforcing `max_item_bytes`.
pub fn decode_cdc_from_snapshot_with_limit(
    _snap: &Snapshot,
    slab: &dyn SlabPort,
    raw: &[u8],
    max_item_bytes: usize,
) -> Result<TableStreamRecord> {
    decode_cdc_record_with_limit(&decode_tagged_or_slab(slab, raw)?, max_item_bytes)
}

/// Binary-encodes a `TableStreamRecord` for `/cdc/<seq>` outbox storage (`GJCD01`).
pub fn encode_cdc_record(rec: &TableStreamRecord) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    encode_cdc_record_into_with_limit(rec.into(), MAX_ITEM_BYTES, &mut out)?;
    Ok(out)
}

fn encode_cdc_record_into_with_limit(
    rec: CdcRecordRef<'_>,
    max_item_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.extend_from_slice(CDC_REC_MAGIC);
    out.extend_from_slice(&rec.table_id.get().to_be_bytes());
    out.extend_from_slice(&rec.partition_id.get().to_be_bytes());
    out.extend_from_slice(&rec.sequence.to_be_bytes());
    out.extend_from_slice(&rec.timestamp_ms.to_be_bytes());
    out.push(match rec.kind {
        CdcEventKind::Insert => 0,
        CdcEventKind::Modify => 1,
        CdcEventKind::Remove => 2,
    });
    let pk_ord = rec.key.pk.encode_order_key()?;
    let pk_len =
        u16::try_from(pk_ord.len()).map_err(|_| Error::InvalidArgument("pk too long".into()))?;
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&pk_ord);
    match &rec.key.sk {
        None => out.push(0),
        Some(sk) => {
            out.push(1);
            let sk_ord = sk.encode_order_key()?;
            let sk_len = u16::try_from(sk_ord.len())
                .map_err(|_| Error::InvalidArgument("sk too long".into()))?;
            out.extend_from_slice(&sk_len.to_be_bytes());
            out.extend_from_slice(&sk_ord);
        }
    }
    write_opt_item(out, rec.old_image, max_item_bytes)?;
    write_opt_item(out, rec.new_image, max_item_bytes)?;
    Ok(())
}

/// Decodes a binary `TableStreamRecord` from `/cdc/<seq>`.
pub fn decode_cdc_record(bytes: &[u8]) -> Result<TableStreamRecord> {
    decode_cdc_record_with_limit(bytes, MAX_ITEM_BYTES)
}

/// Decodes a binary `TableStreamRecord` enforcing `max_item_bytes`.
pub fn decode_cdc_record_with_limit(
    bytes: &[u8],
    max_item_bytes: usize,
) -> Result<TableStreamRecord> {
    if bytes.len() < 41 || &bytes[..6] != CDC_REC_MAGIC {
        return Err(Error::corruption("invalid CDC record magic"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let table_id = TableId(cur.read_u64_be()?);
    let partition_id = PartitionId(cur.read_u64_be()?);
    let sequence = cur.read_u64_be()?;
    let timestamp_ms = cur.read_u64_be()?;
    let kind = match cur.read_u8()? {
        0 => CdcEventKind::Insert,
        1 => CdcEventKind::Modify,
        2 => CdcEventKind::Remove,
        _ => return Err(Error::corruption("invalid CDC event kind")),
    };
    let pk_len = cur.read_u16_be()? as usize;
    let pk_slice = cur.read_slice(pk_len)?;
    let (pk, rem) = keys::decode_order_key(pk_slice)?;
    if !rem.is_empty() {
        return Err(Error::corruption("trailing bytes in CDC pk"));
    }
    let sk = match cur.read_u8()? {
        0 => None,
        1 => {
            let sk_len = cur.read_u16_be()? as usize;
            let sk_slice = cur.read_slice(sk_len)?;
            let (sk_val, rem) = keys::decode_order_key(sk_slice)?;
            if !rem.is_empty() {
                return Err(Error::corruption("trailing bytes in CDC sk"));
            }
            Some(sk_val)
        }
        _ => return Err(Error::corruption("invalid CDC sk flag")),
    };
    let old_image = read_opt_item(&mut cur, max_item_bytes)?;
    let new_image = read_opt_item(&mut cur, max_item_bytes)?;
    cur.finish()?;
    Ok(TableStreamRecord {
        table_id,
        partition_id,
        sequence,
        timestamp_ms,
        kind,
        key: TableKey { pk, sk },
        old_image,
        new_image,
    })
}

fn write_opt_item(out: &mut Vec<u8>, item: Option<&Item>, max_item_bytes: usize) -> Result<()> {
    match item {
        None => out.push(0),
        Some(doc) => {
            out.push(1);
            let len_pos = out.len();
            out.extend_from_slice(&[0u8; 4]);
            let item_start = out.len();
            encode_item_into_with_limit(doc, max_item_bytes, out)?;
            let len = u32::try_from(out.len() - item_start)
                .map_err(|_| Error::InvalidArgument("item image exceeds u32".into()))?;
            out[len_pos..len_pos + 4].copy_from_slice(&len.to_be_bytes());
        }
    }
    Ok(())
}

fn read_opt_item(cur: &mut ByteCursor<'_>, max_item_bytes: usize) -> Result<Option<Item>> {
    match cur.read_u8()? {
        0 => Ok(None),
        1 => {
            let len = cur.read_u32_be()? as usize;
            let slice = cur.read_slice(len)?;
            Ok(Some(super::decode_item_bytes_with_limit(
                slice,
                max_item_bytes,
            )?))
        }
        _ => Err(Error::corruption("invalid item image tag")),
    }
}

/// Computes an item's BLAKE3 hash from its encoded representation (for 2PC optimistic checks).
pub fn hash_opt_item(item: Option<&Item>, max_item_bytes: usize) -> Result<Option<[u8; 32]>> {
    match item {
        None => Ok(None),
        Some(doc) => {
            let encoded = encode_item_bytes_with_limit(doc, max_item_bytes)?;
            Ok(Some(*blake3::hash(&encoded).as_bytes()))
        }
    }
}

/// Decodes a `pk_ord` slice from a primary `row_key`.
pub fn parse_pk_ord_from_row_key(table_id: TableId, raw: &[u8]) -> Result<&[u8]> {
    let prefix = keys::row_prefix(table_id)?;
    let rest = raw
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| Error::corruption("row key missing prefix"))?;
    let (_, after_pk) = keys::decode_order_key(rest)?;
    let pk_len = rest.len() - after_pk.len();
    Ok(&rest[..pk_len])
}

/// Encodes `KeyScalar` directly from `AttributeValue` matching `AttributeType`.
pub fn key_scalar_from_attr(
    val: &AttributeValue,
    expected: contracts::table::AttributeType,
) -> Result<KeyScalar> {
    val.as_key_scalar(expected)
}
