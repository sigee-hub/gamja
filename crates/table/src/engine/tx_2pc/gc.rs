//! Time-ordered `2pc_gc/` secondary index, `2pc_done/` (`[status, decided_at_ms]`) codec,
//! 10-minute `tx_token/` TTL encoding, and `O(expired)` unified 2PC state reaper.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{PreparedTxRecord, encode_lock_holder},
        store_io::scan_snapshot_range,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{PartitionId, TableId, TransactId};
use model::{Error, Result};

/// DynamoDB `ClientRequestToken` idempotency window (10 minutes).
pub const TX_TOKEN_TTL_MS: u64 = 600_000;

/// Retention window for `2pc_done/` commit/abort decision markers (10 minutes, matching `TX_TOKEN_TTL_MS`).
pub const TX_DONE_TTL_MS: u64 = 600_000;

const DONE_MARKER_BYTES: usize = 9;
const TOKEN_RECORD_BYTES: usize = 40;
const GC_KIND_PREPARE: u8 = b'p';
const GC_KIND_DONE: u8 = b'd';
const GC_KIND_TOKEN: u8 = b't';

pub(super) fn encode_done_marker(committed: bool, decided_at_ms: u64) -> [u8; DONE_MARKER_BYTES] {
    let mut out = [0u8; DONE_MARKER_BYTES];
    out[0] = u8::from(committed);
    out[1..9].copy_from_slice(&decided_at_ms.to_be_bytes());
    out
}

pub(super) fn decode_done_marker(done: &[u8]) -> Result<(bool, u64)> {
    if done.len() != DONE_MARKER_BYTES {
        return Err(Error::corruption("invalid 2pc_done marker length"));
    }
    let committed = match done[0] {
        0 => false,
        1 => true,
        _ => return Err(Error::corruption("invalid 2pc_done status byte")),
    };
    let decided_at_ms = model::binary::read_u64_be(&done[1..9])?;
    Ok((committed, decided_at_ms))
}

pub(super) fn encode_token_record(
    req_digest: &[u8; 32],
    committed_at_ms: u64,
) -> [u8; TOKEN_RECORD_BYTES] {
    let mut out = [0u8; TOKEN_RECORD_BYTES];
    out[..32].copy_from_slice(req_digest);
    out[32..40].copy_from_slice(&committed_at_ms.to_be_bytes());
    out
}

pub(super) fn decode_token_record(raw: &[u8]) -> Result<([u8; 32], u64)> {
    if raw.len() != TOKEN_RECORD_BYTES {
        return Err(Error::corruption("invalid client_request_token record"));
    }
    let digest = model::binary::read_bytes::<32>(&raw[..32])?;
    let committed_at_ms = model::binary::read_u64_be(&raw[32..40])?;
    Ok((digest, committed_at_ms))
}

pub(super) fn tx_token_key(token: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + token.len());
    suffix.extend_from_slice(b"tx_token/");
    suffix.extend_from_slice(token.as_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn tx_done_key(tx_id: TransactId, partition_id: PartitionId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(9 + 16 + 8);
    suffix.extend_from_slice(b"2pc_done/");
    suffix.extend_from_slice(&tx_id.0);
    suffix.extend_from_slice(&partition_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn gc_prefix() -> Result<Vec<u8>> {
    keys::global_meta_key(b"2pc_gc/")
}

fn gc_upper_bound(now_ms: u64) -> Result<Option<Vec<u8>>> {
    let mut p = gc_prefix()?;
    p.extend_from_slice(&now_ms.to_be_bytes());
    p.push(b'/');
    Ok(keys::prefix_end(&p))
}

fn build_gc_key(expires_at_ms: u64, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(7 + 8 + 3 + payload.len());
    suffix.extend_from_slice(b"2pc_gc/");
    suffix.extend_from_slice(&expires_at_ms.to_be_bytes());
    suffix.push(b'/');
    suffix.push(kind);
    suffix.push(b'/');
    suffix.extend_from_slice(payload);
    keys::global_meta_key(&suffix)
}

pub(super) fn gc_prepare_key(
    expires_at_ms: u64,
    tx_id: TransactId,
    partition_id: PartitionId,
) -> Result<Vec<u8>> {
    let payload = encode_lock_holder(tx_id, partition_id);
    build_gc_key(expires_at_ms, GC_KIND_PREPARE, &payload)
}

pub(super) fn gc_done_key(
    expires_at_ms: u64,
    tx_id: TransactId,
    partition_id: PartitionId,
) -> Result<Vec<u8>> {
    let payload = encode_lock_holder(tx_id, partition_id);
    build_gc_key(expires_at_ms, GC_KIND_DONE, &payload)
}

pub(super) fn gc_token_key(expires_at_ms: u64, token: &str) -> Result<Vec<u8>> {
    build_gc_key(expires_at_ms, GC_KIND_TOKEN, token.as_bytes())
}

pub(super) fn write_done_marker_tx(
    tx: &mut TableWriteTx,
    tx_id: TransactId,
    partition_id: PartitionId,
    table_id: TableId,
    committed: bool,
    decided_at_ms: u64,
) -> Result<()> {
    let done_key = tx_done_key(tx_id, partition_id)?;
    let expires_at_ms = decided_at_ms.saturating_add(TX_DONE_TTL_MS);
    let gc_key = gc_done_key(expires_at_ms, tx_id, partition_id)?;
    tx.put(&done_key, &encode_done_marker(committed, decided_at_ms))?;
    tx.put(&gc_key, &table_id.get().to_be_bytes())
}

pub(super) fn delete_done_marker_tx(
    tx: &mut TableWriteTx,
    tx_id: TransactId,
    partition_id: PartitionId,
    decided_at_ms: u64,
) -> Result<()> {
    let done_key = tx_done_key(tx_id, partition_id)?;
    let expires_at_ms = decided_at_ms.saturating_add(TX_DONE_TTL_MS);
    let gc_key = gc_done_key(expires_at_ms, tx_id, partition_id)?;
    tx.delete(&done_key)?;
    tx.delete(&gc_key)
}

pub(super) fn abort_prepared_record_tx(
    tx: &mut TableWriteTx,
    rec: &PreparedTxRecord,
    rec_key: &[u8],
    expected_lock_holder: &[u8],
    now_ms: u64,
) -> Result<()> {
    if tx.value_equals(&rec.lock_key, expected_lock_holder)? {
        tx.delete(&rec.lock_key)?;
    }
    PreparedTxRecord::delete_tx(tx, rec_key)?;
    tx.delete(&gc_prepare_key(
        rec.expires_at_ms,
        rec.tx_id,
        rec.partition_id,
    )?)?;
    write_done_marker_tx(tx, rec.tx_id, rec.partition_id, rec.table_id, false, now_ms)
}

enum GcEntry {
    Prepare {
        expires_at_ms: u64,
        tx_id: TransactId,
        partition_id: PartitionId,
        table_id: TableId,
        gc_key: Vec<u8>,
    },
    Done {
        expires_at_ms: u64,
        tx_id: TransactId,
        partition_id: PartitionId,
        table_id: TableId,
        gc_key: Vec<u8>,
    },
    Token {
        expires_at_ms: u64,
        token: String,
        table_id: TableId,
        gc_key: Vec<u8>,
    },
}

fn decode_gc_entry(prefix: &[u8], gc_key: &[u8], val: &[u8]) -> Result<GcEntry> {
    let rest = gc_key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::corruption("2pc_gc key prefix mismatch"))?;
    if rest.len() < 11 || rest[8] != b'/' || rest[10] != b'/' {
        return Err(Error::corruption("truncated 2pc_gc key"));
    }
    let expires_at_ms = model::binary::read_u64_be(&rest[..8])?;
    let kind = rest[9];
    let payload = &rest[11..];
    if val.len() != 8 {
        return Err(Error::corruption("invalid 2pc_gc value table_id length"));
    }
    let table_id = TableId(model::binary::read_u64_be(val)?);
    table_id.validate()?;

    match kind {
        GC_KIND_PREPARE | GC_KIND_DONE => {
            let (tx_id, partition_id) = crate::engine::codec::decode_lock_holder(payload)?;
            if kind == GC_KIND_PREPARE {
                Ok(GcEntry::Prepare {
                    expires_at_ms,
                    tx_id,
                    partition_id,
                    table_id,
                    gc_key: gc_key.to_vec(),
                })
            } else {
                Ok(GcEntry::Done {
                    expires_at_ms,
                    tx_id,
                    partition_id,
                    table_id,
                    gc_key: gc_key.to_vec(),
                })
            }
        }
        GC_KIND_TOKEN => {
            let token = std::str::from_utf8(payload)
                .map_err(|_| Error::corruption("invalid UTF-8 in 2pc_gc token key"))?
                .to_owned();
            Ok(GcEntry::Token {
                expires_at_ms,
                token,
                table_id,
                gc_key: gc_key.to_vec(),
            })
        }
        _ => Err(Error::corruption("unknown 2pc_gc kind byte")),
    }
}

/// Sweeps up to `batch_limit` expired `2pc/` prepare locks, `2pc_done/` decision markers,
/// and 10-minute `tx_token/` idempotency records in `O(expired)` via the time-ordered
/// `2pc_gc/<expires_at_ms>/` index.
pub(super) fn sweep_expired_2pc_state_impl(
    engine: &TableEngine,
    batch_limit: usize,
) -> Result<usize> {
    if batch_limit == 0 {
        return Ok(0);
    }
    let now_ms = (engine.now_ms)();
    let prefix = gc_prefix()?;
    let upper = gc_upper_bound(now_ms)?;
    let snap = engine.store.snapshot()?;
    let mut expired = Vec::new();
    scan_snapshot_range(&snap, &prefix, upper.as_deref(), None, true, |k, v| {
        expired.push(decode_gc_entry(&prefix, k, v)?);
        Ok(expired.len() < batch_limit)
    })?;
    drop(snap);

    let mut swept = 0usize;
    for entry in expired {
        if sweep_one_gc_entry(engine, entry)? {
            swept += 1;
        }
    }
    Ok(swept)
}

fn sweep_one_gc_entry(engine: &TableEngine, entry: GcEntry) -> Result<bool> {
    let table_id = match &entry {
        GcEntry::Prepare { table_id, .. }
        | GcEntry::Done { table_id, .. }
        | GcEntry::Token { table_id, .. } => *table_id,
    };
    let ctx = WriteContext {
        table_id,
        kind: WriteOpKind::AbortTransact,
    };
    engine.bridge.before_write(&ctx)?;
    let did_sweep = engine.execute_write_tx(table_id, &ctx, |tx| {
        let now_ms = (engine.now_ms)();
        match &entry {
            GcEntry::Prepare {
                expires_at_ms,
                tx_id,
                partition_id,
                gc_key,
                ..
            } => {
                if now_ms < *expires_at_ms {
                    return Ok(false);
                }
                let rec_key = PreparedTxRecord::global_record_key(*tx_id, *partition_id)?;
                let done_key = tx_done_key(*tx_id, *partition_id)?;
                let expected_lock_holder = encode_lock_holder(*tx_id, *partition_id);
                tx.delete(gc_key)?;
                if tx.with_value(&done_key, decode_done_marker)?.is_some() {
                    if let Some(rec) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                        if tx.value_equals(&rec.lock_key, &expected_lock_holder)? {
                            tx.delete(&rec.lock_key)?;
                        }
                        PreparedTxRecord::delete_tx(tx, &rec_key)?;
                    }
                    return Ok(true);
                }
                if let Some(rec) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                    if now_ms < rec.expires_at_ms {
                        return Ok(false);
                    }
                    abort_prepared_record_tx(tx, &rec, &rec_key, &expected_lock_holder, now_ms)?;
                }
                Ok(true)
            }
            GcEntry::Done {
                expires_at_ms,
                tx_id,
                partition_id,
                gc_key,
                ..
            } => {
                if now_ms < *expires_at_ms {
                    return Ok(false);
                }
                let done_key = tx_done_key(*tx_id, *partition_id)?;
                tx.delete(gc_key)?;
                if let Some((_, decided_at_ms)) = tx.with_value(&done_key, decode_done_marker)?
                    && now_ms >= decided_at_ms.saturating_add(TX_DONE_TTL_MS)
                {
                    tx.delete(&done_key)?;
                    let rec_key = PreparedTxRecord::global_record_key(*tx_id, *partition_id)?;
                    if let Some(rec) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                        let expected_lock_holder = encode_lock_holder(*tx_id, *partition_id);
                        if tx.value_equals(&rec.lock_key, &expected_lock_holder)? {
                            tx.delete(&rec.lock_key)?;
                        }
                        PreparedTxRecord::delete_tx(tx, &rec_key)?;
                        tx.delete(&gc_prepare_key(rec.expires_at_ms, *tx_id, *partition_id)?)?;
                    }
                }
                Ok(true)
            }
            GcEntry::Token {
                expires_at_ms,
                token,
                gc_key,
                ..
            } => {
                if now_ms < *expires_at_ms {
                    return Ok(false);
                }
                let tk = tx_token_key(token)?;
                tx.delete(gc_key)?;
                if let Some((_, committed_at_ms)) = tx.with_value(&tk, decode_token_record)?
                    && now_ms >= committed_at_ms.saturating_add(TX_TOKEN_TTL_MS)
                {
                    tx.delete(&tk)?;
                }
                Ok(true)
            }
        }
    })?;
    if did_sweep {
        engine
            .bridge
            .after_commit(&ctx, engine.store.generation()?)?;
    }
    Ok(did_sweep)
}
