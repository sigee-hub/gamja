//! Binary wire framing (`GJTBS1`) for `:7000` Table partition-split maintenance RPCs
//! and helper constants for `/v1/table/*` routes.

use contracts::table::{
    MAX_BOUNDARY_BYTES, MAX_WIRE_FRAME_BYTES, SplitPurgePage, SplitPurgeReq, SplitSealReq,
    SplitSealRole, TableId, TableSchema, decode_table_schema, encode_table_schema,
};
use model::{Error, Result};

pub(crate) const PATH_OP: &str = "/v1/table/op";
pub(crate) const PATH_ADMIN: &str = "/v1/table/admin";
pub(crate) const PATH_SPLIT: &str = "/v1/table/split";
pub(crate) const PATH_PLATFORM_RPC: &str = "/v1/platform-table/rpc";
pub(crate) const PATH_PLATFORM_ENSURE: &str = "/v1/platform-table/ensure";

/// Maximum split maintenance frame accepted by `/v1/table/split` (64 MiB).
pub(crate) const MAX_SPLIT_FRAME_BYTES: usize = 64 * 1024 * 1024;

const SPLIT_WIRE_MAGIC: &[u8; 6] = &model::binary::Magic::TransportTableSplitWire.as_6();
const KIND_REQ: u8 = 1;
const KIND_RESP: u8 = 2;

const CMD_FIND_MEDIAN: u8 = 1;
const CMD_EXPORT_SNAPSHOT: u8 = 2;
const CMD_IMPORT_SNAPSHOT: u8 = 3;
const CMD_SEAL_RANGE: u8 = 4;
const CMD_SYNC_SCHEMA: u8 = 5;
const CMD_DROP_SCHEMA: u8 = 6;
const CMD_EXPORT_SNAPSHOT_PAGE: u8 = 7;
const CMD_PURGE_SPLIT_RANGE: u8 = 8;
const CMD_ACK: u8 = 5;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TableSplitRequest {
    FindMedianSplitKey {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ExportRangeSnapshot {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
    },
    ExportRangeSnapshotPage {
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        after_key: Option<Vec<u8>>,
        max_page_bytes: u32,
    },
    ImportRangeSnapshot {
        bytes: Vec<u8>,
        op_id: u64,
    },
    SealSplitRange(SplitSealReq),
    PurgeFencedOutSplitRange(SplitPurgeReq),
    SyncTableSchema {
        schema: Box<TableSchema>,
    },
    DropTableSchema {
        table_id: TableId,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TableSplitResponse {
    MedianSplitKey(Option<Vec<u8>>),
    RangeSnapshot(Vec<u8>),
    RangeSnapshotPage {
        bytes: Vec<u8>,
        next_after_key: Option<Vec<u8>>,
    },
    ImportedRows(u64),
    SealedEpoch(u64),
    PurgedPage(SplitPurgePage),
    Ack,
}

pub(crate) fn encode_split_request(req: &TableSplitRequest) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_REQ);
    match req {
        TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        } => {
            out.push(CMD_FIND_MEDIAN);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
        }
        TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        } => {
            out.push(CMD_EXPORT_SNAPSHOT);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
        }
        TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk,
            end_pk,
            after_key,
            max_page_bytes,
        } => {
            out.push(CMD_EXPORT_SNAPSHOT_PAGE);
            write_range(&mut out, *table_id, start_pk, end_pk.as_deref())?;
            match after_key {
                None => out.push(0),
                Some(k) => {
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
            out.extend_from_slice(&max_page_bytes.to_be_bytes());
        }
        TableSplitRequest::ImportRangeSnapshot { bytes, op_id } => {
            if bytes.is_empty() || bytes.len() > MAX_SPLIT_FRAME_BYTES - 24 {
                return Err(Error::InvalidArgument(
                    "split snapshot payload exceeds size limit".into(),
                ));
            }
            out.push(CMD_IMPORT_SNAPSHOT);
            out.extend_from_slice(&op_id.to_be_bytes());
            write_bytes_u32(&mut out, bytes)?;
        }
        TableSplitRequest::SealSplitRange(req) => {
            out.push(CMD_SEAL_RANGE);
            write_range(&mut out, req.table_id, &req.start_pk, req.end_pk.as_deref())?;
            match req.expected_owner_token {
                None => out.push(0),
                Some(tok) => {
                    out.push(1);
                    out.extend_from_slice(&tok.to_be_bytes());
                }
            }
            out.extend_from_slice(&req.owner_token.to_be_bytes());
            out.extend_from_slice(&req.op_id.to_be_bytes());
            out.push(req.role as u8);
        }
        TableSplitRequest::PurgeFencedOutSplitRange(req) => {
            out.push(CMD_PURGE_SPLIT_RANGE);
            write_range(
                &mut out,
                req.table_id,
                &req.keep_start_pk,
                req.keep_end_pk.as_deref(),
            )?;
            match &req.after_row_key {
                None => out.push(0),
                Some(k) => {
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
            out.extend_from_slice(&req.op_id.to_be_bytes());
        }
        TableSplitRequest::SyncTableSchema { schema } => {
            let encoded = encode_table_schema(schema)?;
            out.push(CMD_SYNC_SCHEMA);
            write_bytes_u32(&mut out, &encoded)?;
        }
        TableSplitRequest::DropTableSchema { table_id } => {
            table_id.validate()?;
            out.push(CMD_DROP_SCHEMA);
            out.extend_from_slice(&table_id.get().to_be_bytes());
        }
    }
    Ok(out)
}

pub(crate) fn decode_split_request(bytes: &[u8]) -> Result<TableSplitRequest> {
    let mut cur = parse_header(bytes, KIND_REQ, MAX_SPLIT_FRAME_BYTES)?;
    let cmd = take_u8(&mut cur)?;
    let req = match cmd {
        CMD_FIND_MEDIAN => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            TableSplitRequest::FindMedianSplitKey {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_EXPORT_SNAPSHOT => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            TableSplitRequest::ExportRangeSnapshot {
                table_id,
                start_pk,
                end_pk,
            }
        }
        CMD_EXPORT_SNAPSHOT_PAGE => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            let after_key = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(read_bytes_u32(&mut cur, MAX_BOUNDARY_BYTES * 2)?),
                _ => return Err(Error::Corruption("invalid split after_key flag".into())),
            };
            let max_page_bytes = take_u32(&mut cur)?;
            TableSplitRequest::ExportRangeSnapshotPage {
                table_id,
                start_pk,
                end_pk,
                after_key,
                max_page_bytes,
            }
        }
        CMD_IMPORT_SNAPSHOT => {
            let op_id = take_u64(&mut cur)?;
            let snap = read_bytes_u32(&mut cur, MAX_SPLIT_FRAME_BYTES)?;
            if snap.is_empty() {
                return Err(Error::InvalidArgument(
                    "split snapshot payload is empty".into(),
                ));
            }
            TableSplitRequest::ImportRangeSnapshot { bytes: snap, op_id }
        }
        CMD_SEAL_RANGE => {
            let (table_id, start_pk, end_pk) = read_range(&mut cur)?;
            let expected_owner_token = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(take_u64(&mut cur)?),
                _ => {
                    return Err(Error::Corruption(
                        "invalid split expected_owner_token tag".into(),
                    ));
                }
            };
            let owner_token = take_u64(&mut cur)?;
            let op_id = take_u64(&mut cur)?;
            TableSplitRequest::SealSplitRange(SplitSealReq {
                role: SplitSealRole::try_from(take_u8(&mut cur)?)?,
                table_id,
                start_pk,
                end_pk,
                expected_owner_token,
                owner_token,
                op_id,
            })
        }
        CMD_PURGE_SPLIT_RANGE => {
            let (table_id, keep_start_pk, keep_end_pk) = read_range(&mut cur)?;
            let after_row_key = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(read_bytes_u32(&mut cur, MAX_BOUNDARY_BYTES * 2)?),
                _ => {
                    return Err(Error::Corruption(
                        "invalid split purge after_row_key tag".into(),
                    ));
                }
            };
            let op_id = take_u64(&mut cur)?;
            TableSplitRequest::PurgeFencedOutSplitRange(SplitPurgeReq {
                table_id,
                keep_start_pk,
                keep_end_pk,
                after_row_key,
                op_id,
            })
        }
        CMD_SYNC_SCHEMA => {
            let encoded = read_bytes_u32(&mut cur, MAX_WIRE_FRAME_BYTES)?;
            let schema = decode_table_schema(&encoded)?;
            TableSplitRequest::SyncTableSchema {
                schema: Box::new(schema),
            }
        }
        CMD_DROP_SCHEMA => {
            let table_id = TableId(take_u64(&mut cur)?);
            table_id.validate()?;
            TableSplitRequest::DropTableSchema { table_id }
        }
        _ => return Err(Error::Corruption("unknown table split RPC command".into())),
    };
    if !cur.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in table split RPC request".into(),
        ));
    }
    Ok(req)
}

pub(crate) fn encode_split_response(resp: &TableSplitResponse) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(SPLIT_WIRE_MAGIC);
    out.push(KIND_RESP);
    match resp {
        TableSplitResponse::MedianSplitKey(key) => {
            out.push(CMD_FIND_MEDIAN);
            match key {
                None => out.push(0),
                Some(k) => {
                    validate_boundary(k)?;
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
        }
        TableSplitResponse::RangeSnapshot(bytes) => {
            if bytes.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "exported split snapshot exceeds frame limit".into(),
                ));
            }
            out.push(CMD_EXPORT_SNAPSHOT);
            write_bytes_u32(&mut out, bytes)?;
        }
        TableSplitResponse::RangeSnapshotPage {
            bytes,
            next_after_key,
        } => {
            if bytes.len() > MAX_SPLIT_FRAME_BYTES - 16 {
                return Err(Error::InvalidArgument(
                    "exported split snapshot page exceeds frame limit".into(),
                ));
            }
            out.push(CMD_EXPORT_SNAPSHOT_PAGE);
            write_bytes_u32(&mut out, bytes)?;
            match next_after_key {
                None => out.push(0),
                Some(k) => {
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
        }
        TableSplitResponse::ImportedRows(rows) => {
            out.push(CMD_IMPORT_SNAPSHOT);
            out.extend_from_slice(&rows.to_be_bytes());
        }
        TableSplitResponse::SealedEpoch(epoch) => {
            out.push(CMD_SEAL_RANGE);
            out.extend_from_slice(&epoch.to_be_bytes());
        }
        TableSplitResponse::PurgedPage(page) => {
            out.push(CMD_PURGE_SPLIT_RANGE);
            out.extend_from_slice(&page.purged.to_be_bytes());
            out.push(u8::from(page.complete));
            match &page.next_cursor {
                None => out.push(0),
                Some(k) => {
                    out.push(1);
                    write_bytes_u32(&mut out, k)?;
                }
            }
        }
        TableSplitResponse::Ack => {
            out.push(CMD_ACK);
        }
    }
    Ok(out)
}

pub(crate) fn decode_split_response(bytes: &[u8]) -> Result<TableSplitResponse> {
    let mut cur = parse_header(bytes, KIND_RESP, MAX_SPLIT_FRAME_BYTES)?;
    let cmd = take_u8(&mut cur)?;
    let resp = match cmd {
        CMD_FIND_MEDIAN => {
            let present = take_u8(&mut cur)?;
            let key = match present {
                0 => None,
                1 => {
                    let k = read_bytes_u32(&mut cur, MAX_BOUNDARY_BYTES)?;
                    Some(k)
                }
                _ => return Err(Error::Corruption("invalid split key option tag".into())),
            };
            TableSplitResponse::MedianSplitKey(key)
        }
        CMD_EXPORT_SNAPSHOT => {
            let snap = read_bytes_u32(&mut cur, MAX_SPLIT_FRAME_BYTES)?;
            TableSplitResponse::RangeSnapshot(snap)
        }
        CMD_EXPORT_SNAPSHOT_PAGE => {
            let snap = read_bytes_u32(&mut cur, MAX_SPLIT_FRAME_BYTES)?;
            let next_after_key = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(read_bytes_u32(&mut cur, MAX_BOUNDARY_BYTES * 2)?),
                _ => return Err(Error::Corruption("invalid split next_after_key tag".into())),
            };
            TableSplitResponse::RangeSnapshotPage {
                bytes: snap,
                next_after_key,
            }
        }
        CMD_IMPORT_SNAPSHOT => TableSplitResponse::ImportedRows(take_u64(&mut cur)?),
        CMD_SEAL_RANGE => TableSplitResponse::SealedEpoch(take_u64(&mut cur)?),
        CMD_PURGE_SPLIT_RANGE => {
            let purged = take_u64(&mut cur)?;
            let complete = match take_u8(&mut cur)? {
                0 => false,
                1 => true,
                _ => return Err(Error::Corruption("invalid split purge complete tag".into())),
            };
            let next_cursor = match take_u8(&mut cur)? {
                0 => None,
                1 => Some(read_bytes_u32(&mut cur, MAX_BOUNDARY_BYTES * 2)?),
                _ => return Err(Error::Corruption("invalid split purge cursor tag".into())),
            };
            TableSplitResponse::PurgedPage(SplitPurgePage {
                purged,
                next_cursor,
                complete,
            })
        }
        CMD_ACK => TableSplitResponse::Ack,
        _ => return Err(Error::Corruption("unknown table split RPC response".into())),
    };
    if !cur.is_empty() {
        return Err(Error::Corruption(
            "trailing bytes in table split RPC response".into(),
        ));
    }
    Ok(resp)
}

fn validate_boundary(key: &[u8]) -> Result<()> {
    if key.len() > MAX_BOUNDARY_BYTES {
        return Err(Error::InvalidArgument(
            "partition boundary exceeds 2048 bytes".into(),
        ));
    }
    Ok(())
}

fn write_range(
    out: &mut Vec<u8>,
    table_id: TableId,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
) -> Result<()> {
    table_id.validate()?;
    validate_boundary(start_pk)?;
    if let Some(end) = end_pk {
        validate_boundary(end)?;
        if start_pk >= end {
            return Err(Error::InvalidArgument(
                "split range start_pk must be strictly less than end_pk".into(),
            ));
        }
    }
    out.extend_from_slice(&table_id.get().to_be_bytes());
    write_bytes_u32(out, start_pk)?;
    match end_pk {
        None => out.push(0),
        Some(end) => {
            out.push(1);
            write_bytes_u32(out, end)?;
        }
    }
    Ok(())
}

fn read_range(cur: &mut &[u8]) -> Result<(TableId, Vec<u8>, Option<Vec<u8>>)> {
    let table_id = TableId(take_u64(cur)?);
    table_id.validate()?;
    let start_pk = read_bytes_u32(cur, MAX_BOUNDARY_BYTES)?;
    let end_pk = match take_u8(cur)? {
        0 => None,
        1 => Some(read_bytes_u32(cur, MAX_BOUNDARY_BYTES)?),
        _ => return Err(Error::Corruption("invalid split end_pk tag".into())),
    };
    if let Some(end) = &end_pk
        && start_pk.as_slice() >= end.as_slice()
    {
        return Err(Error::InvalidArgument(
            "split range start_pk must be strictly less than end_pk".into(),
        ));
    }
    Ok((table_id, start_pk, end_pk))
}

fn parse_header(bytes: &[u8], expected_kind: u8, max_len: usize) -> Result<&[u8]> {
    if bytes.len() > max_len || bytes.len() < SPLIT_WIRE_MAGIC.len() + 2 {
        return Err(Error::Corruption(
            "invalid table split wire frame size".into(),
        ));
    }
    if &bytes[..6] != SPLIT_WIRE_MAGIC {
        return Err(Error::Corruption("invalid table split wire magic".into()));
    }
    if bytes[6] != expected_kind {
        return Err(Error::Corruption(
            "unexpected table split wire frame kind".into(),
        ));
    }
    Ok(&bytes[7..])
}

fn write_bytes_u32(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| Error::InvalidArgument("split frame field exceeds u32".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_bytes_u32(cur: &mut &[u8], max_len: usize) -> Result<Vec<u8>> {
    let len = take_u32(cur)? as usize;
    if len > max_len || cur.len() < len {
        return Err(Error::Corruption(
            "table split wire slice exceeds bound or truncated".into(),
        ));
    }
    let (head, rest) = cur.split_at(len);
    *cur = rest;
    Ok(head.to_vec())
}

fn take_u8(cur: &mut &[u8]) -> Result<u8> {
    if cur.is_empty() {
        return Err(Error::Corruption("truncated table split frame".into()));
    }
    let b = cur[0];
    *cur = &cur[1..];
    Ok(b)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        return Err(Error::Corruption("truncated table split u32".into()));
    }
    let (head, rest) = cur.split_at(4);
    *cur = rest;
    model::binary::read_u32_be(head)
}

fn take_u64(cur: &mut &[u8]) -> Result<u64> {
    if cur.len() < 8 {
        return Err(Error::Corruption("truncated table split u64".into()));
    }
    let (head, rest) = cur.split_at(8);
    *cur = rest;
    model::binary::read_u64_be(head)
}
