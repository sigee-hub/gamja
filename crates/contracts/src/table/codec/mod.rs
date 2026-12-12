//! Compact deterministic binary wire codecs (`GJTB01`) for internal `:7000` Table RPCs.

mod batch;
pub use batch::BatchGetBudget;
mod cdc;
mod hybrid;
mod input;
use input::FrameInput;
pub use input::decode_attribute_chunks_with_limit;
mod platform;
mod req_dec;
mod req_enc;
mod resp;
mod schema;

pub use cdc::encoded_cdc_record_wire_bytes;
pub use platform::{
    decode_ensure_platform_tables_reply, decode_ensure_platform_tables_request,
    decode_platform_rpc_request, decode_platform_rpc_response,
    decode_platform_rpc_response_versioned, encode_ensure_platform_tables_reply,
    encode_ensure_platform_tables_request, encode_platform_rpc_request,
    encode_platform_rpc_request_versioned, encode_platform_rpc_response,
    encode_platform_rpc_response_versioned,
};
pub use req_enc::{TableWireVersion, encode_rpc_request_versioned};
pub use resp::{decode_rpc_response, decode_rpc_response_versioned, encode_rpc_response_versioned};

use super::{
    dto::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, PollCdcReq, PollCdcResp,
        PrepareTransactReq, PrepareTransactResp, TableMetricsSnapshot, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, VectorQueryReq, VectorQueryResp,
    },
    dto_gsi::ApplyGsiBatchReq,
    dto_hybrid::{HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp},
    expr::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PutItemReq, PutItemResp, QueryReq,
        QueryResp, ScanReq, ScanResp, UpdateItemReq, UpdateItemResp,
    },
    item::{AttributeValue, Item, MAX_ITEM_BYTES},
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{TableId, TableName, TableSchema, TableSchemaUpdate, TableSpec},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// 6-byte magic header prefixing every internal Table binary wire frame.
pub const TABLE_WIRE_MAGIC: &[u8; 6] = &model::binary::Magic::TableWire.as_6();

/// Maximum encoded wire frame size accepted on standard user decode (8 MiB).
pub const MAX_WIRE_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum encoded wire frame size accepted on `PlatformManaged` RPC decode (24 MiB).
pub const MAX_PLATFORM_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    AttributeValue = 1,
    TableSchema = 2,
    PartitionRange = 3,
    PartitionDirectory = 4,
    RpcRequest = 5,
    RpcResponse = 6,
    TransactAction = 7,
    EnsurePlatformReq = 8,
    EnsurePlatformReply = 9,
    TableSchemaV2 = 10,
    TableSchemaV3 = 11,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableRpcRequest {
    PutItem(PutItemReq),
    GetItem(GetItemReq),
    UpdateItem(UpdateItemReq),
    DeleteItem(DeleteItemReq),
    Query(QueryReq),
    Scan(ScanReq),
    BatchGet(BatchGetReq),
    BatchWrite(BatchWriteReq),
    TransactWrite(TransactWriteReq),
    PrepareTransact(PrepareTransactReq),
    CommitTransact(CommitTransactReq),
    AbortTransact(AbortTransactReq),
    VectorQuery(VectorQueryReq),
    CompactVectors(CompactVectorsReq),
    GetTableSchema(TableId),
    GetTableSchemaByName(TableName),
    GetDirectory(TableId),
    RouteKey {
        table_id: TableId,
        pk_bytes: Vec<u8>,
    },
    PollCdc(PollCdcReq),

    GetMetrics(TableId),
    HybridQuery(HybridQueryReq),
    MultiVectorQuery(MultiVectorQueryReq),
    /// Id-less `CreateTable`; the table catalog owner assigns the id (#889).
    CreateTable(Box<TableSpec>),
    UpdateTableSchema {
        table_id: TableId,
        expected_schema_version: u64,
        update: TableSchemaUpdate,
    },
    ListTables,
    DeleteTable(TableId),
    ApplyGsiBatch(ApplyGsiBatchReq),
    /// Data-plane RPC fenced against one or more authorized `(TableId, incarnation_fingerprint)` pairs.
    Fenced {
        fences: Vec<(TableId, u64)>,
        inner: Box<TableRpcRequest>,
    },
}

/// Maximum number of `(TableId, incarnation_fingerprint)` entries in a single fenced table RPC.
pub const MAX_SCHEMA_FENCES: usize = 128;

impl TableRpcRequest {
    /// Returns the underlying unfenced request when wrapped in [`TableRpcRequest::Fenced`].
    #[inline]
    pub fn unwrap_fenced(&self) -> &Self {
        match self {
            Self::Fenced { inner, .. } => inner.as_ref(),
            other => other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TableRpcResponse {
    PutItem(PutItemResp),
    GetItem(GetItemResp),
    UpdateItem(UpdateItemResp),
    DeleteItem(DeleteItemResp),
    Query(QueryResp),
    Scan(ScanResp),
    BatchGet(BatchGetResp),
    BatchWrite(BatchWriteResp),
    TransactWrite(TransactWriteResp),
    PrepareTransact(PrepareTransactResp),
    Ack,
    VectorQuery(VectorQueryResp),
    CompactVectors(CompactVectorsResp),
    TableSchema(Box<TableSchema>),
    DirectorySnapshot(PartitionDirectorySnapshot),
    PartitionRange(PartitionRange),
    PollCdc(PollCdcResp),
    Metrics(TableMetricsSnapshot),
    HybridQuery(HybridQueryResp),
    MultiVectorQuery(MultiVectorQueryResp),
    TableList(Vec<TableSchema>),
}

pub fn encode_attribute_value(val: &AttributeValue) -> Result<Vec<u8>> {
    val.validate()?;
    encode_framed(FrameKind::AttributeValue, |w| w.write_attr(val, 0))
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format without cloning.
pub fn encode_item_into(item: &Item, out: &mut Vec<u8>) -> Result<()> {
    encode_item_into_with_limit(item, MAX_ITEM_BYTES, out)
}

/// Encodes an `Item` directly into `out` in `GJTB01` `AttributeValue::M` format enforcing `max_bytes`.
pub fn encode_item_into_with_limit(item: &Item, max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut total_bytes = 0usize;
    AttributeValue::validate_map_inner(item, 0, &mut total_bytes, max_bytes)?;
    encode_framed_into_with_limits(
        FrameKind::AttributeValue,
        out,
        frame_cap_for_item_limit(max_bytes),
        max_bytes,
        |w| {
            w.u8(6);
            w.write_map_entries(item, 0)
        },
    )
}

pub fn decode_attribute_value(bytes: &[u8]) -> Result<AttributeValue> {
    decode_attribute_value_with_limit(bytes, MAX_ITEM_BYTES)
}

/// Decodes a `GJTB01`-framed `AttributeValue` enforcing an explicit byte cap (`400 KiB` or `16 MiB`).
pub fn decode_attribute_value_with_limit(bytes: &[u8], max_bytes: usize) -> Result<AttributeValue> {
    decode_attribute_input(bytes.into(), max_bytes)
}

fn decode_attribute_input(bytes: FrameInput<'_>, max_bytes: usize) -> Result<AttributeValue> {
    decode_framed_with_limits(
        bytes,
        FrameKind::AttributeValue,
        frame_cap_for_item_limit(max_bytes),
        max_bytes,
        |r| {
            let val = r.read_attr(0)?;
            val.validate_with_limit(max_bytes)?;
            Ok(val)
        },
    )
}

/// Encodes a `TransactWriteAction` directly into `out` in `GJTB01` format without `serde_json`.
pub fn encode_transact_action_into(action: &TransactWriteAction, out: &mut Vec<u8>) -> Result<()> {
    action.validate()?;
    encode_framed_into(FrameKind::TransactAction, out, |w| {
        w.write_tx_action(action)
    })
}

/// Decodes a `GJTB01`-framed `TransactWriteAction`.
pub fn decode_transact_action(bytes: &[u8]) -> Result<TransactWriteAction> {
    decode_framed(bytes, FrameKind::TransactAction, |r| r.read_tx_action())
}

/// Computes a canonical, deterministic BLAKE3 digest over a [`TransactWriteReq`] using
/// length-prefixed `GJTB01` binary action frames instead of JSON serialization.
pub fn hash_transact_write_req(req: &TransactWriteReq) -> Result<[u8; 32]> {
    use super::dto::{MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS};
    use model::binary::{BinaryWriter, Endian, Magic};

    const TX_REQ_HASH_MAGIC: &[u8; 6] = &Magic::TableTxReqHash.as_6();
    let mut writer = BinaryWriter::with_capacity(128 + req.items.len() * 64);
    writer.write_bytes(TX_REQ_HASH_MAGIC);
    writer.write_opt_str_u16(
        req.client_request_token.as_deref(),
        MAX_REQ_TOKEN_BYTES,
        "client_request_token",
        Endian::Big,
    )?;
    writer.write_len_u32(
        req.items.len(),
        MAX_TRANSACT_WRITE_ITEMS,
        "transact_write_items",
        Endian::Big,
    )?;
    let mut action_buf = Vec::with_capacity(128);
    for action in &req.items {
        action_buf.clear();
        encode_transact_action_into(action, &mut action_buf)?;
        writer.write_bytes_u32(
            &action_buf,
            MAX_WIRE_FRAME_BYTES,
            "transact_write_action",
            Endian::Big,
        )?;
    }
    Ok(model::ChunkId::from_bytes(writer.as_bytes()).0)
}

pub fn encode_table_schema(schema: &TableSchema) -> Result<Vec<u8>> {
    schema.validate()?;
    encode_framed(FrameKind::TableSchemaV3, |w| w.write_schema_v3(schema))
}

pub fn decode_table_schema(bytes: &[u8]) -> Result<TableSchema> {
    if bytes.len() > MAX_WIRE_FRAME_BYTES || bytes.len() < TABLE_WIRE_MAGIC.len() + 1 {
        return Err(Error::corruption("invalid table wire frame size"));
    }
    if &bytes[..6] != TABLE_WIRE_MAGIC {
        return Err(Error::corruption("invalid table wire magic"));
    }

    let mut r = Reader {
        buf: (&bytes[7..]).into(),
        max_item_bytes: MAX_ITEM_BYTES,
    };
    let schema = match bytes[6] {
        k if k == FrameKind::TableSchema as u8 => r.read_schema_v1()?,
        k if k == FrameKind::TableSchemaV2 as u8 => r.read_schema_v2()?,
        k if k == FrameKind::TableSchemaV3 as u8 => r.read_schema_v3()?,
        _ => return Err(Error::corruption("unexpected table wire frame kind")),
    };
    if r.buf.len() != 0 {
        return Err(Error::corruption("trailing bytes in table wire frame"));
    }
    schema.validate()?;
    Ok(schema)
}

pub fn encode_partition_range(range: &PartitionRange) -> Result<Vec<u8>> {
    range.validate()?;
    encode_framed(FrameKind::PartitionRange, |w| w.write_partition(range))
}

pub fn decode_partition_range(bytes: &[u8]) -> Result<PartitionRange> {
    decode_framed(bytes, FrameKind::PartitionRange, |r| {
        let range = r.read_partition()?;
        range.validate()?;
        Ok(range)
    })
}

pub fn encode_partition_directory(dir: &PartitionDirectorySnapshot) -> Result<Vec<u8>> {
    dir.validate()?;
    encode_framed(FrameKind::PartitionDirectory, |w| w.write_directory(dir))
}

pub fn decode_partition_directory(bytes: &[u8]) -> Result<PartitionDirectorySnapshot> {
    decode_framed(bytes, FrameKind::PartitionDirectory, |r| {
        let dir = r.read_directory()?;
        dir.validate()?;
        Ok(dir)
    })
}

pub fn encode_rpc_request(req: &TableRpcRequest) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcRequest, |w| w.write_rpc_req(req))
}

pub fn decode_rpc_request(bytes: &[u8]) -> Result<TableRpcRequest> {
    decode_framed(bytes, FrameKind::RpcRequest, |r| r.read_rpc_req())
}

pub fn encode_rpc_response(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_framed(FrameKind::RpcResponse, |w| w.write_rpc_resp(resp))
}

/// Maximum encoded frame size for the selected logical item limit.
pub const fn frame_cap_for_item_limit(max_item_bytes: usize) -> usize {
    if max_item_bytes <= MAX_ITEM_BYTES {
        MAX_WIRE_FRAME_BYTES
    } else {
        MAX_PLATFORM_WIRE_FRAME_BYTES
    }
}

fn encode_framed(
    kind: FrameKind,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    encode_framed_into(kind, &mut buf, f)?;
    Ok(buf)
}

fn encode_framed_into(
    kind: FrameKind,
    out: &mut Vec<u8>,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    encode_framed_into_with_limits(kind, out, MAX_WIRE_FRAME_BYTES, MAX_ITEM_BYTES, f)
}

fn encode_framed_into_with_limits(
    kind: FrameKind,
    out: &mut Vec<u8>,
    max_frame_bytes: usize,
    max_item_bytes: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    let start = out.len();
    let mut w = Writer::new_into(out, kind, max_item_bytes);
    if let Err(err) = f(&mut w) {
        out.truncate(start);
        return Err(err);
    }
    if out.len() - start > max_frame_bytes {
        out.truncate(start);
        let msg: std::borrow::Cow<'static, str> = if max_frame_bytes == MAX_WIRE_FRAME_BYTES {
            "wire frame exceeds 8 MiB limit".into()
        } else {
            format!("wire frame exceeds {max_frame_bytes} byte limit").into()
        };
        return Err(Error::InvalidArgument(msg));
    }
    Ok(())
}

fn decode_framed<T>(
    bytes: &[u8],
    expected_kind: FrameKind,
    f: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    decode_framed_with_limits(
        bytes,
        expected_kind,
        MAX_WIRE_FRAME_BYTES,
        MAX_ITEM_BYTES,
        f,
    )
}

fn decode_framed_with_limits<'a, T>(
    bytes: impl Into<FrameInput<'a>>,
    expected_kind: FrameKind,
    max_frame_bytes: usize,
    max_item_bytes: usize,
    f: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    let mut r = Reader {
        buf: bytes.into(),
        max_item_bytes,
    };
    if r.buf.len() > max_frame_bytes || r.buf.len() < TABLE_WIRE_MAGIC.len() + 1 {
        return Err(Error::corruption("invalid table wire frame size"));
    }
    if &r.take::<6>()? != TABLE_WIRE_MAGIC {
        return Err(Error::corruption("invalid table wire magic"));
    }
    if r.u8()? != expected_kind as u8 {
        return Err(Error::corruption("unexpected table wire frame kind"));
    }
    let val = f(&mut r)?;
    if r.buf.len() != 0 {
        return Err(Error::corruption("trailing bytes in table wire frame"));
    }
    Ok(val)
}

pub(crate) struct Writer<'a, B = Vec<u8>> {
    pub(crate) buf: &'a mut B,
    pub(crate) max_item_bytes: usize,
}

impl<'a> Writer<'a> {
    fn new_into(buf: &'a mut Vec<u8>, kind: FrameKind, max_item_bytes: usize) -> Self {
        buf.reserve(8);
        buf.extend_from_slice(TABLE_WIRE_MAGIC);
        buf.push(kind as u8);
        Self {
            buf,
            max_item_bytes,
        }
    }
}

impl<B: batch::WireSink> Writer<'_, B> {
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.append_wire(&[v]);
    }

    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn f32(&mut self, v: f32) -> Result<()> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "non-finite f32 in wire frame".into(),
            ));
        }
        self.buf.append_wire(&v.to_be_bytes());
        Ok(())
    }

    pub(crate) fn f64(&mut self, v: f64) -> Result<()> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "non-finite f64 in wire frame".into(),
            ));
        }
        self.buf.append_wire(&v.to_be_bytes());
        Ok(())
    }

    pub(crate) fn len_u32(&mut self, len: usize, field: &'static str) -> Result<()> {
        let n = model::binary::checked_u32_len(len, field)?;
        self.u32(n);
        Ok(())
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> Result<()> {
        self.len_u32(b.len(), "table wire bytes")?;
        self.buf.append_wire(b);
        Ok(())
    }

    pub(crate) fn str(&mut self, s: &str) -> Result<()> {
        self.bytes(s.as_bytes())
    }

    pub(crate) fn opt<T: ?Sized>(
        &mut self,
        val: Option<&T>,
        f: impl FnOnce(&mut Self, &T) -> Result<()>,
    ) -> Result<()> {
        match val {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                f(self, v)?;
            }
        }
        Ok(())
    }

    pub(crate) fn vec<T>(
        &mut self,
        slice: &[T],
        mut f: impl FnMut(&mut Self, &T) -> Result<()>,
    ) -> Result<()> {
        let len = u32::try_from(slice.len())
            .map_err(|_| Error::InvalidArgument("vec exceeds u32".into()))?;
        self.u32(len);
        for item in slice {
            f(self, item)?;
        }
        Ok(())
    }
}

pub(crate) struct Reader<'a> {
    buf: FrameInput<'a>,
    pub(crate) max_item_bytes: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.buf.read_into(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::corruption("invalid bool byte in table wire frame")),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take()?))
    }

    pub(crate) fn f32(&mut self) -> Result<f32> {
        let val = f32::from_be_bytes(self.take()?);
        if !val.is_finite() {
            return Err(Error::corruption("non-finite f32 in table wire frame"));
        }
        Ok(val)
    }

    pub(crate) fn f64(&mut self) -> Result<f64> {
        let val = f64::from_be_bytes(self.take()?);
        if !val.is_finite() {
            return Err(Error::corruption("non-finite f64 in table wire frame"));
        }
        Ok(val)
    }

    pub(crate) fn bytes(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > max_len || self.buf.len() < len {
            return Err(Error::corruption(
                "bounded byte slice exceeded or truncated",
            ));
        }
        self.buf.read_vec(len)
    }

    pub(crate) fn str(&mut self, max_len: usize) -> Result<String> {
        let raw = self.bytes(max_len)?;
        String::from_utf8(raw).map_err(|_| Error::corruption("invalid UTF-8 in table wire frame"))
    }

    pub(crate) fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            _ => Err(Error::corruption("invalid option tag in table wire frame")),
        }
    }

    pub(crate) fn vec<T>(
        &mut self,
        max_len: usize,
        mut f: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let len = self.u32()? as usize;
        if len > max_len || len > self.buf.len() {
            return Err(Error::corruption(
                "vector count exceeds bound or remaining frame bytes",
            ));
        }
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(f(self)?);
        }
        Ok(out)
    }
}
