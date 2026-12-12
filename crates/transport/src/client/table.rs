//! Binary `:7000` client for `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, and `TableSplitPort` (`/v1/table/*`).

use super::{ClientConfig, Connection};
use crate::{server::TableSplitPort, wire::table as table_wire};
use contracts::table::{
    AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
    HybridQueryReq, HybridQueryResp, MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES,
    MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot,
    PartitionRange, PlatformTableEnsurePort, PollCdcReq, PollCdcResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableDdlPort, TableId, TableMetricsSnapshot, TableName, TablePort,
    TableRpcRequest, TableRpcResponse, TableScanPort, TableSchema, TableSchemaUpdate, TableSpec,
    TableWireVersion, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    VectorQueryReq, VectorQueryResp, VectorSearchPort, decode_ensure_platform_tables_reply,
    decode_platform_rpc_response_versioned, decode_rpc_response, decode_rpc_response_versioned,
    encode_ensure_platform_tables_request, encode_platform_rpc_request_versioned,
    encode_rpc_request, encode_rpc_request_versioned,
};
use model::{Error, Result};
use std::sync::Arc;

/// Synchronous binary client for `:7000` `/v1/table/{op,admin,split}` and
/// `/v1/platform-table/{rpc,ensure}` endpoints.
#[derive(Clone)]
pub struct TableClient {
    connection: Connection,
    is_platform: bool,
    schema_fences: Arc<[(TableId, u64)]>,
}

impl TableClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn platform_with_config(config: ClientConfig) -> Result<Self> {
        Ok(Self::with_config(config)?.with_platform())
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            connection: connection.with_table_wire_version(TableWireVersion::V3),
            is_platform: false,
            schema_fences: Arc::from([]),
        }
    }

    fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    /// Route `TablePort` / `PartitionDirectoryPort` calls exclusively through `QosTier::P0`
    /// `/v1/platform-table/rpc` with `16 MiB` item framing.
    pub fn with_platform(mut self) -> Self {
        self.is_platform = true;
        self
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    fn call_op(&self, req: &TableRpcRequest) -> Result<TableRpcResponse> {
        let fenced;
        let wire_req = if self.schema_fences.is_empty() {
            req
        } else {
            fenced = TableRpcRequest::Fenced {
                fences: self.schema_fences.to_vec(),
                inner: Box::new(req.clone()),
            };
            &fenced
        };
        let version = match req {
            TableRpcRequest::PollCdc(_) => TableWireVersion::V4,
            _ => TableWireVersion::V3,
        };
        let cap = if self.is_platform {
            MAX_PLATFORM_WIRE_FRAME_BYTES
        } else {
            MAX_WIRE_FRAME_BYTES
        };
        let response_limit = match req {
            TableRpcRequest::BatchGet(batch) => batch
                .page_bytes
                .map_or(cap, |grant| cap.min(grant as usize)),
            _ => cap,
        };
        self.send_op_versioned(wire_req, version, response_limit)
    }

    fn send_op_versioned(
        &self,
        wire_req: &TableRpcRequest,
        version: TableWireVersion,
        response_limit: usize,
    ) -> Result<TableRpcResponse> {
        let conn = if version == TableWireVersion::V3 {
            self.connection.clone()
        } else {
            self.connection.with_table_wire_version(version)
        };
        if self.is_platform {
            let payload = encode_platform_rpc_request_versioned(wire_req, version)?;
            let raw = conn.raw_binary(table_wire::PATH_PLATFORM_RPC, payload, response_limit)?;
            decode_platform_rpc_response_versioned(&raw, version)
        } else {
            let payload = encode_rpc_request_versioned(wire_req, version)?;
            let raw = conn.raw_binary(table_wire::PATH_OP, payload, response_limit)?;
            decode_rpc_response_versioned(&raw, version)
        }
    }

    fn call_admin(&self, req: &TableRpcRequest) -> Result<TableRpcResponse> {
        self.call_table_rpc(table_wire::PATH_ADMIN, req)
    }

    fn call_table_rpc(&self, path: &str, req: &TableRpcRequest) -> Result<TableRpcResponse> {
        let payload = encode_rpc_request(req)?;
        let raw = self
            .connection
            .raw_binary(path, payload, MAX_WIRE_FRAME_BYTES)?;
        decode_rpc_response(&raw)
    }

    fn call_split(
        &self,
        req: &table_wire::TableSplitRequest,
    ) -> Result<table_wire::TableSplitResponse> {
        let payload = table_wire::encode_split_request(req)?;
        let limit = (self.connection.max_stream_bytes())
            .min(table_wire::MAX_SPLIT_FRAME_BYTES as u64) as usize;
        let raw = self
            .connection
            .raw_binary(table_wire::PATH_SPLIT, payload, limit)?;
        table_wire::decode_split_response(&raw)
    }
}

fn unexpected_resp() -> Error {
    Error::Corruption("unexpected table RPC response variant".into())
}

impl TablePort for TableClient {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        match self.call_op(&TableRpcRequest::PutItem(req.clone()))? {
            TableRpcResponse::PutItem(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        match self.call_op(&TableRpcRequest::GetItem(req.clone()))? {
            TableRpcResponse::GetItem(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        match self.call_op(&TableRpcRequest::UpdateItem(req.clone()))? {
            TableRpcResponse::UpdateItem(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        match self.call_op(&TableRpcRequest::DeleteItem(req.clone()))? {
            TableRpcResponse::DeleteItem(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        match self.call_op(&TableRpcRequest::Query(req.clone()))? {
            TableRpcResponse::Query(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        match self.call_op(&TableRpcRequest::BatchGet(req.clone()))? {
            TableRpcResponse::BatchGet(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        match self.call_op(&TableRpcRequest::BatchWrite(req.clone()))? {
            TableRpcResponse::BatchWrite(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        match self.call_op(&TableRpcRequest::TransactWrite(req.clone()))? {
            TableRpcResponse::TransactWrite(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        match self.call_op(&TableRpcRequest::PrepareTransact(req.clone()))? {
            TableRpcResponse::PrepareTransact(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        match self.call_op(&TableRpcRequest::CommitTransact(*req))? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        match self.call_op(&TableRpcRequest::AbortTransact(*req))? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        match self.call_op(&TableRpcRequest::GetMetrics(table_id))? {
            TableRpcResponse::Metrics(m) => Ok(m),
            _ => Err(unexpected_resp()),
        }
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl TableScanPort for TableClient {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        match self.call_op(&TableRpcRequest::Scan(req.clone()))? {
            TableRpcResponse::Scan(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl VectorSearchPort for TableClient {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        match self.call_op(&TableRpcRequest::VectorQuery(req.clone()))? {
            TableRpcResponse::VectorQuery(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        match self.call_admin(&TableRpcRequest::CompactVectors(req.clone()))? {
            TableRpcResponse::CompactVectors(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        match self.call_op(&TableRpcRequest::HybridQuery(req.clone()))? {
            TableRpcResponse::HybridQuery(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        match self.call_op(&TableRpcRequest::MultiVectorQuery(req.clone()))? {
            TableRpcResponse::MultiVectorQuery(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl StreamConsumerPort for TableClient {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        match self.call_op(&TableRpcRequest::PollCdc(*req))? {
            TableRpcResponse::PollCdc(r) => Ok(r),
            _ => Err(unexpected_resp()),
        }
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        match self.call_op(&TableRpcRequest::ApplyGsiBatch(req.clone()))? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }
}

impl PartitionDirectoryPort for TableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        match self.call_op(&TableRpcRequest::GetTableSchema(table_id))? {
            TableRpcResponse::TableSchema(s) => Ok(*s),
            _ => Err(unexpected_resp()),
        }
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        match self.call_op(&TableRpcRequest::GetTableSchemaByName(name.clone()))? {
            TableRpcResponse::TableSchema(s) => Ok(*s),
            _ => Err(unexpected_resp()),
        }
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        match self.call_op(&TableRpcRequest::GetDirectory(table_id))? {
            TableRpcResponse::DirectorySnapshot(d) => Ok(d),
            _ => Err(unexpected_resp()),
        }
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        match self.call_op(&TableRpcRequest::RouteKey {
            table_id,
            pk_bytes: pk_bytes.to_vec(),
        })? {
            TableRpcResponse::PartitionRange(p) => Ok(p),
            _ => Err(unexpected_resp()),
        }
    }
}

impl TableSplitPort for TableClient {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        match self.call_split(&table_wire::TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
        })? {
            table_wire::TableSplitResponse::MedianSplitKey(key) => Ok(key),
            _ => Err(unexpected_resp()),
        }
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        match self.call_split(&table_wire::TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
        })? {
            table_wire::TableSplitResponse::RangeSnapshot(bytes) => Ok(bytes),
            _ => Err(unexpected_resp()),
        }
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let max_page_bytes = u32::try_from(max_page_bytes.max(1)).unwrap_or(u32::MAX);
        match self.call_split(&table_wire::TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
            after_key: after_key.map(<[u8]>::to_vec),
            max_page_bytes,
        })? {
            table_wire::TableSplitResponse::RangeSnapshotPage {
                bytes,
                next_after_key,
            } => Ok((bytes, next_after_key)),
            _ => Err(unexpected_resp()),
        }
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        match self.call_split(&table_wire::TableSplitRequest::ImportRangeSnapshot {
            bytes: bytes.to_vec(),
            op_id,
        })? {
            table_wire::TableSplitResponse::ImportedRows(rows) => Ok(rows as usize),
            _ => Err(unexpected_resp()),
        }
    }

    fn seal_split_range(&self, req: &contracts::table::SplitSealReq) -> Result<u64> {
        match self.call_split(&table_wire::TableSplitRequest::SealSplitRange(req.clone()))? {
            table_wire::TableSplitResponse::SealedEpoch(epoch) => Ok(epoch),
            _ => Err(unexpected_resp()),
        }
    }

    fn purge_fenced_out_split_range(
        &self,
        req: &contracts::table::SplitPurgeReq,
    ) -> Result<contracts::table::SplitPurgePage> {
        match self.call_split(&table_wire::TableSplitRequest::PurgeFencedOutSplitRange(
            req.clone(),
        ))? {
            table_wire::TableSplitResponse::PurgedPage(page) => Ok(page),
            _ => Err(unexpected_resp()),
        }
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        match self.call_split(&table_wire::TableSplitRequest::SyncTableSchema {
            schema: Box::new(schema.clone()),
        })? {
            table_wire::TableSplitResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        match self.call_split(&table_wire::TableSplitRequest::DropTableSchema { table_id })? {
            table_wire::TableSplitResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }
}

impl PlatformTableEnsurePort for TableClient {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let payload = encode_ensure_platform_tables_request(req)?;
        let raw = self.connection.raw_binary(
            table_wire::PATH_PLATFORM_ENSURE,
            payload,
            MAX_PLATFORM_WIRE_FRAME_BYTES,
        )?;
        decode_ensure_platform_tables_reply(&raw)
    }
}

impl TableDdlPort for TableClient {
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected_schema_version: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        match self.call_op(&TableRpcRequest::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update: update.clone(),
        })? {
            TableRpcResponse::TableSchema(schema) if schema.id == table_id => Ok(*schema),
            _ => Err(unexpected_resp()),
        }
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        spec.validate()?;
        match self.call_op(&TableRpcRequest::CreateTable(Box::new(spec.clone())))? {
            TableRpcResponse::TableSchema(schema) if schema.name == spec.name => Ok(*schema),
            _ => Err(unexpected_resp()),
        }
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        match self.call_op(&TableRpcRequest::ListTables)? {
            TableRpcResponse::TableList(tables) => Ok(tables),
            _ => Err(unexpected_resp()),
        }
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        match self.call_op(&TableRpcRequest::DeleteTable(table_id))? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }
}
