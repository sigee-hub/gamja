//! Shared contracts for Gamja's DynamoDB-compatible distributed Table + Vector engine.
//!
//! Pure POD domain schemas, canonical key ordering, bounded expressions/DTOs, hexagonal
//! ports, and compact `GJTB01` binary wire codecs. Zero `volume`, `pool`, or HTTP runtime
//! dependencies cross this boundary.

pub mod batch_read;
pub mod branch_rpc;
pub mod codec;
pub mod conflict;
pub mod denial;
mod dto;
mod dto_gsi;
mod dto_hybrid;
pub mod expr;
mod id_authority;
mod id_catalog;
pub mod item;
pub mod json_codec;
mod key_cond;
pub mod merge;
mod number;
pub mod order_key;
mod partition;
pub mod platform_client;
pub mod platform_specs;
pub mod ports;
pub mod schema;
pub mod telemetry;
pub mod tkv1;

/// 4-byte binary framing magic for Tier 1 Approval Journal `TKV1` table KV batches.
pub const TKV1_MAGIC: &[u8; 4] = &model::binary::Magic::TableKvMutation.as_4();

/// Reserved `volume::Store` keyspace prefix for all table engine records.
pub const TABLE_KEY_PREFIX: &[u8] = b"\x82tbl/";

#[cfg(test)]
mod tests;

pub use branch_rpc::{
    BranchRpcError, BranchTableRpcReq, BranchTableRpcReqRef, BranchTableRpcResp,
    PATH_BRANCH_TABLE_CALL, decode_branch_table_rpc_req, decode_branch_table_rpc_resp,
    encode_branch_table_rpc_req, encode_branch_table_rpc_resp,
};
pub use codec::{
    MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, TABLE_WIRE_MAGIC, TableRpcRequest,
    TableRpcResponse, TableWireVersion, decode_attribute_value, decode_attribute_value_with_limit,
    decode_ensure_platform_tables_reply, decode_ensure_platform_tables_request,
    decode_partition_directory, decode_partition_range, decode_platform_rpc_request,
    decode_platform_rpc_response, decode_platform_rpc_response_versioned, decode_rpc_request,
    decode_rpc_response, decode_rpc_response_versioned, decode_table_schema,
    decode_transact_action, encode_attribute_value, encode_ensure_platform_tables_reply,
    encode_ensure_platform_tables_request, encode_item_into, encode_item_into_with_limit,
    encode_partition_directory, encode_partition_range, encode_platform_rpc_request,
    encode_platform_rpc_request_versioned, encode_platform_rpc_response,
    encode_platform_rpc_response_versioned, encode_rpc_request, encode_rpc_request_versioned,
    encode_rpc_response, encode_rpc_response_versioned, encode_table_schema,
    encode_transact_action_into, encoded_cdc_record_wire_bytes, hash_transact_write_req,
};
pub use conflict::{
    ConditionCheck, PARTITION_OUT_OF_SPLIT_RANGE, TABLE_ID_CONFLICT, TableConflict,
    TableConflictReason, branch_not_active, directory_epoch_mismatch_message,
    is_partition_moved_error, is_table_id_conflict, partition_out_of_split_range,
    split_fence_token_mismatch_error, table_id_conflict, table_id_exists_message,
    table_name_exists_message,
};
pub use dto::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys,
    BatchWriteOp, BatchWriteReq, BatchWriteResp, BatchWriteTableOps, CdcEventKind,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, MAX_BATCH_GET_ITEMS,
    MAX_BATCH_WRITE_ITEMS, MAX_CDC_POLL_LIMIT, MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS,
    MAX_VECTOR_NPROBE, MAX_VECTOR_OVERSAMPLE, MAX_VECTOR_TOP_K, PollCdcReq, PollCdcResp,
    PrepareTransactReq, PrepareTransactResp, TableBranchContext, TableMetricsSnapshot,
    TableStreamRecord, TransactId, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    VectorQueryReq, VectorQueryResp, VectorSearchHit,
};
pub use dto_gsi::{ApplyGsiBatchReq, GsiMutation, MAX_GSI_MUTATIONS_PER_BATCH};
pub use dto_hybrid::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MAX_HYBRID_EF_SEARCH, MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_PREDICATE_DEPTH, MAX_PAYLOAD_STR_BYTES,
    MAX_RRF_K, MAX_TEXT_QUERY_BYTES, MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate,
    PayloadValue, QueryPlanInfo, ScoredTableItem,
};
pub use expr::{
    ConditionExpr, DeleteItemReq, DeleteItemResp, FilterExpr, GetItemReq, GetItemResp,
    KeyCondition, MAX_EXPR_ATTR_NAMES, MAX_EXPR_ATTR_VALUES, MAX_EXPR_BYTES, MAX_EXPR_DEPTH,
    MAX_QUERY_LIMIT, MAX_SCAN_SEGMENTS, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues,
    ScanReq, ScanResp, UpdateExpr, UpdateItemReq, UpdateItemResp,
};
pub use id_authority::{
    EmbeddedTableIdCatalog, LocalTableIds, TableIdAuthorityPort, UnreachableTableIdAuthority,
};
pub use id_catalog::{
    MAX_PLATFORM_TABLE_IDS, PlatformTableIdRecord, PlatformTableIdRecordV1, TableIdCatalog,
    TableIdReservation, USER_TABLE_ID_BASE,
};
pub use item::{
    AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN,
    MAX_ITEM_ATTR_NAME_BYTES, MAX_ITEM_BYTES, MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS,
    MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, MAX_PARTITION_KEY_BYTES, MAX_PLATFORM_ITEM_BYTES,
    MAX_SORT_KEY_BYTES, MAX_SPARSE_TERMS, TableKey, cmp_number_str, encode_canonical_number,
    validate_item, validate_item_with_limit, validated_item_bytes,
};
pub use key_cond::extract_key_condition_pk_value_token;
pub use order_key::{encode_escaped_bytes, ordered_f64, ordered_i64};
pub use partition::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, ReplicaGroupId, SplitPurgePage,
    SplitPurgeReq, SplitSealReq, gsi_partition_index,
};
pub use platform_client::PlatformTableClient;
pub use ports::{
    PartitionDirectoryPort, PlatformTableEnsurePort, StreamConsumerPort, TableDdlPort, TablePort,
    TableScanPort, TableSchemaAuthority, VectorSearchPort,
};
pub use schema::{
    AttributeType, DistanceMetric, EnsurePlatformTableSpec, EnsurePlatformTablesReply,
    EnsurePlatformTablesRequest, EnsuredPlatformTable, GlobalSecondaryIndex, KeyAttribute,
    KeySchema, LocalSecondaryIndex, MAX_BOUNDARY_BYTES, MAX_ENSURE_PLATFORM_TABLES,
    MAX_GENERATION_FINGERPRINT_BYTES, MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE,
    MAX_MULTI_VECTOR_DIMENSION, MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE, MAX_PAYLOAD_IDX,
    MAX_PROJECTION_ATTRS, MAX_SCHEMA_ATTR_NAME_BYTES, MAX_SPARSE_IDX, MAX_STREAM_GENERATIONS,
    MAX_TABLE_NAME_BYTES, MAX_VECTOR_DIMENSION, MAX_VECTOR_IDX, MAX_VECTOR_NLIST,
    MultiVectorIndexSpec, PLATFORM_TABLE_PREFIX, PayloadFieldType, PayloadIndexSpec,
    PlatformService, Projection, ProvisionedThroughput, QuantizationKind, SparseIndexSpec,
    SparseMetric, SparseTokenizerMode, StreamGeneration, StreamSpecification, StreamViewType,
    TABLE_GENERATION_MAGIC, TableGeneration, TableId, TableName, TableOwnership, TableSchema,
    TableSchemaUpdate, TableSpec, TtlSpec, VectorCompression, VectorIndexSpec,
    allocate_table_incarnation, format_stream_label, is_platform_table_name, platform_table_arn,
    validate_platform_table_name, validate_table_selector, validate_table_selector_str,
};
pub use telemetry::TableTelemetrySummary;
pub use tkv1::{
    OwnedTableKvOp, TKV1_OP_DELETE, TKV1_OP_PUT, TableKvOp, Tkv1Limits, decode_tkv1_ops,
    decode_tkv1_owned, decode_tkv1_with, encode_tkv1_ops, encode_tkv1_owned, is_auto_rag_kv_key,
};
