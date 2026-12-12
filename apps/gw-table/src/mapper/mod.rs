//! DynamoDB JSON 1.0 `X-Amz-Target` request mapper and operation dispatcher.

pub(crate) mod batch;
mod item;
mod scan;
mod specs;
mod transact;
mod transact_get;

pub use specs::TABLE_OP_SPECS;

use crate::error::DynamoErrorCode;
use crate::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo::{
        decode_attr_names, decode_attr_values, decode_create_table, encode_item,
        encode_table_description,
    },
    error::{DynamoError, DynamoErrorMapper},
    streams::StreamDispatchContext,
    vector::VectorGatewayBackend,
};
use contracts::table::{
    ConditionExpr, TableBranchContext, TableId, TablePort, TableSchema, is_partition_moved_error,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

/// Control-plane table catalog port (delegating to `ControllerClient` in production).
pub trait TableControlPlane: Send + Sync {
    fn region(&self) -> &str;
    /// Owning IAM namespace for `table_name` (defaults to `"root"`).
    fn stream_namespace(&self, _table_name: &str) -> &str {
        "root"
    }
    fn update_table_schema(
        &self,
        table_name: &str,
        update: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError>;
    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError>;
    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError>;
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError>;
    fn delete_table(&self, table_name: &str) -> Result<DeleteTableReply, DynamoError>;
}

/// Table extraction scope for an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableScope {
    /// Account-wide / non-table-scoped operation (`ListTables`).
    None,
    /// Single table via canonical PascalCase `"TableName"`.
    SingleTableName,
    /// Multi-table batch via `"RequestItems"` object keys.
    RequestItems,
    /// Read transaction via `"TransactItems[].Get.TableName"`.
    TransactGetItems,
    /// Write transaction via `"TransactItems[].<Op>.TableName"`.
    TransactWriteItems,
}

/// Read vs write access classification for a DynamoDB / Vector operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
}

impl AccessMode {
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write)
    }
}

/// Shared execution dependencies bundled for [`TableOpSpec::dispatch`].
pub struct DispatchContext<'a> {
    pub control: &'a dyn TableControlPlane,
    pub executor: &'a dyn PartitionExecutor,
    pub vector_backend: &'a dyn VectorGatewayBackend,
    pub coordinator: &'a TransactCoordinator,
    pub admission: &'a TableAdmissionController,
    pub streams: Option<&'a StreamDispatchContext<'a>>,
}

/// Canonical operation identifier for DynamoDB JSON 1.0 and GamjaVector targets.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOp {
    CreateTable = 0,
    DescribeTable = 1,
    ListTables = 2,
    DeleteTable = 3,
    PutItem = 4,
    GetItem = 5,
    UpdateItem = 6,
    DeleteItem = 7,
    Query = 8,
    Scan = 9,
    BatchGetItem = 10,
    BatchWriteItem = 11,
    TransactGetItems = 12,
    TransactWriteItems = 13,
    QueryVectors = 14,
    CompactVectors = 15,
    HybridSearch = 16,
    MultiVectorSearch = 17,
    UpdateTable = 18,
    ListStreams = 19,
    DescribeStream = 20,
    GetShardIterator = 21,
    GetRecords = 22,
}

impl TargetOp {
    pub const COUNT: usize = 23;
}

/// Function pointer type for operation-specific `dynamodb:LeadingKeys` extractors.
///
/// Returns `Ok(true)` when key extraction observed a schema mismatch (missing PK or scalar kind
/// mismatch) against the supplied schema, signaling `extract_for_table` to attempt a coalesced
/// schema refresh before finalizing authorization.
pub type LeadingKeysExtractor =
    fn(&Map<String, Value>, &str, &TableSchema, &mut BTreeSet<String>) -> model::Result<bool>;

/// Canonical operation metadata, validation, key extraction, and dispatch descriptor (`TableOpSpec`).
#[derive(Clone, Copy)]
pub struct TargetSpec {
    pub op: TargetOp,
    pub targets: &'static [&'static str],
    pub iam_action: &'static str,
    pub access_mode: AccessMode,
    pub table_scope: TableScope,
    pub max_item_bytes: Option<usize>,
    pub validate_items: fn(&Value, usize) -> Result<(), DynamoError>,
    pub leading_keys: LeadingKeysExtractor,
    pub dispatch: fn(&DispatchContext<'_>, &Value) -> Result<Value, DynamoError>,
}

/// Canonical alias for the unified `TableOpSpec` descriptor registry entry.
pub type TableOpSpec = TargetSpec;

impl TargetSpec {
    /// Parse a strict PascalCase `X-Amz-Target` header against [`TABLE_OP_SPECS`].
    pub fn parse(target: &str) -> Result<&'static Self, DynamoError> {
        TABLE_OP_SPECS
            .iter()
            .find(|spec| spec.targets.contains(&target))
            .ok_or_else(|| DynamoError::validation(format!("unsupported X-Amz-Target '{target}'")))
    }

    /// Return the canonical [`TableOpSpec`] for a [`TargetOp`] in O(1).
    pub const fn for_op(op: TargetOp) -> &'static Self {
        &TABLE_OP_SPECS[op as usize]
    }

    /// Whether authorization requires at least one concrete target table name.
    pub const fn is_table_scoped(&self) -> bool {
        !matches!(self.table_scope, TableScope::None)
    }

    /// Single canonical authority for extracting target table names across DynamoDB and Vector ops.
    pub fn tables<'a>(&self, body: &'a Value) -> Result<Vec<&'a str>, DynamoError> {
        match self.table_scope {
            TableScope::None => Ok(Vec::new()),
            TableScope::SingleTableName => Ok(vec![require_table_name(body)?]),
            TableScope::RequestItems => extract_request_items_tables(body),
            TableScope::TransactGetItems => extract_transact_get_tables(body),
            TableScope::TransactWriteItems => extract_transact_write_tables(body),
        }
    }

    /// Enforce operation-level item-size bounds declared in [`TABLE_OP_SPECS`].
    pub fn validate_item_sizes(&self, body: &Value) -> Result<(), DynamoError> {
        if let Some(limit) = self.max_item_bytes {
            (self.validate_items)(body, limit)?;
        }
        Ok(())
    }

    /// Extract `dynamodb:LeadingKeys` partition-key values via the descriptor's extractor.
    pub fn extract_leading_keys(
        &self,
        obj: &Map<String, Value>,
        table_name: &str,
        schema: &TableSchema,
        out: &mut BTreeSet<String>,
    ) -> model::Result<bool> {
        (self.leading_keys)(obj, table_name, schema, out)
    }

    /// Validate item sizes and dispatch the operation through its descriptor handler.
    pub fn execute(&self, ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
        self.validate_item_sizes(body)?;
        (self.dispatch)(ctx, body)
    }
}

/// Pre-parsed target metadata for SigV4 & IAM authorization prior to execution.
#[derive(Clone, Debug)]
pub struct TargetAuthMeta<'a> {
    pub op: TargetOp,
    pub iam_action: &'static str,
    pub access_mode: AccessMode,
    pub table_names: Vec<&'a str>,
    pub table_scoped: bool,
}

/// Extract IAM action, referenced table names, and read/write classification from `X-Amz-Target` + JSON.
pub fn inspect_target_auth<'a>(
    target: &str,
    body: &'a Value,
) -> Result<TargetAuthMeta<'a>, DynamoError> {
    let spec = TargetSpec::parse(target)?;
    let table_names = spec.tables(body)?;
    if spec.is_table_scoped() && table_names.is_empty() {
        return Err(DynamoError::validation(
            "table-scoped request requires at least one TableName",
        ));
    }

    Ok(TargetAuthMeta {
        op: spec.op,
        iam_action: spec.iam_action,
        access_mode: spec.access_mode,
        table_names,
        table_scoped: spec.is_table_scoped(),
    })
}

/// Dispatch one parsed DynamoDB JSON 1.0 or GamjaVector operation through [`TABLE_OP_SPECS`].
#[cfg(test)]
pub fn dispatch_target(
    target: &str,
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    coordinator: &TransactCoordinator,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let ctx = DispatchContext {
        control,
        executor,
        vector_backend,
        coordinator,
        admission,
        streams: None,
    };
    dispatch_target_with_context(target, body, &ctx)
}

/// Dispatch one parsed DynamoDB JSON 1.0, DynamoDB Streams, or GamjaVector operation.
pub fn dispatch_target_with_context(
    target: &str,
    body: &Value,
    ctx: &DispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let spec = TargetSpec::parse(target)?;
    spec.execute(ctx, body)
}

pub(super) fn handle_create_table(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let now_ms = model::time::now_ms();
    let (spec, initial_partitions) = decode_create_table(body, now_ms)?;
    let req = CreateTableRequest {
        spec,
        initial_partitions,
    };
    let reply = control.create_table(&req)?;
    Ok(serde_json::json!({
        "TableDescription": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region())
    }))
}

pub(super) fn handle_update_table(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let name = require_table_name(body)?;
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("UpdateTable must be an object"))?;
    if obj
        .keys()
        .any(|key| !matches!(key.as_str(), "TableName" | "StreamSpecification"))
    {
        return Err(DynamoError::validation(
            "only StreamSpecification updates are supported",
        ));
    }
    if contracts::table::is_platform_table_name(name) {
        return Err(DynamoError::access_denied("platform-managed table"));
    }
    let stream = contracts::table::json_codec::decode_stream_specification(
        obj.get("StreamSpecification")
            .ok_or_else(|| DynamoError::validation("UpdateTable requires StreamSpecification"))?,
        model::time::now_ms(),
    )
    .map_err(DynamoErrorMapper::from_model_error)?;
    let reply = control.update_table_schema(
        name,
        &contracts::table::TableSchemaUpdate::SetStreamSpecification(stream),
    )?;
    Ok(
        serde_json::json!({ "TableDescription": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region()) }),
    )
}

pub(super) fn handle_describe_table(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let name = require_table_name(body)?;
    if contracts::table::is_platform_table_name(name) {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{name}' is forbidden"
        )));
    }
    let reply = control.describe_table(name)?;
    if reply.schema.is_platform_managed() {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{name}' is forbidden"
        )));
    }
    Ok(serde_json::json!({
        "Table": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region())
    }))
}

pub(super) fn handle_list_tables(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("ListTables body must be an object"))?;
    let req = ListTablesRequest {
        exclusive_start_table_name: obj
            .get("ExclusiveStartTableName")
            .and_then(Value::as_str)
            .map(str::to_owned),
        limit: obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize,
        scope: transport::ListTablesScope::UserOnly,
    };
    let reply = control.list_tables(&req)?;
    let names: Vec<Value> = reply
        .tables
        .into_iter()
        .filter(|s| !s.is_platform_managed())
        .map(|s| Value::String(s.name))
        .collect();
    let mut out = serde_json::json!({ "TableNames": names });
    if let Some(last) = reply.last_evaluated_table_name {
        out["LastEvaluatedTableName"] = Value::String(last);
    }
    Ok(out)
}

pub(super) fn handle_delete_table(
    body: &Value,
    control: &dyn TableControlPlane,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let name = require_table_name(body)?;
    if contracts::table::is_platform_table_name(name) {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{name}' is forbidden"
        )));
    }
    let reply = control.delete_table(name)?;
    admission.invalidate(reply.table_id);
    Ok(serde_json::json!({
        "TableDescription": {
            "TableName": reply.table_name,
            "TableId": reply.table_id.get(),
            "TableStatus": if reply.deleted { "DELETING" } else { "ACTIVE" },
        }
    }))
}

pub(crate) fn map_table_error(
    executor: &dyn PartitionExecutor,
    table_id: TableId,
    err: model::Error,
) -> DynamoError {
    if transport::PooledTableClient::is_schema_stale_error(&err) {
        executor.invalidate_table(table_id);
    }
    DynamoErrorMapper::from_model_error(err)
}

pub(crate) fn resolve_schema_and_extract<T>(
    executor: &dyn PartitionExecutor,
    table_name: &str,
    branch_ctx: Option<&TableBranchContext>,
    extract: impl Fn(&TableSchema) -> Result<T, DynamoError>,
) -> Result<(Arc<TableSchema>, T), DynamoError> {
    if let Some(ctx) = branch_ctx {
        let schema = executor.resolve_branch_schema(table_name, ctx)?;
        let value = extract(&schema)?;
        return Ok((schema, value));
    }
    let schema = executor.resolve_schema(table_name)?;
    match extract(&schema) {
        Ok(val) => Ok((schema, val)),
        Err(err) if err.code == DynamoErrorCode::ValidationException => {
            if let Some(fresh) = executor.try_refresh_schema_on_mismatch(table_name)?
                && fresh.as_ref() != schema.as_ref()
            {
                let val = extract(&fresh)?;
                return Ok((fresh, val));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn exec_for_key<T>(
    executor: &dyn PartitionExecutor,
    table_id: TableId,
    pk_bytes: &[u8],
    op: impl Fn(&dyn TablePort) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let range = executor.route_key(table_id, pk_bytes)?;
    let port = executor.port_for_partition(table_id, range.id)?;
    match op(port.as_ref()) {
        Ok(v) => Ok(v),
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(table_id)?;
            let fresh = executor.route_key(table_id, pk_bytes)?;
            let fresh_port = executor.port_for_partition(table_id, fresh.id)?;
            op(fresh_port.as_ref()).map_err(|e| map_table_error(executor, table_id, e))
        }
        Err(err) => Err(map_table_error(executor, table_id, err)),
    }
}

pub(super) fn parse_opt_condition(
    obj: &Map<String, Value>,
) -> Result<Option<ConditionExpr>, DynamoError> {
    let Some(expr) = obj.get("ConditionExpression").and_then(Value::as_str) else {
        return Ok(None);
    };
    Ok(Some(ConditionExpr {
        expression: expr.to_owned(),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
        expr_attr_values: decode_attr_values(obj.get("ExpressionAttributeValues"))?,
    }))
}

pub(super) fn encode_attributes_resp(
    attrs: Option<&contracts::table::Item>,
) -> Result<Value, DynamoError> {
    let mut out = Map::new();
    if let Some(item) = attrs {
        out.insert("Attributes".into(), Value::Object(encode_item(item)?));
    }
    Ok(Value::Object(out))
}

pub(crate) fn require_table_name(body: &Value) -> Result<&str, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("request body must be a JSON object"))?;
    require_non_empty_table_field(obj, "request requires TableName")
}

fn require_non_empty_table_field<'a>(
    obj: &'a Map<String, Value>,
    msg: &str,
) -> Result<&'a str, DynamoError> {
    obj.get("TableName")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| DynamoError::validation(msg))
}

fn extract_request_items_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    let obj = as_obj(body, "Batch")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("request requires RequestItems"))?;
    if req_items.is_empty() {
        return Err(DynamoError::validation("RequestItems must not be empty"));
    }
    let mut tables = Vec::with_capacity(req_items.len());
    for table in req_items.keys() {
        if table.trim().is_empty() {
            return Err(DynamoError::validation(
                "RequestItems contains empty TableName",
            ));
        }
        tables.push(table.as_str());
    }
    Ok(tables)
}

fn extract_transact_get_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactGetItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactGetItem must contain only the Get operation",
            ));
        }
        let get_obj = entry_obj
            .get("Get")
            .and_then(Value::as_object)
            .ok_or_else(|| DynamoError::validation("TransactGetItem requires a Get object"))?;
        require_non_empty_table_field(get_obj, "TransactGet Get requires TableName")
    })
}

fn extract_transact_write_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactWriteItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactItem must contain exactly one operation",
            ));
        }
        let (_, inner) = entry_obj.iter().next().ok_or_else(|| {
            DynamoError::validation("TransactItem must contain exactly one operation")
        })?;
        let inner_obj = inner
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem operation must be an object"))?;
        require_non_empty_table_field(inner_obj, "TransactItem requires TableName")
    })
}

fn extract_transact_tables<'a>(
    body: &'a Value,
    op: &str,
    extract_entry: impl Fn(&'a Map<String, Value>) -> Result<&'a str, DynamoError>,
) -> Result<Vec<&'a str>, DynamoError> {
    let obj = as_obj(body, op)?;
    let items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation(format!("{op} requires TransactItems")))?;
    if items.is_empty() {
        return Err(DynamoError::validation(format!(
            "{op} requires at least 1 item"
        )));
    }
    let mut tables = Vec::new();
    for entry in items {
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem must be an object"))?;
        let table = extract_entry(entry_obj)?;
        if !tables.contains(&table) {
            tables.push(table);
        }
    }
    Ok(tables)
}

pub(crate) fn as_obj<'a>(body: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    body.as_object()
        .ok_or_else(|| DynamoError::validation(format!("{op} body must be a JSON object")))
}

pub(crate) fn opt_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DynamoErrorCode;
    use serde_json::json;

    #[test]
    fn target_spec_extracts_tables_across_dynamo_and_vector_ops() {
        for target in [
            "DynamoDB_20120810.CreateTable",
            "DynamoDB_20120810.UpdateTable",
            "DynamoDB_20120810.DescribeTable",
            "DynamoDB_20120810.DeleteTable",
            "DynamoDB_20120810.PutItem",
            "DynamoDB_20120810.GetItem",
            "DynamoDB_20120810.UpdateItem",
            "DynamoDB_20120810.DeleteItem",
            "DynamoDB_20120810.Query",
            "DynamoDB_20120810.Scan",
            "GamjaVector_20260101.QueryVectors",
            "GamjaVector_20260101.CompactVectors",
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20250101.HybridSearch",
            "GamjaVector_20260101.MultiVectorSearch",
            "GamjaVector_20250101.MultiVectorSearch",
        ] {
            let spec = TargetSpec::parse(target).unwrap();
            assert!(spec.is_table_scoped(), "{target} must be table-scoped");
            let body = json!({ "TableName": "orders" });
            let tables = spec.tables(&body).unwrap();
            assert_eq!(tables, vec!["orders"], "target {target}");
        }

        let list_spec = TargetSpec::parse("DynamoDB_20120810.ListTables").unwrap();
        assert!(!list_spec.is_table_scoped());
        assert!(list_spec.tables(&json!({})).unwrap().is_empty());

        for batch_target in [
            "DynamoDB_20120810.BatchGetItem",
            "DynamoDB_20120810.BatchWriteItem",
        ] {
            let spec = TargetSpec::parse(batch_target).unwrap();
            let body = json!({
                "RequestItems": {
                    "alpha": { "Keys": [] },
                    "beta": { "Keys": [] }
                }
            });
            let tables = spec.tables(&body).unwrap();
            assert_eq!(tables, vec!["alpha", "beta"]);
        }

        let tget = TargetSpec::parse("DynamoDB_20120810.TransactGetItems").unwrap();
        assert_eq!(
            tget.tables(&json!({
                "TransactItems": [
                    { "Get": { "TableName": "orders", "Key": {} } },
                    { "Get": { "TableName": "users", "Key": {} } },
                    { "Get": { "TableName": "orders", "Key": {} } }
                ]
            }))
            .unwrap(),
            vec!["orders", "users"]
        );

        let twrite = TargetSpec::parse("DynamoDB_20120810.TransactWriteItems").unwrap();
        assert_eq!(
            twrite
                .tables(&json!({
                    "TransactItems": [
                        { "Put": { "TableName": "orders", "Item": {} } },
                        { "Update": { "TableName": "ledger", "Key": {} } },
                        { "ConditionCheck": { "TableName": "orders", "Key": {} } },
                        { "Delete": { "TableName": "audit", "Key": {} } }
                    ]
                }))
                .unwrap(),
            vec!["orders", "ledger", "audit"]
        );
    }

    #[test]
    fn target_spec_rejects_snake_case_table_name_and_empty_table_sets() {
        for target in [
            "DynamoDB_20120810.GetItem",
            "DynamoDB_20120810.PutItem",
            "GamjaVector_20260101.QueryVectors",
            "GamjaVector_20260101.CompactVectors",
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20260101.MultiVectorSearch",
        ] {
            let spec = TargetSpec::parse(target).unwrap();
            for bad in [
                json!({ "table_name": "orders" }),
                json!({ "TableName": "" }),
                json!({ "TableName": "   " }),
                json!({}),
            ] {
                let err = spec.tables(&bad).unwrap_err();
                assert_eq!(
                    err.code,
                    DynamoErrorCode::ValidationException,
                    "expected ValidationException for {target} body={bad}"
                );
            }
        }

        for (target, bad) in [
            (
                "DynamoDB_20120810.BatchGetItem",
                json!({ "RequestItems": {} }),
            ),
            (
                "DynamoDB_20120810.BatchWriteItem",
                json!({ "RequestItems": {} }),
            ),
            (
                "DynamoDB_20120810.BatchGetItem",
                json!({ "RequestItems": { "": { "Keys": [] } } }),
            ),
            (
                "DynamoDB_20120810.TransactGetItems",
                json!({ "TransactItems": [] }),
            ),
            (
                "DynamoDB_20120810.TransactWriteItems",
                json!({ "TransactItems": [] }),
            ),
            (
                "DynamoDB_20120810.TransactGetItems",
                json!({ "TransactItems": [{ "Get": { "table_name": "orders" } }] }),
            ),
            (
                "DynamoDB_20120810.TransactWriteItems",
                json!({ "TransactItems": [{ "Put": { "table_name": "orders" } }] }),
            ),
        ] {
            let err = inspect_target_auth(target, &bad).unwrap_err();
            assert_eq!(
                err.code,
                DynamoErrorCode::ValidationException,
                "expected ValidationException for {target} body={bad}"
            );
        }
    }

    #[test]
    fn table_op_specs_registry_is_exhaustive_consistent_and_rejects_snake_case_targets() {
        use std::collections::HashSet;

        assert_eq!(TABLE_OP_SPECS.len(), TargetOp::COUNT);
        let mut seen_targets = HashSet::new();
        for (idx, spec) in TABLE_OP_SPECS.iter().enumerate() {
            assert_eq!(spec.op as usize, idx);
            assert_eq!(TableOpSpec::for_op(spec.op).op, spec.op);
            assert!(!spec.iam_action.is_empty());
            for &tgt in spec.targets {
                assert!(
                    seen_targets.insert(tgt),
                    "duplicate target string '{tgt}' in TABLE_OP_SPECS"
                );
                let parsed = TableOpSpec::parse(tgt).unwrap();
                assert_eq!(parsed.op, spec.op);
                assert_eq!(parsed.iam_action, spec.iam_action);
                assert_eq!(parsed.access_mode, spec.access_mode);
            }
        }

        // Reject invalid, unknown, and snake_case target names.
        for bad_target in [
            "",
            "DynamoDB_20120810.put_item",
            "DynamoDB_20120810.get_item",
            "DynamoDB_20120810.create_table",
            "DynamoDB_20120810.batch_write_item",
            "GamjaVector_20260101.query_vectors",
            "GamjaVector_20260101.hybrid_search",
            "GamjaVector_20260101.multi_vector_search",
            "put_item",
            "DynamoDB_20120810.UnknownOp",
        ] {
            let err = TableOpSpec::parse(bad_target)
                .err()
                .expect("bad target must fail");
            assert_eq!(
                err.code,
                DynamoErrorCode::ValidationException,
                "expected ValidationException for target '{bad_target}'"
            );
        }

        // Item-size validation is enforced directly from TableOpSpec::validate_item_sizes.
        let put_spec = TableOpSpec::for_op(TargetOp::PutItem);
        assert_eq!(
            put_spec.max_item_bytes,
            Some(contracts::table::MAX_ITEM_BYTES)
        );
        let oversized = "x".repeat(contracts::table::MAX_ITEM_BYTES + 1);
        let err = put_spec
            .validate_item_sizes(&json!({
                "TableName": "orders",
                "Item": { "pk": { "S": "k1" }, "big": { "S": oversized } }
            }))
            .unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::ValidationException);

        let batch_spec = TableOpSpec::for_op(TargetOp::BatchWriteItem);
        assert!(
            batch_spec
                .validate_item_sizes(&json!({
                    "RequestItems": {
                        "orders": [{ "PutRequest": { "Item": { "pk": { "S": "k1" }, "big": { "S": oversized } } } }]
                    }
                }))
                .is_err()
        );

        let tx_spec = TableOpSpec::for_op(TargetOp::TransactWriteItems);
        assert!(
            tx_spec
                .validate_item_sizes(&json!({
                    "TransactItems": [{ "Put": { "TableName": "orders", "Item": { "pk": { "S": "k1" }, "big": { "S": oversized } } } }]
                }))
                .is_err()
        );
    }
}
