//! `BatchGetItem` and `BatchWriteItem` mappers for DynamoDB JSON 1.0.

use super::{as_obj, opt_str};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_item, decode_key, encode_item, encode_key, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::batch_read;
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, PartitionId,
    TableId, TableKey, TablePort, TableSchema,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) struct ReadRoutes<'a>(pub(crate) &'a dyn PartitionExecutor);

impl batch_read::BatchRoute for ReadRoutes<'_> {
    type Target = (TableId, Option<PartitionId>);
    type Failure = DynamoError;
    fn error(error: model::Error) -> DynamoError {
        DynamoErrorMapper::from_model_error(error)
    }
    fn target(&self, table: TableId, key: &TableKey) -> Result<Self::Target, DynamoError> {
        let dir = self.0.directory(table)?;
        let pid = if dir.partitions.len() <= 1 {
            dir.partitions.first().map(|p| p.id)
        } else {
            Some(
                self.0
                    .route_key(table, &key.encode_partition_key().map_err(Self::error)?)?
                    .id,
            )
        };
        Ok((table, pid))
    }
    fn port(&self, (table, pid): Self::Target) -> Result<Arc<dyn TablePort>, DynamoError> {
        match pid {
            Some(id) => self.0.port_for_partition(table, id),
            None => self.0.primary_port(),
        }
    }
    fn refresh(&self, table: TableId) -> Result<(), DynamoError> {
        self.0.refresh_directory(table).map(drop)
    }
}

struct BatchWriteTask {
    table_id: TableId,
    port: Arc<dyn TablePort>,
    ops: Vec<BatchWriteOp>,
}

pub(super) fn handle_batch_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    batch_get_with_limit(body, executor, admission, 16 * 1024 * 1024)
}

fn batch_get_with_limit(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
    limit: usize,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchGetItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchGetItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());

    for (table_name, entry_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let entry = entry_val
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchGet RequestItems entry must be object"))?;
        let keys_arr = entry
            .get("Keys")
            .and_then(Value::as_array)
            .ok_or_else(|| DynamoError::validation("BatchGet entry requires Keys"))?;
        let consistent_read = entry
            .get("ConsistentRead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        admission.admit_read(
            schema.id,
            schema.throughput,
            read_cost_rcu(consistent_read, 4096 * keys_arr.len().max(1)),
        )?;
        let keys = keys_arr
            .iter()
            .map(|k| decode_key(k, &schema.key_schema))
            .collect::<Result<Vec<_>, _>>()?;
        let table_id = schema.id;

        tables.push(BatchGetTableKeys {
            table_id,
            keys,
            consistent_read,
            projection_expr: opt_str(entry, "ProjectionExpression"),
            expr_attr_names: decode_attr_names(entry.get("ExpressionAttributeNames"))?,
        });
    }

    let req = BatchGetReq {
        page_bytes: None,
        tables,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    encode_batch_get(req_items, &req, executor, limit)
}

fn json_size(value: &Value) -> Result<usize, DynamoError> {
    struct Size(usize);
    impl std::io::Write for Size {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Size(0);
    serde_json::to_writer(&mut size, value)
        .map_err(|e| DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string()))?;
    Ok(size.0)
}

// Charge the exact compact JSON spelling of each continuation, including
// escaped table names and all read options. Keys disappear from the front.
fn continuation_sizes(entries: &Map<String, Value>) -> Result<Vec<usize>, DynamoError> {
    let mut sizes = Vec::new();
    let mut suffix = 0;
    for (name, entry) in entries.iter().rev() {
        let mut options = entry.clone();
        let keys = options["Keys"].take();
        options["Keys"] = Value::Array(Vec::new());
        let mut extra =
            json_size(&serde_json::json!({(name):options}))? - 2 + usize::from(suffix > 0);
        for key in keys
            .as_array()
            .ok_or_else(|| DynamoError::validation("invalid BatchGet keys"))?
            .iter()
            .rev()
        {
            sizes.push(suffix);
            suffix += extra + json_size(key)?;
            extra = 1; // comma between adjacent keys
        }
    }
    sizes.push(suffix);
    Ok(sizes)
}

fn encode_batch_get(
    entries: &Map<String, Value>,
    req: &BatchGetReq,
    executor: &dyn PartitionExecutor,
    limit: usize,
) -> Result<Value, DynamoError> {
    let names: Vec<_> = entries.keys().collect();
    let responses: Map<_, _> = names
        .iter()
        .map(|name| ((*name).clone(), Value::Array(Vec::new())))
        .collect();
    let mut result = serde_json::json!({"Responses":responses,"UnprocessedKeys":{}});
    let mut used = json_size(&result)?;
    let mut suffix = continuation_sizes(entries)?;
    let size_error = || DynamoError::validation("BatchGet response exceeds JSON size limit");
    if used + suffix.pop().unwrap_or_default() > limit {
        return Err(size_error());
    }
    let mut accepted = false;
    let mut count = batch_read::visit(
        req,
        contracts::table::MAX_ITEM_BYTES,
        limit,
        &ReadRoutes(executor),
        |table, item| {
            let deferred = suffix.pop().ok_or_else(size_error)?;
            let Some(item) = item else { return Ok(true) };
            let row = Value::Object(encode_item(&item)?);
            let rows = result["Responses"][names[table]]
                .as_array_mut()
                .ok_or_else(size_error)?;
            let cost = json_size(&row)? + usize::from(!rows.is_empty());
            if used + cost + deferred > limit {
                if !accepted {
                    return Err(size_error());
                }
                return Ok(false);
            }
            used += cost;
            rows.push(row);
            accepted = true;
            Ok(true)
        },
    )?
    .processed;
    for ((name, entry), table) in entries.iter().zip(&req.tables) {
        let processed = count.min(table.keys.len());
        count -= processed;
        if processed < table.keys.len() {
            let mut retry = entry.clone();
            retry["Keys"]
                .as_array_mut()
                .ok_or_else(size_error)?
                .drain(..processed);
            result["UnprocessedKeys"][name] = retry;
        }
    }
    Ok(result)
}

struct DecodedBatchWrite {
    req: BatchWriteReq,
    schemas: BTreeMap<TableId, Arc<TableSchema>>,
    id_to_name: BTreeMap<TableId, String>,
}

pub(super) fn handle_batch_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let decoded = decode_batch_write_request(body, executor, admission)?;
    let breakdown = match body.get("ReturnConsumedCapacity") {
        None => None,
        Some(value) => match value.as_str() {
            Some("NONE") => None,
            Some("TOTAL") => Some(false),
            Some("INDEXES") => Some(true),
            _ => return Err(DynamoError::validation("Invalid ReturnConsumedCapacity")),
        },
    };
    let capacity = breakdown.map(|indexes| {
        let units = decoded
            .req
            .tables
            .iter()
            .map(|entry| (entry.table_id, write_units(entry)))
            .collect::<BTreeMap<_, _>>();
        (indexes, units)
    });
    let unprocessed = execute_batch_write(decoded.req, &decoded.schemas, executor)?;
    let mut response =
        encode_unprocessed_writes(&unprocessed, &decoded.id_to_name, &decoded.schemas)?;
    if let Some((indexes, mut units)) = capacity {
        for entry in &unprocessed {
            if let Some(total) = units.get_mut(&entry.table_id) {
                *total -= write_units(entry);
            }
        }
        let mut consumed = Vec::new();
        for (id, cost) in units {
            if cost > 0.0 {
                let mut value = serde_json::json!({
                    "TableName": decoded.id_to_name[&id],
                    "CapacityUnits": cost,
                });
                if indexes {
                    value["Table"] = serde_json::json!({"CapacityUnits": cost});
                }
                consumed.push(value);
            }
        }
        response["ConsumedCapacity"] = Value::Array(consumed);
    }
    Ok(response)
}

// The port reports unapplied operations only. Estimate base-table WCU per
// operation with the gateway cost model, including the minimum for deletes.
fn write_units(entry: &BatchWriteTableOps) -> f64 {
    entry
        .ops
        .iter()
        .map(|op| {
            write_cost_wcu(match op {
                BatchWriteOp::Put(item) => estimate_item_bytes(item),
                BatchWriteOp::Delete(_) => 0,
            })
        })
        .sum()
}

fn decode_batch_write_request(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<DecodedBatchWrite, DynamoError> {
    let obj = as_obj(body, "BatchWriteItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchWriteItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());
    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();

    for (table_name, ops_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let (ops, total_bytes) = decode_batch_write_table_ops(ops_val, &schema)?;
        let table_id = schema.id;
        admission.admit_write(table_id, schema.throughput, write_cost_wcu(total_bytes))?;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchWriteTableOps { table_id, ops });
    }

    let req = BatchWriteReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(DecodedBatchWrite {
        req,
        schemas,
        id_to_name,
    })
}

fn decode_batch_write_table_ops(
    ops_val: &Value,
    schema: &TableSchema,
) -> Result<(Vec<BatchWriteOp>, usize), DynamoError> {
    let ops_arr = ops_val
        .as_array()
        .ok_or_else(|| DynamoError::validation("BatchWrite entry must be an array"))?;
    let mut ops = Vec::with_capacity(ops_arr.len());
    let mut total_bytes = 0usize;

    for raw_op in ops_arr {
        let op_obj = raw_op
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchWrite op must be an object"))?;
        if let Some(put) = op_obj.get("PutRequest").and_then(Value::as_object) {
            let item_val = put
                .get("Item")
                .ok_or_else(|| DynamoError::validation("PutRequest requires Item"))?;
            let item = decode_item(item_val)?;
            let _ = TableKey::from_item(&item, &schema.key_schema)
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            total_bytes = total_bytes.saturating_add(estimate_item_bytes(&item));
            ops.push(BatchWriteOp::Put(item));
        } else if let Some(del) = op_obj.get("DeleteRequest").and_then(Value::as_object) {
            let key_val = del
                .get("Key")
                .ok_or_else(|| DynamoError::validation("DeleteRequest requires Key"))?;
            let key = decode_key(key_val, &schema.key_schema)?;
            total_bytes = total_bytes.saturating_add(1024);
            ops.push(BatchWriteOp::Delete(key));
        } else {
            return Err(DynamoError::validation(
                "BatchWrite op must contain PutRequest or DeleteRequest",
            ));
        }
    }
    Ok((ops, total_bytes))
}

fn execute_batch_write(
    req: BatchWriteReq,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchWriteTableOps>, DynamoError> {
    if req.tables.len() == 1 {
        let tid = req.tables[0].table_id;
        let dir = executor.directory(tid)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(tid, p.id)?,
                None => executor.primary_port()?,
            };
            let resp = port
                .batch_write(&req)
                .map_err(DynamoErrorMapper::from_model_error)?;
            return Ok(resp.unprocessed);
        }
    }

    let tasks = build_batch_write_tasks(req.tables, schemas, executor)?;
    let outcomes = fan_out_pool(tasks, "batch_write worker panicked", |task| {
        let sub_req = BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: task.table_id,
                ops: task.ops,
            }],
        };
        let result = task.port.batch_write(&sub_req);
        Ok((sub_req, result))
    })?;

    // Only these two errors prove zero commits on a single partition.
    // Defer them until we know whether any sibling made progress.
    let mut committed = false;
    let mut validation = None;
    let mut capacity = None;
    let mut unprocessed = Vec::new();
    for (sent, result) in outcomes {
        match result {
            Ok(resp) => {
                let remaining = resp.unprocessed.iter().map(|t| t.ops.len()).sum::<usize>();
                committed |= remaining < sent.tables[0].ops.len();
                unprocessed.extend(resp.unprocessed);
                continue;
            }
            Err(err @ model::Error::InvalidArgument(_)) => validation = Some(err),
            Err(err @ model::Error::ResourceExhausted(_)) => capacity = Some(err),
            Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
        }
        unprocessed.extend(sent.tables);
    }
    if !committed && let Some(err) = validation.or(capacity) {
        return Err(DynamoErrorMapper::from_model_error(err));
    }
    Ok(unprocessed)
}

fn build_batch_write_tasks(
    tables: Vec<BatchWriteTableOps>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchWriteTask>, DynamoError> {
    let mut grouped: BTreeMap<(TableId, PartitionId), Vec<BatchWriteOp>> = BTreeMap::new();
    for table_ops in tables {
        let schema = &schemas[&table_ops.table_id];
        for op in table_ops.ops {
            let pk_bytes = match &op {
                BatchWriteOp::Put(item) => TableKey::from_item(item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
                BatchWriteOp::Delete(key) => key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
            };
            let range = executor.route_key(table_ops.table_id, &pk_bytes)?;
            grouped
                .entry((table_ops.table_id, range.id))
                .or_default()
                .push(op);
        }
    }

    let mut tasks = Vec::with_capacity(grouped.len());
    for ((tid, pid), ops) in grouped {
        let port = executor.port_for_partition(tid, pid)?;
        tasks.push(BatchWriteTask {
            table_id: tid,
            port,
            ops,
        });
    }
    Ok(tasks)
}

fn fan_out_pool<T, R, F>(
    items: Vec<T>,
    panic_msg: &'static str,
    f: F,
) -> Result<Vec<R>, DynamoError>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> Result<R, DynamoError> + Send + Sync + 'static,
{
    let results = model::exec::global_fanout_pool()
        .map(items, f)
        .map_err(|_| DynamoError::new(DynamoErrorCode::InternalServerError, panic_msg))?;
    results.into_iter().collect()
}

fn encode_unprocessed_writes(
    unprocessed: &[BatchWriteTableOps],
    id_to_name: &BTreeMap<TableId, String>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
) -> Result<Value, DynamoError> {
    let mut map = Map::new();
    for entry in unprocessed {
        if entry.ops.is_empty() {
            continue;
        }
        let (Some(name), Some(schema)) = (
            id_to_name.get(&entry.table_id),
            schemas.get(&entry.table_id),
        ) else {
            continue;
        };
        let encoded_ops = entry
            .ops
            .iter()
            .map(|op| {
                Ok(match op {
                    BatchWriteOp::Put(item) => serde_json::json!({
                        "PutRequest": { "Item": Value::Object(encode_item(item)?) }
                    }),
                    BatchWriteOp::Delete(key) => serde_json::json!({
                        "DeleteRequest": { "Key": Value::Object(encode_key(key, &schema.key_schema)) }
                    }),
                })
            })
            .collect::<Result<Vec<_>, DynamoError>>()?;
        match map.get_mut(name) {
            Some(Value::Array(existing)) => existing.extend(encoded_ops),
            _ => {
                map.insert(name.clone(), Value::Array(encoded_ops));
            }
        }
    }
    Ok(serde_json::json!({ "UnprocessedItems": Value::Object(map) }))
}

#[cfg(test)]
mod batch_get_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        ConcurrencyProbe, MapCluster, TestTablePort, encode_pk, impl_table_port, make_range,
        make_schema, split_dir, test_adm,
    };
    use contracts::table::{
        AttributeValue, BatchGetResp, BatchGetTableItems, BatchWriteResp, GetItemReq, GetItemResp,
        Item, KeyScalar, PartitionDirectorySnapshot,
    };
    use model::{Error as ModelError, Result as ModelResult};
    use parking_lot::Mutex;
    use serde_json::json;
    use std::{
        collections::BTreeSet,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[derive(Default)]
    struct MockBatch {
        rows: Mutex<BTreeMap<String, Item>>,
        unp_get: Mutex<BTreeSet<String>>,
        unp_write: Mutex<BTreeSet<String>>,
        fail_moved: AtomicBool,
        get_calls: AtomicUsize,
        bg_calls: AtomicUsize,
        probe: Option<Arc<ConcurrencyProbe>>,
    }
    impl MockBatch {
        fn with_probe(probe: Option<Arc<ConcurrencyProbe>>) -> Self {
            Self {
                probe,
                ..Default::default()
            }
        }
        fn put(&self, pk: &str) {
            self.rows.lock().insert(
                pk.into(),
                BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]),
            );
        }
    }
    impl TestTablePort for MockBatch {
        fn get_item(&self, _: &GetItemReq) -> ModelResult<GetItemResp> {
            self.get_calls.fetch_add(1, Ordering::Relaxed);
            Err(ModelError::InvalidArgument("no get_item fallback".into()))
        }
        fn batch_get(&self, req: &BatchGetReq) -> ModelResult<BatchGetResp> {
            self.bg_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(p) = &self.probe {
                p.enter_and_wait();
            }
            if self.fail_moved.swap(false, Ordering::AcqRel) {
                return Err(ModelError::Conflict(
                    contracts::table::PARTITION_OUT_OF_SPLIT_RANGE.into(),
                ));
            }
            let (rows, unp) = (self.rows.lock(), self.unp_get.lock());
            let tables = req
                .tables
                .iter()
                .map(|e| {
                    let (mut items, mut unprocessed_keys) = (vec![], vec![]);
                    for k in &e.keys {
                        if let KeyScalar::String(pk) = &k.pk {
                            if unp.contains(pk) {
                                unprocessed_keys.push(k.clone());
                            } else if let Some(it) = rows.get(pk) {
                                items.push(it.clone());
                            }
                        }
                    }
                    BatchGetTableItems {
                        table_id: e.table_id,
                        items,
                        unprocessed_keys,
                    }
                })
                .collect();
            Ok(BatchGetResp { tables })
        }
        fn batch_write(&self, req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
            if let Some(p) = &self.probe {
                p.enter_and_wait();
            }
            let (mut rows, unp) = (self.rows.lock(), self.unp_write.lock());
            let mut unprocessed = vec![];
            for e in &req.tables {
                let mut uops = vec![];
                for op in &e.ops {
                    let pk = match op {
                        BatchWriteOp::Put(it) => match it.get("pk") {
                            Some(AttributeValue::S(s)) => s.clone(),
                            _ => String::new(),
                        },
                        BatchWriteOp::Delete(k) => match &k.pk {
                            KeyScalar::String(s) => s.clone(),
                            _ => String::new(),
                        },
                    };
                    if unp.contains(&pk) {
                        uops.push(op.clone());
                    } else if let BatchWriteOp::Put(it) = op {
                        rows.insert(pk, it.clone());
                    } else {
                        rows.remove(&pk);
                    }
                }
                if !uops.is_empty() {
                    unprocessed.push(BatchWriteTableOps {
                        table_id: e.table_id,
                        ops: uops,
                    });
                }
            }
            Ok(BatchWriteResp { unprocessed })
        }
    }
    impl_table_port!(MockBatch);

    fn bcluster(probe: Option<Arc<ConcurrencyProbe>>) -> Arc<MapCluster<MockBatch>> {
        let s = make_schema(42, "batch_tbl", false, 0, 0);
        let d = split_dir(s.id, 1, &["m"]);
        MapCluster::with_ports(
            Some(s),
            Some(d),
            BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockBatch::with_probe(probe.clone())),
                ),
                (PartitionId(2), Arc::new(MockBatch::with_probe(probe))),
            ]),
        )
    }
    fn pk_set(v: &Value) -> BTreeSet<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x["pk"]["S"].as_str().unwrap().into())
            .collect()
    }

    #[test]
    fn multi_partition_batch_get_write_parallel_unprocessed_and_split_retry() {
        let adm = test_adm();
        // 1. Parallel BatchGet + unprocessed aggregation + no get_item fallback.
        let p = Arc::new(ConcurrencyProbe::new(2));
        let ex = bcluster(Some(Arc::clone(&p)));
        ex.port(PartitionId(1)).put("alpha");
        ex.port(PartitionId(2)).put("zeta");
        ex.port(PartitionId(1)).unp_get.lock().insert("beta".into());
        ex.port(PartitionId(2))
            .unp_get
            .lock()
            .insert("omega".into());
        let r = handle_batch_get(&json!({"RequestItems":{"batch_tbl":{"Keys":[{"pk":{"S":"alpha"}},{"pk":{"S":"beta"}},{"pk":{"S":"zeta"}},{"pk":{"S":"omega"}}]}}}), ex.as_ref(), &adm).unwrap();
        assert_eq!(p.peak(), 2);
        for pid in [PartitionId(1), PartitionId(2)] {
            let port = ex.port(pid);
            assert_eq!(
                (
                    port.get_calls.load(Ordering::Relaxed),
                    port.bg_calls.load(Ordering::Relaxed)
                ),
                (0, if pid == PartitionId(1) { 2 } else { 1 })
            );
        }
        assert_eq!(
            pk_set(&r["Responses"]["batch_tbl"]),
            BTreeSet::from(["alpha".into()])
        );
        assert_eq!(
            pk_set(&r["UnprocessedKeys"]["batch_tbl"]["Keys"]),
            BTreeSet::from(["beta".into(), "zeta".into(), "omega".into()])
        );

        // 2. Parallel BatchWrite + unprocessed aggregation.
        let wp = Arc::new(ConcurrencyProbe::new(2));
        let wex = bcluster(Some(Arc::clone(&wp)));
        wex.port(PartitionId(1))
            .unp_write
            .lock()
            .insert("beta".into());
        wex.port(PartitionId(2))
            .unp_write
            .lock()
            .insert("omega".into());
        let wr = handle_batch_write(&json!({"RequestItems":{"batch_tbl":[{"PutRequest":{"Item":{"pk":{"S":"alpha"}}}},{"PutRequest":{"Item":{"pk":{"S":"beta"}}}},{"PutRequest":{"Item":{"pk":{"S":"zeta"}}}},{"DeleteRequest":{"Key":{"pk":{"S":"omega"}}}}]}}), wex.as_ref(), &adm).unwrap();
        assert_eq!(
            (
                wp.peak(),
                wr["UnprocessedItems"]["batch_tbl"]
                    .as_array()
                    .unwrap()
                    .len()
            ),
            (2, 2)
        );
        assert!(
            wex.port(PartitionId(1)).rows.lock().contains_key("alpha")
                && wex.port(PartitionId(2)).rows.lock().contains_key("zeta")
        );

        // 3. BatchGet retries on partition moved after directory refresh.
        let rex = bcluster(None);
        let p3 = Arc::new(MockBatch::default());
        p3.put("alpha");
        rex.ports
            .lock()
            .unwrap()
            .insert(PartitionId(3), Arc::clone(&p3));
        rex.port(PartitionId(2)).put("zeta");
        rex.port(PartitionId(1))
            .fail_moved
            .store(true, Ordering::Release);
        let sp = encode_pk("m");
        *rex.refreshed_dir.lock().unwrap() = Some(Arc::new(PartitionDirectorySnapshot {
            table_id: TableId(42),
            epoch: 2,
            partitions: vec![
                make_range(3, TableId(42), vec![], Some(sp.clone()), 2),
                make_range(2, TableId(42), sp, None, 2),
            ],
        }));
        let rr = handle_batch_get(&json!({"RequestItems":{"batch_tbl":{"Keys":[{"pk":{"S":"alpha"}},{"pk":{"S":"zeta"}}]}}}), rex.as_ref(), &adm).unwrap();
        assert_eq!(
            (
                pk_set(&rr["Responses"]["batch_tbl"]),
                p3.bg_calls.load(Ordering::Relaxed)
            ),
            (BTreeSet::from(["alpha".into(), "zeta".into()]), 1)
        );
    }

    struct ScriptedBatchPort {
        responses: parking_lot::Mutex<std::collections::VecDeque<ModelResult<BatchWriteResp>>>,
    }

    impl ScriptedBatchPort {
        fn new(responses: Vec<ModelResult<BatchWriteResp>>) -> Self {
            Self {
                responses: parking_lot::Mutex::new(responses.into()),
            }
        }
    }

    impl TestTablePort for ScriptedBatchPort {
        fn batch_write(&self, _req: &BatchWriteReq) -> ModelResult<BatchWriteResp> {
            self.responses
                .lock()
                .pop_front()
                .expect("scripted batch_write response")
        }
    }
    impl_table_port!(ScriptedBatchPort);

    fn put_op(pk: &str) -> BatchWriteOp {
        BatchWriteOp::Put(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )]))
    }

    #[test]
    fn batch_write_wire_mapping_preserves_unprocessed_and_retry_convergence() {
        let adm = test_adm();
        let schema = make_schema(42, "batch_tbl", false, 0, 0);
        let dir = PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions: vec![make_range(1, schema.id, vec![], None, 1)],
        };
        let port = Arc::new(ScriptedBatchPort::new(vec![
            // (a) Oversized row-00 rejected + neighbor row-01 committed + suffix [row-02, row-03]
            Ok(BatchWriteResp {
                unprocessed: vec![BatchWriteTableOps {
                    table_id: schema.id,
                    ops: vec![put_op("row-00"), put_op("row-02"), put_op("row-03")],
                }],
            }),
            // (d) Retry 1: neighbors commit, only oversized row-00 remains unprocessed
            Ok(BatchWriteResp {
                unprocessed: vec![BatchWriteTableOps {
                    table_id: schema.id,
                    ops: vec![put_op("row-00")],
                }],
            }),
            // (d) Retry 2: oversized singleton alone -> ValidationException naming row-00
            Err(ModelError::InvalidArgument(
                "item too large for a history-bearing write on this table: item TableKey { pk: String(\"row-00\"), sk: None } in table TableId(42)".into(),
            )),
            // (b) Capacity rejection after a committed chunk -> 200 with exact suffix
            Ok(BatchWriteResp {
                unprocessed: vec![BatchWriteTableOps {
                    table_id: schema.id,
                    ops: vec![put_op("row-02"), put_op("row-03")],
                }],
            }),
            // (c) Capacity rejection before any commit -> ProvisionedThroughputExceededException
            Err(ModelError::segment_reserve_exhausted()),
        ]));
        let ex = MapCluster::with_ports(
            Some(schema),
            Some(dir),
            BTreeMap::from([(PartitionId(1), port)]),
        );

        let full_req = json!({
            "RequestItems": {
                "batch_tbl": [
                    {"PutRequest": {"Item": {"pk": {"S": "row-00"}}}},
                    {"PutRequest": {"Item": {"pk": {"S": "row-01"}}}},
                    {"PutRequest": {"Item": {"pk": {"S": "row-02"}}}},
                    {"PutRequest": {"Item": {"pk": {"S": "row-03"}}}}
                ]
            }
        });
        let resp1 = handle_batch_write(&full_req, ex.as_ref(), &adm).unwrap();
        let unp1 = resp1["UnprocessedItems"]["batch_tbl"].as_array().unwrap();
        let unp1_pks: Vec<_> = unp1
            .iter()
            .map(|entry| entry["PutRequest"]["Item"]["pk"]["S"].as_str().unwrap())
            .collect();
        assert_eq!(unp1_pks, vec!["row-00", "row-02", "row-03"]);

        let retry1 = json!({ "RequestItems": resp1["UnprocessedItems"] });
        let resp2 = handle_batch_write(&retry1, ex.as_ref(), &adm).unwrap();
        let unp2 = resp2["UnprocessedItems"]["batch_tbl"].as_array().unwrap();
        let unp2_pks: Vec<_> = unp2
            .iter()
            .map(|entry| entry["PutRequest"]["Item"]["pk"]["S"].as_str().unwrap())
            .collect();
        assert_eq!(unp2_pks, vec!["row-00"]);

        let retry2 = json!({ "RequestItems": resp2["UnprocessedItems"] });
        let err_val = handle_batch_write(&retry2, ex.as_ref(), &adm).unwrap_err();
        assert_eq!(err_val.code, DynamoErrorCode::ValidationException);
        assert!(err_val.message.contains("row-00"), "{}", err_val.message);

        let cap_after_commit = handle_batch_write(&full_req, ex.as_ref(), &adm).unwrap();
        let cap_pks: Vec<_> = cap_after_commit["UnprocessedItems"]["batch_tbl"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["PutRequest"]["Item"]["pk"]["S"].as_str().unwrap())
            .collect();
        assert_eq!(cap_pks, vec!["row-02", "row-03"]);

        let cap_before_commit = handle_batch_write(&full_req, ex.as_ref(), &adm).unwrap_err();
        assert_eq!(
            cap_before_commit.code,
            DynamoErrorCode::ProvisionedThroughputExceededException
        );
    }

    fn scripted_split(
        left: Vec<ModelResult<BatchWriteResp>>,
        right: Vec<ModelResult<BatchWriteResp>>,
    ) -> Arc<MapCluster<ScriptedBatchPort>> {
        let schema = make_schema(42, "batch_tbl", false, 0, 0);
        let dir = split_dir(schema.id, 1, &["m"]);
        MapCluster::with_ports(
            Some(schema),
            Some(dir),
            BTreeMap::from([
                (PartitionId(1), Arc::new(ScriptedBatchPort::new(left))),
                (PartitionId(2), Arc::new(ScriptedBatchPort::new(right))),
            ]),
        )
    }

    fn remaining(keys: &[&str]) -> BatchWriteResp {
        let mut unprocessed = vec![];
        if !keys.is_empty() {
            unprocessed.push(BatchWriteTableOps {
                table_id: TableId(42),
                ops: keys.iter().map(|key| put_op(key)).collect(),
            });
        }
        BatchWriteResp { unprocessed }
    }

    fn put(key: &str) -> Value {
        json!({"PutRequest":{"Item":{"pk":{"S":key}}}})
    }

    #[test]
    fn split_rejection_preserves_suffix_and_converges_on_retry() {
        let adm = test_adm();
        let oversized = || Err(ModelError::InvalidArgument("oversized z".into()));
        let ex = scripted_split(
            vec![Ok(remaining(&["b"])), Ok(remaining(&[]))],
            vec![oversized(), oversized(), oversized()],
        );
        let req = json!({"RequestItems":{"batch_tbl":[put("a"),put("b"),put("z")]},"ReturnConsumedCapacity":"TOTAL"});
        let first = handle_batch_write(&req, ex.as_ref(), &adm).unwrap();
        assert_eq!(
            first,
            json!({"UnprocessedItems":{"batch_tbl":[put("b"),put("z")]},
            "ConsumedCapacity":[{"TableName":"batch_tbl","CapacityUnits":1.0}]})
        );
        let retry = |r: &Value| {
            handle_batch_write(
                &json!({"RequestItems":r["UnprocessedItems"]}),
                ex.as_ref(),
                &adm,
            )
        };
        let second = retry(&first).unwrap();
        assert_eq!(second, json!({"UnprocessedItems":{"batch_tbl":[put("z")]}}));
        assert_eq!(
            retry(&second).unwrap_err().code,
            DynamoErrorCode::ValidationException
        );
    }

    #[test]
    fn split_capacity_returns_whole_rejected_partition_only_after_progress() {
        let adm = test_adm();
        let busy = || Err(ModelError::segment_reserve_exhausted());
        let ex = scripted_split(
            vec![busy(), busy(), busy()],
            vec![
                Ok(remaining(&[])),
                busy(),
                Err(ModelError::InvalidArgument("page".into())),
            ],
        );
        let rejected = json!({"DeleteRequest":{"Key":{"pk":{"S":"b"}}}});
        let req = json!({"RequestItems":{"batch_tbl":[put("a"),rejected,put("z")]}, "ReturnConsumedCapacity":"INDEXES"});
        let run = || handle_batch_write(&req, ex.as_ref(), &adm);
        assert_eq!(
            run().unwrap(),
            json!({"UnprocessedItems":{"batch_tbl":[put("a"),rejected]},
            "ConsumedCapacity":[{"TableName":"batch_tbl","CapacityUnits":1.0,"Table":{"CapacityUnits":1.0}}]})
        );
        assert_eq!(
            run().unwrap_err().code,
            DynamoErrorCode::ProvisionedThroughputExceededException
        );
        assert_eq!(
            run().unwrap_err().code,
            DynamoErrorCode::ValidationException
        );
    }

    #[test]
    fn untouched_is_not_progress_and_ambiguity_always_fails() {
        let adm = test_adm();
        let unknown = || Err(ModelError::OutcomeUnknown("lost reply".into()));
        let busy = || Err(ModelError::ResourceExhausted("busy".into()));
        let ex = scripted_split(
            vec![
                Ok(remaining(&["a"])),
                Ok(remaining(&["a"])),
                Ok(remaining(&[])),
                busy(),
            ],
            vec![Ok(remaining(&["z"])), busy(), unknown(), unknown()],
        );
        let items = json!({"batch_tbl":[put("a"),put("z")]});
        let req = json!({"RequestItems":items,"ReturnConsumedCapacity":"TOTAL"});
        let run = || handle_batch_write(&req, ex.as_ref(), &adm);
        assert_eq!(
            run().unwrap(),
            json!({"UnprocessedItems":items,"ConsumedCapacity":[]})
        );
        assert_eq!(
            run().unwrap_err().code,
            DynamoErrorCode::ProvisionedThroughputExceededException
        );
        for _ in 0..2 {
            assert_eq!(
                run().unwrap_err().code,
                DynamoErrorCode::InternalServerError
            );
        }
    }

    #[tokio::test]
    async fn batch_write_request_boundaries() {
        use gateway_kit::http::{BodyByteBudget, BodyCollectError, collect_budgeted_body};
        use std::time::Duration;
        use streaming::http::BodyReadError;
        let limit = crate::config::TableThroughputLimits::default().max_body_bytes;
        assert_eq!(limit, 16 * 1024 * 1024);
        let budget = Arc::new(BodyByteBudget::new(limit + 1));
        let mut ops: Vec<_> = (0..24).map(|i| put(&format!("a{i}"))).collect();
        ops.push(put("z"));
        let mut bytes = serde_json::to_vec(&json!({"RequestItems":{"batch_tbl":ops}})).unwrap();
        bytes.resize(limit, b' ');
        let collect = |body| {
            collect_budgeted_body(
                http_body_util::Full::new(bytes::Bytes::from(body)),
                None,
                limit,
                &budget,
                Duration::from_secs(5),
            )
        };
        let body = collect(bytes).await.unwrap();
        let mut req: Value = serde_json::from_slice(body.as_bytes()).unwrap();
        drop(body);
        let adm = test_adm();
        let ex = scripted_split(
            vec![Ok(remaining(&[]))],
            vec![Err(ModelError::segment_reserve_exhausted())],
        );
        assert_eq!(
            handle_batch_write(&req, ex.as_ref(), &adm).unwrap(),
            json!({"UnprocessedItems":{"batch_tbl":[put("z")]}})
        );
        req["RequestItems"]["batch_tbl"]
            .as_array_mut()
            .unwrap()
            .push(put("extra"));
        assert_eq!(
            handle_batch_write(&req, ex.as_ref(), &adm)
                .unwrap_err()
                .code,
            DynamoErrorCode::ValidationException
        );
        assert!(matches!(
            collect(vec![b' '; limit + 1]).await,
            Err(BodyCollectError::Read(BodyReadError::TooLarge))
        ));
    }
}
