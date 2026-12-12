//! `TablePort` storage helpers: size preflight, unprocessed retry, CAS conflict
//! handling, durable generation lookup, and retired-row reclamation.

use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq,
    BatchWriteTableOps, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition,
    MAX_BATCH_GET_ITEMS, MAX_BATCH_WRITE_ITEMS, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS,
    PutItemReq, QueryReq, QueryResp, ReturnValues, TableId, TableKey, TableRpcRequest,
    TransactWriteAction, TransactWriteReq, encode_rpc_request, validate_item,
};
use model::ErrorKind;

use super::schema::{self, ATTR_SK, KeyMeta, Keyspace, META_SK};
use super::{KvEngine, QuerySkFilter};
use crate::resp::RespValue;

/// Maximum bounded retries for optimistic TablePort write conflicts across concurrent sessions.
pub(crate) const MAX_TX_CONFLICT_RETRIES: usize = 8;

/// Maximum bounded retries for `unprocessed` keys/items returned by `TablePort` batch APIs.
const MAX_UNPROCESSED_RETRIES: usize = 8;

/// Error returned by conditional `TablePort` writes, distinguishing CAS conflicts for retry.
pub(crate) enum WriteErr {
    Conflict,
    Fatal(RespValue),
}

/// Generation bound for classifying retired collection sub-rows during cleanup.
#[derive(Debug, Clone, Copy)]
enum RetiredBound {
    /// Key is live at `live_v`: only strictly older generations (`row_v < live_v`) are retired.
    StrictlyBefore(u64),
    /// Key is dead (tombstoned or expired) at `dead_v`: generations `row_v <= dead_v` are retired.
    UpTo(u64),
    /// Metadata root `M` is physically absent: versioned sub-rows are orphaned while `M` stays absent.
    AllVersionedWhileAbsent,
}

impl RetiredBound {
    fn from_state(raw_meta: Option<&KeyMeta>, live_version: Option<u64>) -> Self {
        match (live_version, raw_meta) {
            (Some(live_v), _) => Self::StrictlyBefore(live_v),
            (None, Some(meta)) => Self::UpTo(meta.version),
            (None, None) => Self::AllVersionedWhileAbsent,
        }
    }

    fn is_retired(self, sk: &str) -> bool {
        let Some(row_v) = schema::parse_subrow_version(sk) else {
            return false;
        };
        match self {
            Self::StrictlyBefore(live_v) => row_v < live_v,
            Self::UpTo(dead_v) => row_v <= dead_v,
            Self::AllVersionedWhileAbsent => true,
        }
    }
}

impl KvEngine {
    pub(crate) fn get_item(&self, key: TableKey) -> Result<Option<Item>, RespValue> {
        let req = GetItemReq {
            table_id: self.table_id,
            key,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        self.table
            .get_item(&req)
            .map(|r| r.item)
            .map_err(map_table_err)
    }

    pub(crate) fn put_item_cond(
        &self,
        item: Item,
        condition: Option<ConditionExpr>,
    ) -> Result<(), WriteErr> {
        preflight_item(&item).map_err(WriteErr::Fatal)?;
        let rpc = TableRpcRequest::PutItem(PutItemReq {
            table_id: self.table_id,
            item,
            condition,
            return_values: ReturnValues::None,
        });
        preflight_rpc(&rpc).map_err(WriteErr::Fatal)?;
        let TableRpcRequest::PutItem(req) = &rpc else {
            unreachable!()
        };
        self.table.put_item(req).map(|_| ()).map_err(map_write_err)
    }

    pub(crate) fn get_raw_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let Some(item) = self.get_item(schema::table_key(pk, META_SK))? else {
            return Ok(None);
        };
        schema::parse_meta(item).map(Some)
    }

    pub(crate) fn get_live_meta(&self, pk: &str) -> Result<Option<KeyMeta>, RespValue> {
        let now = self.now_ms();
        Ok(self.get_raw_meta(pk)?.filter(|m| m.is_live(now)))
    }

    /// Determine the next monotonic generation `version` for `pk`.
    ///
    /// When `raw_meta` is present, bumps `raw_meta.version + 1` in O(1).
    /// When `raw_meta` is physically absent (e.g. root reaped while children remained),
    /// scans `pk` for the highest retained sub-row generation so old children can never
    /// be exposed under a reused generation.
    pub(crate) fn next_version_for_pk(
        &self,
        pk: &str,
        raw_meta: Option<&KeyMeta>,
    ) -> Result<u64, RespValue> {
        if let Some(m) = raw_meta {
            return Ok(m.version.saturating_add(1));
        }
        let mut max_ver = 0u64;
        let mut start_key = None;
        loop {
            let resp = self.query_pk(pk, QuerySkFilter::All, MAX_QUERY_LIMIT, start_key)?;
            for item in &resp.items {
                if let Some(AttributeValue::S(sk)) = item.get(ATTR_SK)
                    && sk != META_SK
                    && let Some(ver) = schema::parse_subrow_version(sk)
                {
                    max_ver = max_ver.max(ver);
                }
            }
            match resp.last_evaluated_key {
                Some(lk) => start_key = Some(lk),
                None => break,
            }
        }
        Ok(max_ver.saturating_add(1))
    }

    /// Reclaim up to `max_deletes` retired collection sub-rows for `key`.
    ///
    /// If the key is currently tombstoned/expired and all sub-rows are reclaimed,
    /// conditionally deletes the tombstone metadata row as well so zero orphan rows remain.
    pub fn reclaim_retired_rows(
        &self,
        ks: &Keyspace,
        key: &[u8],
        max_deletes: usize,
    ) -> Result<usize, RespValue> {
        if max_deletes == 0 {
            return Ok(0);
        }
        let pk = schema::data_pk(ks, key)?;
        let raw_meta = self.get_raw_meta(&pk)?;
        let now = self.now_ms();
        let live_version = raw_meta
            .as_ref()
            .filter(|m| m.is_live(now))
            .map(|m| m.version);
        self.reclaim_retired_rows_pk(&pk, raw_meta.as_ref(), live_version, max_deletes)
    }

    pub(crate) fn reclaim_retired_rows_pk(
        &self,
        pk: &str,
        raw_meta: Option<&KeyMeta>,
        live_version: Option<u64>,
        max_deletes: usize,
    ) -> Result<usize, RespValue> {
        if max_deletes == 0 {
            return Ok(0);
        }
        let bound = RetiredBound::from_state(raw_meta, live_version);
        let mut to_delete: Vec<TableKey> = Vec::new();
        let mut start_key = None;
        let mut hit_cap = false;
        let mut has_non_retired = false;

        loop {
            let resp = self.query_pk(pk, QuerySkFilter::All, MAX_QUERY_LIMIT, start_key)?;
            for item in &resp.items {
                let Some(AttributeValue::S(sk)) = item.get(ATTR_SK) else {
                    continue;
                };
                if sk == META_SK {
                    continue;
                }
                if bound.is_retired(sk) {
                    to_delete.push(schema::table_key(pk.to_owned(), sk.clone()));
                    if to_delete.len() >= max_deletes {
                        hit_cap = true;
                        break;
                    }
                } else {
                    has_non_retired = true;
                }
            }
            if hit_cap {
                break;
            }
            match resp.last_evaluated_key {
                Some(lk) => start_key = Some(lk),
                None => break,
            }
        }

        let fence_cond = schema::meta_cas_condition(raw_meta);
        let delete_tombstone =
            !hit_cap && !has_non_retired && live_version.is_none() && raw_meta.is_some();
        let meta_key = schema::table_key(pk.to_owned(), META_SK);

        if to_delete.is_empty() {
            if delete_tombstone {
                let req = DeleteItemReq {
                    table_id: self.table_id,
                    key: meta_key,
                    condition: Some(fence_cond),
                    return_values: ReturnValues::None,
                };
                match self.table.delete_item(&req).map_err(map_write_err) {
                    Ok(_) | Err(WriteErr::Conflict) => {}
                    Err(WriteErr::Fatal(e)) => return Err(e),
                }
            }
            return Ok(0);
        }

        let chunks = plan_fenced_deletes(
            self.table_id,
            meta_key,
            fence_cond,
            to_delete,
            delete_tombstone,
        )?;
        let mut reclaimed = 0usize;
        for req in chunks {
            let chunk_len = req.items.len() - 1;
            match self.table.transact_write(&req).map_err(map_write_err) {
                Ok(_) => reclaimed += chunk_len,
                // Concurrent writer mutated, recreated, or reaped `M`; stop immediately.
                Err(WriteErr::Conflict) => break,
                Err(WriteErr::Fatal(e)) => return Err(e),
            }
        }

        Ok(reclaimed)
    }

    /// Chunked `BatchGetReq` in slices of `MAX_BATCH_GET_ITEMS` (100), explicitly
    /// retrying `unprocessed_keys` and failing closed if any remain unprocessed.
    pub(crate) fn batch_get_chunked(&self, keys: &[TableKey]) -> Result<Vec<Item>, RespValue> {
        let mut all = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _attempt in 0..=MAX_UNPROCESSED_RETRIES {
                let req = BatchGetReq {
                    page_bytes: None,
                    tables: vec![BatchGetTableKeys {
                        table_id: self.table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                    }],
                };
                let resp = self.table.batch_get(&req).map_err(map_table_err)?;
                let mut next_pending = Vec::new();
                for t in resp.tables {
                    all.extend(t.items);
                    next_pending.extend(t.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(RespValue::error(
                    "ERR incomplete batch read: unprocessed keys remain",
                ));
            }
        }
        Ok(all)
    }

    /// Preflight all items against `MAX_ITEM_BYTES` (400 KiB) and pack ops into
    /// frame-bounded `BatchWriteReq` chunks (`<= MAX_BATCH_WRITE_ITEMS` and
    /// `<= MAX_WIRE_FRAME_BYTES`) BEFORE executing chunk 0. Explicitly retries
    /// `unprocessed` ops and fails closed if any remain unprocessed.
    pub(crate) fn batch_write_chunked(&self, ops: Vec<BatchWriteOp>) -> Result<(), RespValue> {
        if ops.is_empty() {
            return Ok(());
        }
        let chunks = plan_batch_write_chunks(self.table_id, ops)?;
        for chunk in chunks {
            let mut pending = chunk;
            for _attempt in 0..=MAX_UNPROCESSED_RETRIES {
                let req = BatchWriteReq {
                    tables: vec![BatchWriteTableOps {
                        table_id: self.table_id,
                        ops: pending,
                    }],
                };
                let resp = self.table.batch_write(&req).map_err(map_table_err)?;
                let mut next_pending = Vec::new();
                for t in resp.unprocessed {
                    next_pending.extend(t.ops);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(RespValue::error(
                    "ERR incomplete batch write: unprocessed items remain",
                ));
            }
        }
        Ok(())
    }

    /// Execute an atomic `TransactWriteReq` with preflight item & frame size validation.
    pub(crate) fn transact_write_cond(
        &self,
        actions: Vec<TransactWriteAction>,
    ) -> Result<(), WriteErr> {
        if actions.is_empty() {
            return Ok(());
        }
        for action in &actions {
            if let TransactWriteAction::Put { item, .. } = action {
                preflight_item(item).map_err(WriteErr::Fatal)?;
            }
        }
        let rpc = TableRpcRequest::TransactWrite(TransactWriteReq {
            client_request_token: None,
            items: actions,
        });
        preflight_rpc(&rpc).map_err(WriteErr::Fatal)?;
        let TableRpcRequest::TransactWrite(req) = &rpc else {
            unreachable!()
        };
        self.table
            .transact_write(req)
            .map(|_| ())
            .map_err(map_write_err)
    }

    /// Execute a bounded `QueryReq` on partition key `pk` in forward order.
    pub(crate) fn query_pk(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
    ) -> Result<QueryResp, RespValue> {
        self.query_pk_dir(pk, sk_filter, limit, exclusive_start_key, true)
    }

    /// Execute a bounded `QueryReq` on partition key `pk` with explicit scan direction.
    pub(crate) fn query_pk_dir(
        &self,
        pk: &str,
        sk_filter: QuerySkFilter<'_>,
        limit: usize,
        exclusive_start_key: Option<TableKey>,
        scan_index_forward: bool,
    ) -> Result<QueryResp, RespValue> {
        let mut expr_attr_values = BTreeMap::new();
        expr_attr_values.insert(":pk".to_owned(), AttributeValue::S(pk.to_owned()));
        let expression = match sk_filter {
            QuerySkFilter::All => "pk = :pk".to_owned(),
            QuerySkFilter::BeginsWith(prefix) => {
                expr_attr_values.insert(":pfx".to_owned(), AttributeValue::S(prefix.to_owned()));
                "pk = :pk AND begins_with(sk, :pfx)".to_owned()
            }
            QuerySkFilter::Between(lo, hi) => {
                expr_attr_values.insert(":lo".to_owned(), AttributeValue::S(lo.to_owned()));
                expr_attr_values.insert(":hi".to_owned(), AttributeValue::S(hi.to_owned()));
                "pk = :pk AND sk BETWEEN :lo AND :hi".to_owned()
            }
        };
        let req = QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward,
            limit,
            exclusive_start_key,
        };
        self.table.query(&req).map_err(map_table_err)
    }
}

pub(crate) fn preflight_item(item: &Item) -> Result<(), RespValue> {
    validate_item(item)
        .map_err(|e| RespValue::error(format!("ERR value exceeds storage limit: {e}")))
}

fn preflight_rpc(req: &TableRpcRequest) -> Result<(), RespValue> {
    encode_rpc_request(req)
        .map(|_| ())
        .map_err(|e| RespValue::error(format!("ERR request exceeds TablePort frame budget: {e}")))
}

pub(crate) fn conflict_err() -> RespValue {
    RespValue::error("ERR concurrent modification conflict; retry command")
}

fn map_table_err(err: model::Error) -> RespValue {
    RespValue::error(format!("ERR backend storage error: {err}"))
}

fn map_write_err(err: model::Error) -> WriteErr {
    if err.kind() == ErrorKind::Conflict {
        WriteErr::Conflict
    } else {
        WriteErr::Fatal(map_table_err(err))
    }
}

fn plan_batch_write_chunks(
    table_id: TableId,
    ops: Vec<BatchWriteOp>,
) -> Result<Vec<Vec<BatchWriteOp>>, RespValue> {
    for op in &ops {
        if let BatchWriteOp::Put(item) = op {
            preflight_item(item)?;
        }
    }
    plan_chunks(ops.into_iter(), MAX_BATCH_WRITE_ITEMS, |ops, _| {
        check_batch(table_id, ops)
    })
}

fn check_batch(
    table_id: TableId,
    ops: Vec<BatchWriteOp>,
) -> (Vec<BatchWriteOp>, Result<(), RespValue>) {
    let rpc = TableRpcRequest::BatchWrite(BatchWriteReq {
        tables: vec![BatchWriteTableOps { table_id, ops }],
    });
    let result = preflight_rpc(&rpc);
    let TableRpcRequest::BatchWrite(mut req) = rpc else {
        unreachable!()
    };
    let table = req.tables.remove(0);
    (table.ops, result)
}

fn plan_fenced_deletes(
    table_id: TableId,
    key: TableKey,
    condition: ConditionExpr,
    keys: Vec<TableKey>,
    delete_tombstone: bool,
) -> Result<Vec<TransactWriteReq>, RespValue> {
    let deletes = keys.into_iter().map(|key| TransactWriteAction::Delete {
        table_id,
        key,
        condition: None,
    });
    let request = |mut items: Vec<TransactWriteAction>, last: bool| {
        let fence = if last && delete_tombstone {
            TransactWriteAction::Delete {
                table_id,
                key: key.clone(),
                condition: Some(condition.clone()),
            }
        } else {
            TransactWriteAction::ConditionCheck {
                table_id,
                key: key.clone(),
                condition: condition.clone(),
            }
        };
        items.insert(0, fence);
        TransactWriteReq {
            client_request_token: None,
            items,
        }
    };
    let chunks = plan_chunks(deletes, MAX_TRANSACT_WRITE_ITEMS - 1, |items, last| {
        let rpc = TableRpcRequest::TransactWrite(request(items, last));
        let result = preflight_rpc(&rpc);
        let TableRpcRequest::TransactWrite(mut req) = rpc else {
            unreachable!()
        };
        req.items.remove(0);
        (req.items, result)
    })?;
    let count = chunks.len();
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(i, items)| request(items, i + 1 == count))
        .collect())
}

/// Move each count-bounded candidate through the codec once. Only rejected
/// candidates need a search for the longest valid prefix. Both size and
/// per-operation validation failures persist when more operations are appended.
fn plan_chunks<T>(
    mut input: impl ExactSizeIterator<Item = T>,
    limit: usize,
    mut check: impl FnMut(Vec<T>, bool) -> (Vec<T>, Result<(), RespValue>),
) -> Result<Vec<Vec<T>>, RespValue> {
    let mut chunks = Vec::new();
    let mut pending = Vec::new();
    loop {
        pending.extend(input.by_ref().take(limit - pending.len()));
        if pending.is_empty() {
            return Ok(chunks);
        }
        let (mut candidate, result) = check(pending, input.len() == 0);
        if result.is_ok() {
            chunks.push(candidate);
            pending = Vec::new();
            continue;
        }
        let mut good = 0;
        let mut bad = candidate.len();
        while good + 1 < bad {
            let mid = (good + bad) / 2;
            let suffix = candidate.split_off(mid);
            let (prefix, result) = check(candidate, false);
            if result.is_ok() {
                good = mid;
            } else {
                bad = mid;
            }
            candidate = prefix;
            candidate.extend(suffix);
        }
        if good == 0 {
            return Err(RespValue::error(
                "ERR write operation exceeds TablePort frame budget",
            ));
        }
        pending = candidate.split_off(good);
        chunks.push(candidate);
    }
}

#[cfg(test)]
mod tests;
