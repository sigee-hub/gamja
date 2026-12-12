//! Deterministic mock `Clock` and faithful in-memory `TablePort` for `crates/kvstore` tests.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use contracts::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchWriteOp,
    BatchWriteReq, BatchWriteResp, BatchWriteTableOps, CommitTransactReq, ConditionExpr,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item, KeyScalar, MAX_BATCH_GET_ITEMS,
    MAX_BATCH_WRITE_ITEMS, MAX_PARTITION_KEY_BYTES, MAX_SORT_KEY_BYTES, MAX_TRANSACT_WRITE_ITEMS,
    PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableKey, TableMetricsSnapshot, TablePort, TableRpcRequest, TransactWriteAction,
    TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, encode_rpc_request,
    validate_item,
};
use kvstore::{KvEngine, PubSubBroker, PubSubScope, RespValue, SessionState};
use model::time::Clock;
use model::{Error, Result};
use parking_lot::{Mutex, RwLock};

#[allow(dead_code)]
pub async fn publish_on_test_worker(
    broker: &PubSubBroker,
    scope: &PubSubScope,
    channel: &[u8],
    payload: &[u8],
) -> std::result::Result<i64, RespValue> {
    let persist = broker.prepare_publish(scope, channel, payload).await?;
    tokio::task::spawn_blocking(persist)
        .await
        .map_err(|err| RespValue::error(format!("test publish worker failed: {err}")))?
}

/// Deterministic test clock with millisecond precision (zero sleeps).
pub struct MockClock {
    now_ms: AtomicU64,
}

impl MockClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::SeqCst);
    }

    #[allow(dead_code)]
    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

type PrepareHook = Box<dyn FnMut(usize, usize) -> Result<()> + Send>;
type WriteHook = Box<dyn FnOnce() + Send>;
type QueryObserver = Box<dyn FnMut(usize, &QueryReq) + Send>;

/// Faithful in-memory `TablePort` enforcing DDB key/item/frame/batch/tx/CAS limits.
#[derive(Default)]
pub struct InMemoryTablePort {
    rows: RwLock<BTreeMap<(String, String), Item>>,
    pub before_batch_get_hook: Mutex<Option<WriteHook>>,
    pub batch_get_calls: AtomicUsize,
    pub batch_write_calls: AtomicUsize,
    pub on_prepare: Mutex<Option<PrepareHook>>,
    pub lose_commit_reply: AtomicBool,
    pub transact_write_calls: AtomicUsize,
    pub query_calls: AtomicUsize,
    pub put_calls: AtomicUsize,
    /// When `> 0`, `batch_get` returns half the keys as `unprocessed_keys` and decrements.
    pub unprocessed_get_remaining: AtomicUsize,
    /// When `> 0`, `batch_write` returns half the ops as `unprocessed` and decrements.
    pub unprocessed_write_remaining: AtomicUsize,
    /// When `true`, `batch_get` always returns all keys as unprocessed.
    pub always_unprocessed_get: AtomicBool,
    /// When `true`, `batch_write` always returns all ops as unprocessed.
    pub always_unprocessed_write: AtomicBool,
    /// When `> 0`, fail the N-th `batch_write` call (1-based) with `Error::Unavailable`.
    pub fail_batch_write_on_call: AtomicUsize,
    /// Optional one-shot hook invoked right before applying a `put_item`/`transact_write`
    /// to deterministically test cross-session interleavings.
    before_write_hook: Mutex<Option<WriteHook>>,
    /// Optional one-shot hook invoked right before executing a `query`
    /// to deterministically pause cleanup after tombstone publication.
    before_query_hook: Mutex<Option<WriteHook>>,
    /// Optional persistent observer invoked on every `query` with the 1-based call count
    /// and request before rows are read (used to inject rows between paginated queries).
    query_observer: Mutex<Option<QueryObserver>>,
}

impl InMemoryTablePort {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn row_count(&self) -> usize {
        self.rows.read().len()
    }

    #[allow(dead_code)]
    pub fn get_raw_row(&self, pk: &str, sk: &str) -> Option<Item> {
        self.rows
            .read()
            .get(&(pk.to_owned(), sk.to_owned()))
            .cloned()
    }

    #[allow(dead_code)]
    pub fn delete_raw_row(&self, pk: &str, sk: &str) -> bool {
        self.rows
            .write()
            .remove(&(pk.to_owned(), sk.to_owned()))
            .is_some()
    }

    #[allow(dead_code)]
    pub fn rows_for_pk(&self, pk: &str) -> Vec<(String, Item)> {
        self.rows
            .read()
            .iter()
            .filter(|((p, _), _)| p == pk)
            .map(|((_, sk), item)| (sk.clone(), item.clone()))
            .collect()
    }

    /// Simulate asynchronous `TtlReaper` deleting any item whose `ttl_secs <= now_secs`.
    #[allow(dead_code)]
    pub fn reap_expired_ttl_secs(&self, now_secs: u64) -> usize {
        let mut guard = self.rows.write();
        let before = guard.len();
        guard.retain(|_, item| match item.get("ttl_secs") {
            Some(AttributeValue::N(s)) => s.parse::<u64>().map_or(true, |ttl| ttl > now_secs),
            _ => true,
        });
        before - guard.len()
    }

    /// Install a one-shot hook invoked right before the next `put_item` or `transact_write`.
    #[allow(dead_code)]
    pub fn set_before_write_hook(&self, hook: WriteHook) {
        *self.before_write_hook.lock() = Some(hook);
    }

    /// Install a one-shot hook invoked right before the next `query`.
    #[allow(dead_code)]
    pub fn set_before_query_hook(&self, hook: WriteHook) {
        *self.before_query_hook.lock() = Some(hook);
    }

    /// Install a persistent observer invoked on every `query` with `(1-based call, &QueryReq)`.
    #[allow(dead_code)]
    pub fn set_query_observer(&self, observer: QueryObserver) {
        *self.query_observer.lock() = Some(observer);
    }

    fn run_before_write_hook(&self) {
        let hook = self.before_write_hook.lock().take();
        if let Some(h) = hook {
            h();
        }
    }

    fn run_before_query_hook(&self) {
        let hook = self.before_query_hook.lock().take();
        if let Some(h) = hook {
            h();
        }
    }

    fn run_query_observer(&self, call: usize, req: &QueryReq) {
        let mut obs = self.query_observer.lock().take();
        if let Some(ref mut f) = obs {
            f(call, req);
            let mut slot = self.query_observer.lock();
            if slot.is_none() {
                *slot = obs;
            }
        }
    }

    fn extract_pk_sk(item: &Item) -> Result<(String, String)> {
        validate_item(item)?;
        let pk = match item.get("pk") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::InvalidArgument("missing string pk".into())),
        };
        let sk = match item.get("sk") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => return Err(Error::InvalidArgument("missing string sk".into())),
        };
        if pk.len() > MAX_PARTITION_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "pk exceeds MAX_PARTITION_KEY_BYTES".into(),
            ));
        }
        if sk.len() > MAX_SORT_KEY_BYTES {
            return Err(Error::InvalidArgument(
                "sk exceeds MAX_SORT_KEY_BYTES".into(),
            ));
        }
        Ok((pk, sk))
    }

    fn key_to_pair(key: &TableKey) -> Result<(String, String)> {
        let KeyScalar::String(pk) = &key.pk else {
            return Err(Error::InvalidArgument("expected string pk".into()));
        };
        let Some(KeyScalar::String(sk)) = &key.sk else {
            return Err(Error::InvalidArgument("expected string sk".into()));
        };
        Ok((pk.clone(), sk.clone()))
    }

    fn check_condition(existing: Option<&Item>, cond: &ConditionExpr) -> Result<()> {
        let expr = cond.expression.trim();
        for clause in expr.split(" AND ") {
            let clause = clause.trim();
            let ok = if let Some(inner) = clause
                .strip_prefix("attribute_not_exists(")
                .and_then(|s| s.strip_suffix(')'))
            {
                let attr = inner.trim();
                existing.and_then(|i| i.get(attr)).is_none()
            } else if let Some(inner) = clause
                .strip_prefix("attribute_exists(")
                .and_then(|s| s.strip_suffix(')'))
            {
                let attr = inner.trim();
                existing.and_then(|i| i.get(attr)).is_some()
            } else if let Some((attr, val_placeholder)) = clause.split_once('=') {
                let attr = attr.trim();
                let val_placeholder = val_placeholder.trim();
                let expected = cond.expr_attr_values.get(val_placeholder);
                match (existing.and_then(|i| i.get(attr)), expected) {
                    (Some(actual), Some(exp)) => actual == exp,
                    _ => false,
                }
            } else {
                return Err(Error::InvalidArgument(
                    format!("unsupported condition expression in mock: {clause}").into(),
                ));
            };
            if !ok {
                return Err(Error::Conflict(
                    format!("condition check failed: {expr}").into(),
                ));
            }
        }
        Ok(())
    }
}

impl TablePort for InMemoryTablePort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.run_before_write_hook();
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        encode_rpc_request(&TableRpcRequest::PutItem(req.clone()))?;
        let key = Self::extract_pk_sk(&req.item)?;
        let mut guard = self.rows.write();
        if let Some(cond) = &req.condition {
            Self::check_condition(guard.get(&key), cond)?;
        }
        guard.insert(key, req.item.clone());
        Ok(PutItemResp { attributes: None })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let key = Self::key_to_pair(&req.key)?;
        let item = self.rows.read().get(&key).cloned();
        Ok(GetItemResp { item })
    }

    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::InvalidArgument(
            "update_item not used in mock".into(),
        ))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let key = Self::key_to_pair(&req.key)?;
        let mut guard = self.rows.write();
        if let Some(cond) = &req.condition {
            Self::check_condition(guard.get(&key), cond)?;
        }
        let removed = guard.remove(&key);
        let attributes = match req.return_values {
            contracts::table::ReturnValues::AllOld => removed,
            _ => None,
        };
        Ok(DeleteItemResp { attributes })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.run_before_query_hook();
        let call = self.query_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.run_query_observer(call, req);
        let Some(AttributeValue::S(target_pk)) = req.key_condition.expr_attr_values.get(":pk")
        else {
            return Err(Error::InvalidArgument("query missing :pk".into()));
        };
        let start_sk = match &req.exclusive_start_key {
            Some(k) => match &k.sk {
                Some(KeyScalar::String(s)) => Some(s.clone()),
                _ => None,
            },
            None => None,
        };

        let guard = self.rows.read();
        let mut matched: Vec<(String, Item)> = Vec::new();
        for ((pk, sk), item) in guard.iter() {
            if pk != target_pk {
                continue;
            }
            if let Some(ref s_sk) = start_sk {
                if req.scan_index_forward {
                    if sk <= s_sk {
                        continue;
                    }
                } else if sk >= s_sk {
                    continue;
                }
            }
            let cond_ok = if req.key_condition.expression.contains("begins_with") {
                match req.key_condition.expr_attr_values.get(":pfx") {
                    Some(AttributeValue::S(pfx)) => sk.starts_with(pfx.as_str()),
                    _ => false,
                }
            } else if req.key_condition.expression.contains("BETWEEN") {
                match (
                    req.key_condition.expr_attr_values.get(":lo"),
                    req.key_condition.expr_attr_values.get(":hi"),
                ) {
                    (Some(AttributeValue::S(lo)), Some(AttributeValue::S(hi))) => {
                        sk >= lo && sk <= hi
                    }
                    _ => false,
                }
            } else if req.key_condition.expression.contains("sk > :after") {
                match req.key_condition.expr_attr_values.get(":after") {
                    Some(AttributeValue::S(after)) => sk > after,
                    _ => false,
                }
            } else {
                true
            };
            if cond_ok {
                matched.push((sk.clone(), item.clone()));
            }
        }
        if !req.scan_index_forward {
            matched.reverse();
        }

        let limit = req.limit.max(1);
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        let last_evaluated_key = if has_more {
            matched.last().map(|(sk, _)| TableKey {
                pk: KeyScalar::String(target_pk.clone()),
                sk: Some(KeyScalar::String(sk.clone())),
            })
        } else {
            None
        };
        let scanned_count = matched.len();
        let items = matched.into_iter().map(|(_, i)| i).collect();
        Ok(QueryResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let hook = self.before_batch_get_hook.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        self.batch_get_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.rows.read();
        let mut tables = Vec::with_capacity(req.tables.len());
        let force_all_unprocessed = self.always_unprocessed_get.load(Ordering::SeqCst);
        let partial_once = self
            .unprocessed_get_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 { Some(v - 1) } else { None }
            })
            .is_ok();

        for t in &req.tables {
            if t.keys.len() > MAX_BATCH_GET_ITEMS {
                return Err(Error::InvalidArgument(
                    "batch_get exceeded MAX_BATCH_GET_ITEMS".into(),
                ));
            }
            if force_all_unprocessed {
                tables.push(BatchGetTableItems {
                    table_id: t.table_id,
                    items: Vec::new(),
                    unprocessed_keys: t.keys.clone(),
                });
                continue;
            }
            let split_at = if partial_once && t.keys.len() > 1 {
                t.keys.len() / 2
            } else {
                t.keys.len()
            };
            let mut items = Vec::new();
            for k in &t.keys[..split_at] {
                let pair = Self::key_to_pair(k)?;
                if let Some(item) = guard.get(&pair) {
                    items.push(item.clone());
                }
            }
            let unprocessed_keys = t.keys[split_at..].to_vec();
            tables.push(BatchGetTableItems {
                table_id: t.table_id,
                items,
                unprocessed_keys,
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let call_no = self.batch_write_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail_on = self.fail_batch_write_on_call.load(Ordering::SeqCst);
        if fail_on > 0 && call_no == fail_on {
            return Err(Error::resource_exhausted(format!(
                "injected failure on batch_write call #{call_no}"
            )));
        }
        encode_rpc_request(&TableRpcRequest::BatchWrite(req.clone()))?;

        let force_all_unprocessed = self.always_unprocessed_write.load(Ordering::SeqCst);
        let partial_once = self
            .unprocessed_write_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 { Some(v - 1) } else { None }
            })
            .is_ok();

        let mut guard = self.rows.write();
        let mut unprocessed = Vec::new();
        for t in &req.tables {
            if t.ops.len() > MAX_BATCH_WRITE_ITEMS {
                return Err(Error::InvalidArgument(
                    "batch_write exceeded MAX_BATCH_WRITE_ITEMS".into(),
                ));
            }
            if force_all_unprocessed {
                unprocessed.push(t.clone());
                continue;
            }
            let split_at = if partial_once && t.ops.len() > 1 {
                t.ops.len() / 2
            } else {
                t.ops.len()
            };
            for op in &t.ops[..split_at] {
                match op {
                    BatchWriteOp::Put(item) => {
                        let pair = Self::extract_pk_sk(item)?;
                        guard.insert(pair, item.clone());
                    }
                    BatchWriteOp::Delete(key) => {
                        let pair = Self::key_to_pair(key)?;
                        guard.remove(&pair);
                    }
                }
            }
            if split_at < t.ops.len() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: t.table_id,
                    ops: t.ops[split_at..].to_vec(),
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.run_before_write_hook();
        self.transact_write_calls.fetch_add(1, Ordering::SeqCst);
        if req.items.len() > MAX_TRANSACT_WRITE_ITEMS {
            return Err(Error::InvalidArgument(
                "transact_write exceeded MAX_TRANSACT_WRITE_ITEMS".into(),
            ));
        }
        encode_rpc_request(&TableRpcRequest::TransactWrite(req.clone()))?;

        let mut guard = self.rows.write();
        // Phase 1: Validate all keys, items, and conditions BEFORE mutating anything.
        let mut prepared = Vec::with_capacity(req.items.len());
        for action in &req.items {
            match action {
                TransactWriteAction::Put {
                    item, condition, ..
                } => {
                    let pair = Self::extract_pk_sk(item)?;
                    if let Some(cond) = condition {
                        Self::check_condition(guard.get(&pair), cond)?;
                    }
                    prepared.push((pair, Some(item.clone())));
                }
                TransactWriteAction::Delete { key, condition, .. } => {
                    let pair = Self::key_to_pair(key)?;
                    if let Some(cond) = condition {
                        Self::check_condition(guard.get(&pair), cond)?;
                    }
                    prepared.push((pair, None));
                }
                TransactWriteAction::ConditionCheck { key, condition, .. } => {
                    let pair = Self::key_to_pair(key)?;
                    Self::check_condition(guard.get(&pair), condition)?;
                }
                TransactWriteAction::Update { .. } => {}
            }
        }
        // Fault tests stage by simulated shard. No participant publishes until
        // every participant has prepared successfully.
        if let Some(hook) = self.on_prepare.lock().as_mut() {
            let mut shards = [const { Vec::new() }; 4];
            for (index, mutation) in prepared.into_iter().enumerate() {
                let ((pk, _), _) = &mutation;
                let shard =
                    usize::from(kvstore::engine::schema::key_stripe(pk.as_bytes())) % shards.len();
                hook(index, shard)?;
                shards[shard].push(mutation);
            }
            prepared = shards.into_iter().flatten().collect();
        }
        // Phase 2: Apply all mutations atomically.
        for (pair, maybe_item) in prepared {
            match maybe_item {
                Some(item) => {
                    guard.insert(pair, item);
                }
                None => {
                    guard.remove(&pair);
                }
            }
        }
        if self.lose_commit_reply.swap(false, Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown("lost commit reply".into()));
        }
        Ok(TransactWriteResp { committed_at_ms: 0 })
    }

    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }

    fn table_metrics(&self, _table_id: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::InvalidArgument("not implemented in mock".into()))
    }
}

/// Execute a string-slice command against `KvEngine`.
#[allow(dead_code)]
pub fn exec(engine: &KvEngine, session: &mut SessionState, parts: &[&str]) -> RespValue {
    let args: Vec<Bytes> = parts
        .iter()
        .map(|s| Bytes::copy_from_slice(s.as_bytes()))
        .collect();
    engine.execute(session, &args)
}
