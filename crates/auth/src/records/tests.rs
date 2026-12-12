#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{
    policy::{durable_policy_set, plan_policy_transition},
    *,
};
use crate::{Config, table_store::CounterStripeState, test_support::loopback_cfg};
use contracts::{
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems,
        BatchWriteOp, BatchWriteReq, BatchWriteResp, CommitTransactReq, DeleteItemReq,
        DeleteItemResp, EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq,
        GetItemResp, Item, KeyScalar, MAX_QUERY_LIMIT, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PlatformTableClient,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, ScanReq, TableId, TableKey, TableMetricsSnapshot,
        TableName, TablePort, TableScanPort, TableSchema, TransactId, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

const SHARD_COUNT: usize = 4;
const EXPECTED_BASE_ROWS: usize = 1 + Kind::ALL.len() * COUNTER_STRIPES;

#[tokio::test]
async fn readonly_master_load_distinguishes_missing_from_corrupt() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let store = AuthTable::new(
        table.into_client(),
        crate::table_store::AuthTableKind::Sessions,
    );
    let limits = AuthSessionLimits::default();

    assert!(matches!(
        load_readonly(store.clone(), limits).await,
        Err(LoadReadonlyError::NotInitialized)
    ));

    store.apply_with_counters(
        &[],
        &[AuthRecordMutation::put(
            MASTER,
            RecordCondition::Missing,
            vec![0; 40],
        )],
    )?;
    assert!(matches!(
        load_readonly(store, limits).await,
        Err(LoadReadonlyError::Other(Error::Corruption(_)))
    ));
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InjectedTransactFault {
    None,
    OutcomeUnknownBeforeCommit,
    OutcomeUnknownAfterCommit,
    BackendErrorBeforeCommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TestRecord {
    id: String,
    expires: u64,
}

fn rec(id: &str, expires: u64) -> TestRecord {
    TestRecord {
        id: id.to_owned(),
        expires,
    }
}

fn test_cfg_with_epoch(
    max_sessions: u64,
    max_credentials: u64,
    max_flows: u64,
    policy_epoch: u64,
) -> Config {
    let mut cfg = loopback_cfg();
    cfg.limits.max_sessions = max_sessions;
    cfg.limits.max_credentials = max_credentials;
    cfg.limits.max_flows = max_flows;
    cfg.limits.policy_epoch = policy_epoch;
    cfg
}

fn test_cfg(max_sessions: u64, max_credentials: u64, max_flows: u64) -> Config {
    test_cfg_with_epoch(
        max_sessions,
        max_credentials,
        max_flows,
        INITIAL_POLICY_GENERATION,
    )
}

struct ShardReplicaGroup {
    primary: MemTable,
    follower: Mutex<Option<MemTable>>,
    /// Per-shard commit & replication serializer (never held across shards during Phase 1).
    commit_gate: Mutex<()>,
}

impl Default for ShardReplicaGroup {
    fn default() -> Self {
        Self {
            primary: MemTable::new(),
            follower: Mutex::new(Some(MemTable::new())),
            commit_gate: Mutex::new(()),
        }
    }
}

/// Real multi-shard (`SHARD_COUNT = 4`) test table with four independently routed `MemTable`
/// primaries/followers, cross-shard 2PC coordination (`prepare` -> `commit`/`abort`),
/// ordered per-shard follower replication that fails fast on any error, and fault injection.
struct ShardedMemTable {
    shards: [ShardReplicaGroup; SHARD_COUNT],
    next_tx_id: AtomicU64,
    shard_counter_writes: [AtomicUsize; SHARD_COUNT],
    counter_row_writes: Mutex<BTreeMap<String, usize>>,
    legacy_counter_touches: AtomicUsize,
    transact_conflicts: AtomicUsize,
    next_fault: Mutex<InjectedTransactFault>,
}

impl Default for ShardedMemTable {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| ShardReplicaGroup::default()),
            next_tx_id: AtomicU64::new(1),
            shard_counter_writes: std::array::from_fn(|_| AtomicUsize::new(0)),
            counter_row_writes: Mutex::new(BTreeMap::new()),
            legacy_counter_touches: AtomicUsize::new(0),
            transact_conflicts: AtomicUsize::new(0),
            next_fault: Mutex::new(InjectedTransactFault::None),
        }
    }
}

impl ShardedMemTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }

    fn shard_for_bytes(bytes: &[u8]) -> usize {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &byte in bytes {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        ((hash ^ (hash >> 32)) as usize) % SHARD_COUNT
    }

    fn shard_for_pk(pk: &str) -> usize {
        Self::shard_for_bytes(pk.as_bytes())
    }

    fn shard_for_scalar(pk: &KeyScalar) -> usize {
        match pk {
            KeyScalar::String(s) | KeyScalar::Number(s) => Self::shard_for_pk(s),
            KeyScalar::Binary(b) => Self::shard_for_bytes(b),
        }
    }

    fn pk_from_item(item: &Item) -> Result<KeyScalar> {
        match item.get("pk") {
            Some(AttributeValue::S(s)) => Ok(KeyScalar::String(s.clone())),
            Some(AttributeValue::N(n)) => Ok(KeyScalar::Number(n.clone())),
            Some(AttributeValue::B(b)) => Ok(KeyScalar::Binary(b.clone())),
            _ => Err(Error::InvalidArgument(
                "item missing partition key 'pk'".into(),
            )),
        }
    }

    fn key_sort_tuple(action: &TransactWriteAction) -> Result<(usize, String, String)> {
        match action {
            TransactWriteAction::Put { item, .. } => {
                let pk = Self::pk_from_item(item)?;
                let shard = Self::shard_for_scalar(&pk);
                let sk = match item.get("sk") {
                    Some(AttributeValue::S(s)) => s.clone(),
                    Some(other) => format!("{other:?}"),
                    None => String::new(),
                };
                Ok((shard, format!("{pk:?}"), sk))
            }
            TransactWriteAction::Update { key, .. }
            | TransactWriteAction::Delete { key, .. }
            | TransactWriteAction::ConditionCheck { key, .. } => {
                let shard = Self::shard_for_scalar(&key.pk);
                let sk = key
                    .sk
                    .as_ref()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_default();
                Ok((shard, format!("{:?}", key.pk), sk))
            }
        }
    }

    fn set_next_fault(&self, fault: InjectedTransactFault) {
        *self.next_fault.lock() = fault;
    }

    fn record_legacy_if_touched(&self, pk: &KeyScalar, sk: Option<&KeyScalar>) {
        if matches!(pk, KeyScalar::String(p) if p == "meta")
            && matches!(sk, Some(KeyScalar::String(s)) if matches!(s.as_str(), "v1/counters" | "v1/static_counter"))
        {
            self.legacy_counter_touches.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn record_counter_update(&self, pk: &str) {
        if pk.starts_with("cnt:") {
            let shard = Self::shard_for_pk(pk);
            self.shard_counter_writes[shard].fetch_add(1, Ordering::AcqRel);
            *self
                .counter_row_writes
                .lock()
                .entry(pk.to_owned())
                .or_insert(0) += 1;
        }
    }

    fn scan_all_rows(mem: &MemTable, table_id: TableId) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        let mut cursor = None;
        loop {
            let resp = mem.scan(&ScanReq {
                table_id,
                index_name: None,
                exclusive_start_key: cursor,
                limit: MAX_QUERY_LIMIT,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                segment: 0,
                total_segments: 1,
            })?;
            items.extend(resp.items);
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(items)
    }

    fn session_table_id(&self) -> Result<TableId> {
        let name = TableName::parse(&contracts::table::platform_specs::auth_sessions_spec().name)?;
        Ok(self.shards[0].primary.get_table_schema_by_name(&name)?.id)
    }

    /// Asserts exact row-for-row parity between primary and follower on all 4 shards,
    /// returning the total raw row count across all 4 shards.
    fn assert_replica_parity_and_row_count(&self) -> Result<usize> {
        let table_id = self.session_table_id()?;
        let mut total_rows = 0usize;
        for (idx, shard) in self.shards.iter().enumerate() {
            let _gate = shard.commit_gate.lock();
            let primary_rows = Self::scan_all_rows(&shard.primary, table_id)?;
            let follower_guard = shard.follower.lock();
            let follower = follower_guard
                .as_ref()
                .expect("follower replica must be present");
            let follower_rows = Self::scan_all_rows(follower, table_id)?;
            assert_eq!(
                primary_rows, follower_rows,
                "shard {idx} primary/follower diverged"
            );
            total_rows += primary_rows.len();
        }
        Ok(total_rows)
    }

    /// Promotes all 4 shard followers to primaries in a new `ShardedMemTable`,
    /// cloning promoted state into fresh followers so post-failover writes replicate cleanly.
    fn promote_follower(&self) -> Arc<Self> {
        let table_id = self.session_table_id().expect("sessions table must exist");
        let schema = self.shards[0]
            .primary
            .get_table_schema(table_id)
            .expect("sessions schema must exist");

        let promoted_shards = std::array::from_fn(|idx| {
            let shard = &self.shards[idx];
            let _gate = shard.commit_gate.lock();
            let promoted_primary = shard
                .follower
                .lock()
                .take()
                .expect("follower replica already promoted");
            let fresh_follower = MemTable::new();
            fresh_follower
                .create_table(&schema)
                .expect("create promoted follower schema");
            let rows =
                Self::scan_all_rows(&promoted_primary, table_id).expect("scan promoted shard rows");
            for item in rows {
                fresh_follower
                    .put_item(&PutItemReq {
                        table_id,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .expect("seed fresh follower after failover");
            }
            ShardReplicaGroup {
                primary: promoted_primary,
                follower: Mutex::new(Some(fresh_follower)),
                commit_gate: Mutex::new(()),
            }
        });

        Arc::new(Self {
            shards: promoted_shards,
            ..Self::default()
        })
    }
}

impl TablePort for ShardedMemTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let pk = Self::pk_from_item(&req.item)?;
        let shard = &self.shards[Self::shard_for_scalar(&pk)];
        let _gate = shard.commit_gate.lock();
        let resp = shard.primary.put_item(req)?;
        if let Some(follower) = shard.follower.lock().as_ref() {
            follower.put_item(req)?;
        }
        Ok(resp)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.record_legacy_if_touched(&req.key.pk, req.key.sk.as_ref());
        let shard = &self.shards[Self::shard_for_scalar(&req.key.pk)];
        shard.primary.get_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let shard = &self.shards[Self::shard_for_scalar(&req.key.pk)];
        let _gate = shard.commit_gate.lock();
        let resp = shard.primary.update_item(req)?;
        if let Some(follower) = shard.follower.lock().as_ref() {
            follower.update_item(req)?;
        }
        Ok(resp)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let shard = &self.shards[Self::shard_for_scalar(&req.key.pk)];
        let _gate = shard.commit_gate.lock();
        let resp = shard.primary.delete_item(req)?;
        if let Some(follower) = shard.follower.lock().as_ref() {
            follower.delete_item(req)?;
        }
        Ok(resp)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if req.index_name.is_none()
            && let Some(AttributeValue::S(pk)) = req.key_condition.expr_attr_values.get(":pk")
        {
            return self.shards[Self::shard_for_pk(pk)].primary.query(req);
        }

        // Cross-shard GSI scatter-gather (used by `by_key` listing) with exact global sort.
        let mut all_items = Vec::new();
        for shard in &self.shards {
            let mut cursor = None;
            loop {
                let mut shard_req = req.clone();
                shard_req.exclusive_start_key = cursor;
                shard_req.limit = MAX_QUERY_LIMIT;
                let resp = shard.primary.query(&shard_req)?;
                all_items.extend(resp.items);
                if resp.last_evaluated_key.is_none() {
                    break;
                }
                cursor = resp.last_evaluated_key;
            }
        }
        all_items.sort_by(|a, b| {
            let ka = a.get("full_key").and_then(|v| match v {
                AttributeValue::S(s) => Some(s.as_str()),
                _ => None,
            });
            let kb = b.get("full_key").and_then(|v| match v {
                AttributeValue::S(s) => Some(s.as_str()),
                _ => None,
            });
            ka.cmp(&kb)
        });
        if !req.scan_index_forward {
            all_items.reverse();
        }
        let start_after = req.exclusive_start_key.as_ref().and_then(|k| match &k.sk {
            Some(KeyScalar::String(s)) => Some(s.as_str()),
            _ => None,
        });
        let filtered: Vec<Item> = all_items
            .into_iter()
            .filter(|item| {
                let Some(after) = start_after else {
                    return true;
                };
                match item.get("full_key") {
                    Some(AttributeValue::S(k)) => {
                        if req.scan_index_forward {
                            k.as_str() > after
                        } else {
                            k.as_str() < after
                        }
                    }
                    _ => false,
                }
            })
            .collect();
        let limit = req.limit.min(MAX_QUERY_LIMIT);
        let has_more = filtered.len() > limit;
        let items: Vec<Item> = filtered.into_iter().take(limit).collect();
        let last_evaluated_key = if has_more {
            items.last().and_then(|item| match item.get("full_key") {
                Some(AttributeValue::S(k)) => Some(TableKey {
                    pk: KeyScalar::String("all".to_owned()),
                    sk: Some(KeyScalar::String(k.clone())),
                }),
                _ => None,
            })
        } else {
            None
        };
        let scanned_count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key,
            scanned_count,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let mut resp_tables = Vec::with_capacity(req.tables.len());
        for table_req in &req.tables {
            let mut per_shard: [Vec<TableKey>; SHARD_COUNT] = std::array::from_fn(|_| Vec::new());
            for key in &table_req.keys {
                self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
                per_shard[Self::shard_for_scalar(&key.pk)].push(key.clone());
            }
            let mut merged_items = Vec::new();
            let mut merged_unprocessed = Vec::new();
            for (shard_idx, keys) in per_shard.into_iter().enumerate() {
                if keys.is_empty() {
                    continue;
                }
                let sub = self.shards[shard_idx].primary.batch_get(&BatchGetReq {
                    page_bytes: None,
                    tables: vec![contracts::table::BatchGetTableKeys {
                        table_id: table_req.table_id,
                        keys,
                        consistent_read: table_req.consistent_read,
                        projection_expr: table_req.projection_expr.clone(),
                        expr_attr_names: table_req.expr_attr_names.clone(),
                    }],
                })?;
                for t in sub.tables {
                    merged_items.extend(t.items);
                    merged_unprocessed.extend(t.unprocessed_keys);
                }
            }
            resp_tables.push(BatchGetTableItems {
                table_id: table_req.table_id,
                items: merged_items,
                unprocessed_keys: merged_unprocessed,
            });
        }
        Ok(BatchGetResp {
            tables: resp_tables,
        })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        for entry in &req.tables {
            let mut per_shard: [Vec<BatchWriteOp>; SHARD_COUNT] =
                std::array::from_fn(|_| Vec::new());
            for op in &entry.ops {
                let pk = match op {
                    BatchWriteOp::Put(item) => Self::pk_from_item(item)?,
                    BatchWriteOp::Delete(key) => key.pk.clone(),
                };
                per_shard[Self::shard_for_scalar(&pk)].push(op.clone());
            }
            for (shard_idx, ops) in per_shard.into_iter().enumerate() {
                if ops.is_empty() {
                    continue;
                }
                let sub_req = BatchWriteReq {
                    tables: vec![contracts::table::BatchWriteTableOps {
                        table_id: entry.table_id,
                        ops,
                    }],
                };
                let shard = &self.shards[shard_idx];
                let _gate = shard.commit_gate.lock();
                shard.primary.batch_write(&sub_req)?;
                if let Some(follower) = shard.follower.lock().as_ref() {
                    follower.batch_write(&sub_req)?;
                }
            }
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        for item in &req.items {
            match item {
                TransactWriteAction::Put { item, .. } => {
                    if matches!(item.get("pk"), Some(AttributeValue::S(p)) if p == "meta")
                        && matches!(item.get("sk"), Some(AttributeValue::S(s)) if matches!(s.as_str(), "v1/counters" | "v1/static_counter"))
                    {
                        self.legacy_counter_touches.fetch_add(1, Ordering::AcqRel);
                    }
                }
                TransactWriteAction::Update { key, .. } => {
                    self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
                    if let KeyScalar::String(pk) = &key.pk {
                        self.record_counter_update(pk);
                    }
                }
                TransactWriteAction::Delete { key, .. }
                | TransactWriteAction::ConditionCheck { key, .. } => {
                    self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
                }
            }
        }

        let fault = std::mem::replace(&mut *self.next_fault.lock(), InjectedTransactFault::None);
        match fault {
            InjectedTransactFault::OutcomeUnknownBeforeCommit => {
                return Err(Error::OutcomeUnknown(
                    "injected unknown before commit".into(),
                ));
            }
            InjectedTransactFault::BackendErrorBeforeCommit => {
                return Err(Error::backend_message("injected backend error"));
            }
            InjectedTransactFault::None | InjectedTransactFault::OutcomeUnknownAfterCommit => {}
        }

        // Route every action to its owning shard and sort in canonical `(shard, pk, sk)` order.
        let mut routed = Vec::with_capacity(req.items.len());
        for action in &req.items {
            let sort_key = Self::key_sort_tuple(action)?;
            routed.push((sort_key, action.clone()));
        }
        routed.sort_by(|a, b| a.0.cmp(&b.0));

        // Phase 1: Prepare on each owning shard's primary MemTable (real 2PC key locking).
        let mut tx_bytes = [0u8; 16];
        tx_bytes[..8].copy_from_slice(
            &self
                .next_tx_id
                .fetch_add(1, Ordering::Relaxed)
                .to_be_bytes(),
        );
        let tx_id = TransactId(tx_bytes);
        let mut prepared: Vec<(usize, TableId, PartitionId, TransactWriteAction)> =
            Vec::with_capacity(routed.len());
        for (idx, ((shard_idx, _, _), action)) in routed.into_iter().enumerate() {
            let partition_id = PartitionId(idx as u64 + 1);
            let table_id = action.table_id();
            let prep_res =
                self.shards[shard_idx]
                    .primary
                    .prepare_transact_item(&PrepareTransactReq {
                        tx_id,
                        partition_id,
                        action: action.clone(),
                    });
            match prep_res {
                Ok(_) => prepared.push((shard_idx, table_id, partition_id, action)),
                Err(err) => {
                    for (prep_shard, prep_table, prep_part, _) in prepared.into_iter().rev() {
                        self.shards[prep_shard]
                            .primary
                            .abort_transact(&AbortTransactReq {
                                tx_id,
                                table_id: prep_table,
                                partition_id: prep_part,
                            })
                            .expect("2PC abort on prepared shard must succeed");
                    }
                    if matches!(err, Error::Conflict(_)) {
                        self.transact_conflicts.fetch_add(1, Ordering::AcqRel);
                    }
                    return Err(err);
                }
            }
        }

        // Phase 2: Commit per shard in ascending shard order with ordered follower replication.
        let mut by_shard: [Vec<(TableId, PartitionId, TransactWriteAction)>; SHARD_COUNT] =
            std::array::from_fn(|_| Vec::new());
        for (shard_idx, table_id, partition_id, action) in prepared {
            by_shard[shard_idx].push((table_id, partition_id, action));
        }
        for (shard_idx, entries) in by_shard.into_iter().enumerate() {
            if entries.is_empty() {
                continue;
            }
            let shard = &self.shards[shard_idx];
            let _gate = shard.commit_gate.lock();
            let mut follower_actions = Vec::with_capacity(entries.len());
            for (table_id, partition_id, action) in entries {
                shard
                    .primary
                    .commit_transact(&CommitTransactReq {
                        tx_id,
                        table_id,
                        partition_id,
                    })
                    .expect("2PC commit on prepared shard must succeed");
                follower_actions.push(action);
            }
            if let Some(follower) = shard.follower.lock().as_ref() {
                follower.transact_write(&TransactWriteReq {
                    client_request_token: None,
                    items: follower_actions,
                })?;
            }
        }

        if fault == InjectedTransactFault::OutcomeUnknownAfterCommit {
            return Err(Error::OutcomeUnknown(
                "injected unknown after commit".into(),
            ));
        }
        Ok(TransactWriteResp {
            committed_at_ms: model::time::now_ms(),
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let (shard_idx, _, _) = Self::key_sort_tuple(&req.action)?;
        self.shards[shard_idx].primary.prepare_transact_item(req)
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        for shard in &self.shards {
            shard.primary.commit_transact(req)?;
        }
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        for shard in &self.shards {
            shard.primary.abort_transact(req)?;
        }
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        let mut total_items = 0u64;
        for shard in &self.shards {
            total_items += shard.primary.table_metrics(table_id)?.item_count;
        }
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: total_items,
            ..TableMetricsSnapshot::default()
        })
    }
}

impl PlatformTableEnsurePort for ShardedMemTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let mut reply = None;
        for shard in &self.shards {
            let _gate = shard.commit_gate.lock();
            let r = shard.primary.ensure_platform_tables(req)?;
            if let Some(follower) = shard.follower.lock().as_ref() {
                follower.ensure_platform_tables(req)?;
            }
            if reply.is_none() {
                reply = Some(r);
            }
        }
        Ok(reply.expect("at least one shard"))
    }
}

impl PartitionDirectoryPort for ShardedMemTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.shards[0].primary.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.shards[0].primary.get_table_schema_by_name(name)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let mut dir = self.shards[0].primary.get_directory(table_id)?;
        let template = dir.partitions[0].clone();
        dir.partitions = (0..SHARD_COUNT)
            .map(|idx| {
                let mut part = template.clone();
                part.id = PartitionId(idx as u64 + 1);
                part.start_key = if idx == 0 {
                    Vec::new()
                } else {
                    vec![(idx * 64) as u8]
                };
                part.end_key = (idx + 1 < SHARD_COUNT).then(|| vec![((idx + 1) * 64) as u8]);
                part
            })
            .collect();
        Ok(dir)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.get_directory(table_id)?;
        let idx = Self::shard_for_bytes(pk_bytes);
        Ok(dir.partitions[idx].clone())
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.shards[0].primary.is_platform_managed_table(table_id)
    }
}

async fn total_stripe_count(auth: &Authority, kind: Kind) -> Result<u64> {
    sum_stripes(&auth.load_stripes(kind).await?)
}

async fn live_record_count(auth: &Authority, kind: Kind) -> Result<u64> {
    let prefix = format!("auth/v1/{}/", kind.stripe_tag());
    let mut cursor = None;
    let mut total = 0u64;
    loop {
        let page = auth.list(&prefix, cursor, 128).await?;
        total += page.keys.len() as u64;
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok(total)
}

fn find_key_for_stripe(kind: Kind, target_stripe: usize, active: usize, tag: &str) -> String {
    for n in 0..10_000usize {
        let candidate = format!("auth/v1/{}/{tag}_{n}", kind.stripe_tag());
        if stripe_for_key(kind, &candidate, active) == target_stripe {
            return candidate;
        }
    }
    panic!("failed to find key hashing to stripe {target_stripe}");
}

#[tokio::test]
async fn multi_shard_concurrent_mixed_lifecycle_eliminates_singleton_contention() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let mut cfg = test_cfg(64, 64, 64);
    cfg.limits.max_static_keys = 64;
    let auth = Authority::new(table.into_client(), cfg).await?;
    let future = crate::now()? + 3600;

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let auth = Arc::clone(&auth);
        let kind = Kind::ALL[worker % Kind::ALL.len()];
        let limit = kind.limit(&auth.config.limits);
        handles.push(tokio::spawn(async move {
            for seq in 0..16usize {
                let id = format!("w{worker:02}_s{seq:02}");
                let key = format!("auth/v1/{}/{id}", kind.stripe_tag());
                let rec = TestRecord {
                    id,
                    expires: future,
                };
                auth.create_counted(kind, key.clone(), &rec, limit).await?;
                let (_, raw) = auth
                    .json::<TestRecord>(key.clone())
                    .await?
                    .expect("created record must exist");
                auth.delete_counted(kind, &key, &raw).await?;
            }
            Ok::<(), Error>(())
        }));
    }
    for handle in handles {
        handle.await.expect("worker task panicked")?;
    }

    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);
    let shard_counts: Vec<usize> = table
        .shard_counter_writes
        .iter()
        .map(|c| c.load(Ordering::Acquire))
        .collect();
    assert!(
        shard_counts.iter().all(|&count| count > 0),
        "expected counter writes on all {SHARD_COUNT} shards, got {shard_counts:?}"
    );
    let row_writes = table.counter_row_writes.lock().clone();
    let total_counter_writes: usize = row_writes.values().sum();
    let max_single_row = row_writes.values().copied().max().unwrap_or(0);
    assert!(
        row_writes.len() >= 16,
        "expected >= 16 distinct counter rows, got {}",
        row_writes.len()
    );
    assert!(
        max_single_row * 4 < total_counter_writes,
        "expected no singleton hot row (max={max_single_row}, total={total_counter_writes})"
    );

    for kind in Kind::ALL {
        assert_eq!(total_stripe_count(&auth, kind).await?, 0);
        assert_eq!(live_record_count(&auth, kind).await?, 0);
    }
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS
    );
    Ok(())
}

#[tokio::test]
async fn multi_shard_concurrent_exact_capacity_and_failover() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let limit = 17u64;
    let auth = Authority::new(table.into_client(), test_cfg(limit, 8, 8)).await?;
    let future = crate::now()? + 3600;

    // 8 concurrent workers racing to create 40 sessions against exact limit 17 across 4 shards.
    let mut handles = Vec::new();
    for worker in 0..8usize {
        let auth = Arc::clone(&auth);
        handles.push(tokio::spawn(async move {
            let mut created = Vec::new();
            let mut rejected = 0usize;
            for seq in 0..5usize {
                let id = format!("cap_w{worker:02}_s{seq:02}");
                let key = format!("auth/v1/session/{id}");
                match auth
                    .create_counted(Kind::Session, key.clone(), &rec(&id, future), limit)
                    .await
                {
                    Ok(()) => created.push(key),
                    Err(Error::ResourceExhausted(msg))
                        if msg.contains("authority record limit reached") =>
                    {
                        rejected += 1;
                    }
                    Err(other) => return Err(other),
                }
            }
            Ok::<(Vec<String>, usize), Error>((created, rejected))
        }));
    }

    let mut created_keys = Vec::new();
    let mut rejected_total = 0usize;
    for handle in handles {
        let (keys, rejected) = handle.await.expect("worker panicked")?;
        created_keys.extend(keys);
        rejected_total += rejected;
    }

    assert_eq!(created_keys.len() as u64, limit);
    assert_eq!(rejected_total, 40 - limit as usize);
    assert_eq!(total_stripe_count(&auth, Kind::Session).await?, limit);
    assert_eq!(live_record_count(&auth, Kind::Session).await?, limit);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + limit as usize
    );

    // Promote all 4 shard followers and concurrently drain every created record to zero residual.
    drop(auth);
    let follower = table.promote_follower();
    let promoted = Authority::new(follower.into_client(), test_cfg(limit, 8, 8)).await?;
    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, limit);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, limit);

    // Partition the 17 deletes across 8 concurrent workers (within Authority's STATE_SLOTS=8).
    let mut buckets: [Vec<String>; 8] = std::array::from_fn(|_| Vec::new());
    for (idx, key) in created_keys.into_iter().enumerate() {
        buckets[idx % 8].push(key);
    }
    let mut del_handles = Vec::new();
    for worker_keys in buckets {
        let promoted = Arc::clone(&promoted);
        del_handles.push(tokio::spawn(async move {
            for key in worker_keys {
                let (_, raw) = promoted
                    .json::<TestRecord>(key.clone())
                    .await?
                    .expect("replicated session must exist after failover");
                promoted.delete_counted(Kind::Session, &key, &raw).await?;
            }
            Ok::<(), Error>(())
        }));
    }
    for handle in del_handles {
        handle.await.expect("delete worker panicked")?;
    }

    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, 0);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, 0);
    assert_eq!(
        follower.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS
    );
    Ok(())
}

#[tokio::test]
async fn exact_capacity_limits_expiry_restart_and_failover() -> Result<()> {
    let primary = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(primary.into_client(), test_cfg(17, 5, 1)).await?;
    let future = crate::now()? + 3600;
    let past = crate::now()?.saturating_sub(60);

    // Zero limit fails closed immediately.
    assert!(matches!(
        auth.create_counted(
            Kind::Session,
            "auth/v1/session/zero".into(),
            &rec("zero", future),
            0
        )
        .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Fill Session to exact non-multiple-of-16 limit (17); 18th fails closed.
    let mut session_keys = Vec::new();
    for i in 0..17usize {
        let id = format!("s_{i:02}");
        let key = format!("auth/v1/session/{id}");
        auth.create_counted(Kind::Session, key.clone(), &rec(&id, future), 17)
            .await?;
        session_keys.push(key);
    }
    assert!(matches!(
        auth.create_counted(
            Kind::Session,
            "auth/v1/session/overflow".into(),
            &rec("overflow", future),
            17
        )
        .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Session).await?, 17);
    assert_eq!(live_record_count(&auth, Kind::Session).await?, 17);

    // Expired Flow (limit=1) is pruned deterministically at capacity.
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/expired".into(),
        &rec("expired", past),
        1,
    )
    .await?;
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/fresh".into(),
        &rec("fresh", future),
        1,
    )
    .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Flow).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Flow).await?, 1);

    // Restart with LOWERED max_sessions (17 -> 10, epoch=2): reconcile_limits enters durable draining state.
    drop(auth);
    let restarted = Authority::new(primary.into_client(), test_cfg_with_epoch(10, 5, 1, 2)).await?;
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 17);
    let initial_stripes = restarted.load_stripes(Kind::Session).await?;
    assert!(initial_stripes.iter().all(|s| s.draining && s.limit == 10));
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_after_lower".into(),
                &rec("blocked", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Drain 7 sessions (17 -> 10): after EVERY single delete, even a create targeting the exact
    // active stripe that was just decremented MUST remain rejected fail-closed.
    let active_10 = active_stripes(10);
    for (step, key) in session_keys.drain(..7).enumerate() {
        let target_stripe = stripe_for_key(Kind::Session, &key, active_10);
        let (_, raw) = restarted.json::<TestRecord>(key.clone()).await?.unwrap();
        restarted.delete_counted(Kind::Session, &key, &raw).await?;
        let remaining = 17 - (step as u64 + 1);
        assert_eq!(
            total_stripe_count(&restarted, Kind::Session).await?,
            remaining
        );

        let same_stripe_key = find_key_for_stripe(
            Kind::Session,
            target_stripe,
            active_10,
            &format!("blocked_drain_{step}"),
        );
        assert!(
            matches!(
                restarted
                    .create_counted(
                        Kind::Session,
                        same_stripe_key,
                        &rec("blocked_drain", future),
                        10
                    )
                    .await,
                Err(Error::ResourceExhausted(_))
            ),
            "create must remain rejected at remaining={remaining} >= 10 (stripe {target_stripe})"
        );
    }
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 10);

    // Delete the 8th session (10 -> 9): now aggregate < 10, so create atomically exits draining,
    // admits exactly 1 replacement (9 -> 10), and the next fails closed.
    let eighth = session_keys.remove(0);
    let (_, raw) = restarted.json::<TestRecord>(eighth.clone()).await?.unwrap();
    restarted
        .delete_counted(Kind::Session, &eighth, &raw)
        .await?;
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 9);

    let replacement = "auth/v1/session/replacement".to_owned();
    restarted
        .create_counted(
            Kind::Session,
            replacement.clone(),
            &rec("replacement", future),
            10,
        )
        .await?;
    session_keys.push(replacement);
    let normalized = restarted.load_stripes(Kind::Session).await?;
    assert!(normalized.iter().all(|s| !s.draining && s.limit == 10));
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_at_10".into(),
                &rec("blocked10", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        primary.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 10 + 1
    );

    // Primary -> Follower failover across all 4 shards: verify exact accounting & clean drain.
    drop(restarted);
    let follower = primary.promote_follower();
    let promoted = Authority::new(follower.into_client(), test_cfg_with_epoch(10, 5, 1, 2)).await?;
    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, 10);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, 10);
    for key in session_keys {
        let (_, raw) = promoted.json::<TestRecord>(key.clone()).await?.unwrap();
        promoted.delete_counted(Kind::Session, &key, &raw).await?;
    }
    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, 0);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, 0);
    assert_eq!(
        follower.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 1 // 1 live Flow record remains
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_reconciliation_and_overlapping_startups_preserve_invariants() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let old_auth = Authority::new(table.into_client(), test_cfg(17, 4, 4)).await?;
    assert_eq!(old_auth.policy_generation(), 1);
    let future = crate::now()? + 3600;

    let mut keys = Vec::new();
    for i in 0..17usize {
        let id = format!("cr_{i:02}");
        let key = format!("auth/v1/session/{id}");
        old_auth
            .create_counted(Kind::Session, key.clone(), &rec(&id, future), 17)
            .await?;
        keys.push(key);
    }

    // Phase 1: Overlap 4 concurrent Authority::new startups lowering limit 17 -> 10 (epoch 2) with
    // concurrent deletes (draining 17 -> 12, still above limit 10 but below old limit 17)
    // AND concurrent stale admission writers from `old_auth` (limit 17, gen 1).
    let mut boot_handles = Vec::new();
    for _ in 0..4usize {
        let client = table.into_client();
        boot_handles.push(tokio::spawn(async move {
            Authority::new(client, test_cfg_with_epoch(10, 4, 4, 2)).await
        }));
    }

    let drain_keys: Vec<String> = keys.drain(..5).collect();
    let delete_auth = Arc::clone(&old_auth);
    let delete_handle = tokio::spawn(async move {
        for key in drain_keys {
            let (_, raw) = delete_auth
                .json::<TestRecord>(key.clone())
                .await?
                .expect("session exists");
            delete_auth
                .delete_counted(Kind::Session, &key, &raw)
                .await?;
        }
        Ok::<(), Error>(())
    });

    let mut booted_new = Vec::new();
    for handle in boot_handles {
        let booted = handle.await.expect("boot task panicked")?;
        assert_eq!(booted.policy_generation(), 2);
        // With >= 12 sessions live against new limit 10, every create MUST fail closed.
        assert!(matches!(
            booted
                .create_counted(
                    Kind::Session,
                    "auth/v1/session/probe_over_limit".into(),
                    &rec("probe", future),
                    10
                )
                .await,
            Err(Error::ResourceExhausted(_))
        ));
        booted_new.push(booted);
    }
    delete_handle.await.expect("delete task panicked")?;

    // Stale live authority (`limit=17, gen=1`) sees total=12 < 17, but MUST be rejected
    // fail-closed and MUST NOT rewrite the persisted `(lim=10, draining=true, gen=2)` policy.
    for i in 0..4usize {
        assert!(matches!(
            old_auth
                .create_counted(
                    Kind::Session,
                    format!("auth/v1/session/stale_during_drain_{i}"),
                    &rec("stale", future),
                    17
                )
                .await,
            Err(Error::Conflict(_))
        ));
    }

    let current_new = Arc::clone(&booted_new[0]);
    let stripes = current_new.load_stripes(Kind::Session).await?;
    assert!(
        stripes
            .iter()
            .all(|s| s.draining && s.limit == 10 && s.generation == 2)
    );
    assert_eq!(total_stripe_count(&current_new, Kind::Session).await?, 12);
    assert_eq!(live_record_count(&current_new, Kind::Session).await?, 12);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 12
    );

    // Phase 2: Drain below 10 (12 -> 9). Stale writer must still be rejected before and after
    // drain-exit; normal drain-exit reconciliation must preserve `(lim=10, gen=2)`.
    for key in keys.drain(..3) {
        let (_, raw) = current_new
            .json::<TestRecord>(key.clone())
            .await?
            .expect("session exists");
        current_new
            .delete_counted(Kind::Session, &key, &raw)
            .await?;
    }
    assert_eq!(total_stripe_count(&current_new, Kind::Session).await?, 9);

    assert!(matches!(
        old_auth
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_before_exit".into(),
                &rec("stale_before_exit", future),
                17
            )
            .await,
        Err(Error::Conflict(_))
    ));
    let still_draining = current_new.load_stripes(Kind::Session).await?;
    assert!(
        still_draining
            .iter()
            .all(|s| s.draining && s.limit == 10 && s.generation == 2)
    );

    let replacement = "auth/v1/session/drain_exit_replacement".to_owned();
    current_new
        .create_counted(
            Kind::Session,
            replacement.clone(),
            &rec("drain_exit_replacement", future),
            10,
        )
        .await?;
    keys.push(replacement);
    let after_exit = current_new.load_stripes(Kind::Session).await?;
    assert!(
        after_exit
            .iter()
            .all(|s| !s.draining && s.limit == 10 && s.generation == 2)
    );
    assert!(matches!(
        booted_new[1]
            .create_counted(
                Kind::Session,
                "auth/v1/session/peer_over_10".into(),
                &rec("peer_over_10", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        old_auth
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_after_exit".into(),
                &rec("stale_after_exit", future),
                17
            )
            .await,
        Err(Error::Conflict(_))
    ));

    // Phase 3: Raise limit back to 17 (`epoch=3`). BOTH `current_new` (`lim=10, gen=2`) AND
    // `old_auth` (`lim=17, gen=1` — same numeric limit, stale generation!) MUST be rejected.
    let raised = Authority::new(table.into_client(), test_cfg_with_epoch(17, 4, 4, 3)).await?;
    assert_eq!(raised.policy_generation(), 3);
    assert!(matches!(
        current_new
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_gen2".into(),
                &rec("stale_gen2", future),
                10
            )
            .await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        old_auth
            .create_counted(
                Kind::Session,
                "auth/v1/session/stale_gen1_same_limit".into(),
                &rec("stale_gen1_same_limit", future),
                17
            )
            .await,
        Err(Error::Conflict(_))
    ));
    let eleventh = "auth/v1/session/gen3_eleventh".to_owned();
    raised
        .create_counted(
            Kind::Session,
            eleventh.clone(),
            &rec("gen3_eleventh", future),
            17,
        )
        .await?;
    keys.push(eleventh);
    assert_eq!(total_stripe_count(&raised, Kind::Session).await?, 11);
    assert_eq!(live_record_count(&raised, Kind::Session).await?, 11);

    // Phase 4: Overlapping startups racing with obsolete (epoch=2), conflicting same-epoch
    // (epoch=3 with differing credential/flow limits), and intended authoritative (epoch=4,
    // changing Session, shared Credential/DavCredential, and Flow simultaneously) configurations.
    // Obsolete and conflicting publishers MUST fail closed; every authoritative boot succeeds;
    // the final durable policy across ALL 4 families MUST be deterministically (12, 7, 7, 5) at
    // generation 4.
    let boot_specs: [(&str, u64, u64, u64, u64, bool); 6] = [
        ("obsolete_epoch2_a", 10, 4, 4, 2, false),
        ("conflicting_epoch3_a", 17, 6, 3, 3, false),
        ("intended_epoch4_a", 12, 7, 5, 4, true),
        ("obsolete_epoch2_b", 10, 2, 2, 2, false),
        ("intended_epoch4_b", 12, 7, 5, 4, true),
        ("conflicting_epoch3_b", 15, 4, 4, 3, false),
    ];
    let mut mixed_handles = Vec::new();
    for (label, s_lim, c_lim, f_lim, epoch, should_succeed) in boot_specs {
        let client = table.into_client();
        mixed_handles.push(tokio::spawn(async move {
            let res = Authority::new(client, test_cfg_with_epoch(s_lim, c_lim, f_lim, epoch)).await;
            (label, should_succeed, res)
        }));
    }
    let mut authoritative_boots = Vec::new();
    for handle in mixed_handles {
        let (label, should_succeed, res) = handle.await.expect("mixed boot task panicked");
        if should_succeed {
            let auth = res.unwrap_or_else(|e| panic!("{label} must succeed: {e:?}"));
            assert_eq!(auth.policy_generation(), 4, "{label} must adopt gen=4");
            authoritative_boots.push(auth);
        } else {
            let err = res
                .err()
                .unwrap_or_else(|| panic!("{label} must be rejected fail-closed"));
            assert!(
                matches!(err, Error::Conflict(_)),
                "{label} must fail closed with Conflict, got: {err:?}"
            );
        }
    }
    assert_eq!(authoritative_boots.len(), 2);

    // Verify ALL 4 families transitioned atomically to the exact intended durable policy,
    // including Credential and DavCredential sharing `max_credentials = 7`.
    for (kind, expected_limit) in [
        (Kind::Session, 12u64),
        (Kind::Credential, 7u64),
        (Kind::DavCredential, 7u64),
        (Kind::Flow, 5u64),
    ] {
        let stripes = authoritative_boots[0].load_stripes(kind).await?;
        let policy = durable_policy(&stripes)?.expect("consistent durable policy");
        assert_eq!(policy.limit, expected_limit, "kind {kind:?} limit mismatch");
        assert_eq!(policy.generation, 4, "kind {kind:?} generation mismatch");
        assert!(!policy.draining, "kind {kind:?} should not be draining");
    }

    // Subsequent obsolete (epoch=3) and conflicting same-epoch (epoch=4 with different limits)
    // boots MUST also fail closed without mutating any family.
    assert!(matches!(
        Authority::new(table.into_client(), test_cfg_with_epoch(17, 4, 4, 3)).await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        Authority::new(table.into_client(), test_cfg_with_epoch(12, 9, 5, 4)).await,
        Err(Error::Conflict(_))
    ));

    // Stale `raised` (gen=3) MUST be fenced off across ALL families (including Credential,
    // DavCredential, and Flow), while a freshly booted `open_readonly` learns the coherent
    // `(12, 7, 5, epoch=4)` policy and admits both Credential and DavCredential writes.
    for (kind, key, old_lim) in [
        (Kind::Session, "auth/v1/session/stale_gen3_s", 17u64),
        (Kind::Credential, "auth/v1/credential/stale_gen3_c", 4u64),
        (
            Kind::DavCredential,
            "auth/v1/davcredential/stale_gen3_d",
            4u64,
        ),
        (Kind::Flow, "auth/v1/flow/stale_gen3_f", 4u64),
    ] {
        assert!(matches!(
            raised
                .create_counted(kind, key.into(), &rec("stale_gen3", future), old_lim)
                .await,
            Err(Error::Conflict(_))
        ));
    }

    let ro = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(ro.policy_generation(), 4);
    assert_eq!(ro.config.limits.policy_epoch, 4);
    assert_eq!(ro.config.limits.max_sessions, 12);
    assert_eq!(ro.config.limits.max_credentials, 7);
    assert_eq!(ro.config.limits.max_flows, 5);
    ro.create_counted(
        Kind::Credential,
        "auth/v1/credential/ro_gen4_cred".into(),
        &rec("ro_gen4_cred", future),
        ro.config.limits.max_credentials,
    )
    .await?;
    ro.create_counted(
        Kind::DavCredential,
        "auth/v1/davcredential/ro_gen4_dav".into(),
        &rec("ro_gen4_dav", future),
        ro.config.limits.max_credentials,
    )
    .await?;

    assert_eq!(total_stripe_count(&raised, Kind::Session).await?, 11);
    assert_eq!(live_record_count(&raised, Kind::Session).await?, 11);
    assert_eq!(total_stripe_count(&raised, Kind::Credential).await?, 1);
    assert_eq!(total_stripe_count(&raised, Kind::DavCredential).await?, 1);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 11 + 2
    );
    Ok(())
}

#[tokio::test]
async fn incompatible_existing_state_is_refused_at_initialization() -> Result<()> {
    let future = crate::now()? + 3600;

    // Case 1: Existing MASTER + legacy singleton `auth/v1/counters` + legacy session (0 stripes).
    {
        let table = Arc::new(ShardedMemTable::default());
        let auth_table = AuthTable::new(
            table.into_client(),
            crate::table_store::AuthTableKind::Sessions,
        );
        let mut master = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
        master.extend_from_slice(&[7u8; 32]);
        auth_table.save(MASTER, &master)?;
        auth_table.save("auth/v1/counters", br#"{"sessions":1}"#)?;
        auth_table.save(
            "auth/v1/session/legacy_1",
            &encode(&rec("legacy_1", future))?,
        )?;

        let err = Authority::new(table.into_client(), test_cfg(10, 4, 4))
            .await
            .err()
            .expect("legacy layout without counter stripes must be refused");
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
    }

    // Case 2: Existing MASTER + partial stripe set (missing one stripe row).
    {
        let table = Arc::new(ShardedMemTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        table.delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(stripe_pk(Kind::Session, 0)),
                sk: Some(KeyScalar::String("v1".to_owned())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let err = Authority::new(table.into_client(), test_cfg(10, 4, 4))
            .await
            .err()
            .expect("incomplete stripe set must be refused");
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
    }

    // Case 3: Existing MASTER + pre-hard-cut stripe row missing `lim`/`draining` attributes.
    {
        let table = Arc::new(ShardedMemTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        table.put_item(&PutItemReq {
            table_id,
            item: BTreeMap::from([
                (
                    "pk".to_owned(),
                    AttributeValue::S(stripe_pk(Kind::Session, 0)),
                ),
                ("sk".to_owned(), AttributeValue::S("v1".to_owned())),
                ("cnt".to_owned(), AttributeValue::N("0".to_owned())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let err = Authority::new(table.into_client(), test_cfg(10, 4, 4))
            .await
            .err()
            .expect("stripe missing lim/draining metadata must be refused");
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
    }

    // Case 3b: Existing MASTER + stripe row missing `policy_gen` metadata.
    {
        let table = Arc::new(ShardedMemTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        table.put_item(&PutItemReq {
            table_id,
            item: BTreeMap::from([
                (
                    "pk".to_owned(),
                    AttributeValue::S(stripe_pk(Kind::Session, 0)),
                ),
                ("sk".to_owned(), AttributeValue::S("v1".to_owned())),
                ("cnt".to_owned(), AttributeValue::N("0".to_owned())),
                ("lim".to_owned(), AttributeValue::N("10".to_owned())),
                ("draining".to_owned(), AttributeValue::N("0".to_owned())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let err = Authority::new(table.into_client(), test_cfg(10, 4, 4))
            .await
            .err()
            .expect("stripe missing policy_gen metadata must be refused");
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
    }

    // Case 3c: Divergent Credential vs DavCredential limits at the same generation.
    {
        let table = Arc::new(ShardedMemTable::default());
        let _auth = Authority::new(table.into_client(), test_cfg(10, 4, 4)).await?;
        let table_id = table.session_table_id()?;
        for s in 0..COUNTER_STRIPES {
            table.put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    (
                        "pk".to_owned(),
                        AttributeValue::S(stripe_pk(Kind::DavCredential, s)),
                    ),
                    ("sk".to_owned(), AttributeValue::S("v1".to_owned())),
                    ("cnt".to_owned(), AttributeValue::N("0".to_owned())),
                    ("lim".to_owned(), AttributeValue::N("9".to_owned())),
                    ("draining".to_owned(), AttributeValue::N("0".to_owned())),
                    (
                        "policy_gen".to_owned(),
                        AttributeValue::N(INITIAL_POLICY_GENERATION.to_string()),
                    ),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        assert!(matches!(
            Authority::new(table.into_client(), test_cfg(10, 4, 4)).await,
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            Authority::open_readonly(table.into_client(), loopback_cfg()).await,
            Err(Error::Corruption(_))
        ));
    }

    // Case 4: Orphaned counter stripe present without MASTER.
    {
        let table = Arc::new(ShardedMemTable::default());
        let auth_table = AuthTable::new(
            table.into_client(),
            crate::table_store::AuthTableKind::Sessions,
        );
        auth_table.apply_with_counters(
            &[CounterStripeUpdate::init(
                stripe_pk(Kind::Session, 0),
                10,
                INITIAL_POLICY_GENERATION,
            )],
            &[],
        )?;

        let err = Authority::new(table.into_client(), test_cfg(10, 4, 4))
            .await
            .err()
            .expect("counter stripes without MASTER must be refused");
        assert!(
            matches!(err, Error::Corruption(_)),
            "unexpected error: {err:?}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn outcome_unknown_and_errors_leave_zero_orphaned_or_unaccounted_records() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(table.into_client(), test_cfg(4, 4, 4)).await?;
    let future = crate::now()? + 3600;

    let k1 = "auth/v1/credential/c1".to_owned();
    let r1 = TestRecord {
        id: "c1".into(),
        expires: future,
    };
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
        .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    let k2 = "auth/v1/credential/c2".to_owned();
    let r2 = TestRecord {
        id: "c2".into(),
        expires: future,
    };
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(auth.json::<TestRecord>(k2.clone()).await?.is_none());
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::BackendErrorBeforeCommit);
    assert!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await
            .is_err()
    );
    assert!(matches!(
        auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);

    let (_, raw1) = auth.json::<TestRecord>(k1.clone()).await?.unwrap();
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 0);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 0);

    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 0);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS
    );
    Ok(())
}

#[test]
fn stripe_caps_and_reconcile_preserve_exact_totals() -> Result<()> {
    for limit in [0u64, 1, 2, 5, 16, 17, 64, 100] {
        let active = active_stripes(limit);
        let cap_sum: u64 = (0..COUNTER_STRIPES)
            .map(|s| stripe_cap(limit, active, s))
            .sum();
        assert_eq!(cap_sum, limit);
    }

    let make_stripes =
        |counts: [u64; COUNTER_STRIPES], old_limit: u64, draining: bool, generation: u64| {
            counts.map(|count| CounterStripeState {
                count,
                limit: old_limit,
                draining,
                generation,
            })
        };

    let make_all = |session_counts: [u64; COUNTER_STRIPES],
                    old_limit: u64,
                    draining: bool,
                    generation: u64| {
        [
            make_stripes(session_counts, old_limit, draining, generation),
            make_stripes([0; COUNTER_STRIPES], 4, false, generation),
            make_stripes([0; COUNTER_STRIPES], 4, false, generation),
            make_stripes([0; COUNTER_STRIPES], 4, false, generation),
            make_stripes(
                [0; COUNTER_STRIPES],
                AuthSessionLimits::default().max_static_keys,
                false,
                generation,
            ),
        ]
    };

    for (initial_all, new_session_limit, new_cred_limit, new_flow_limit, target_epoch) in [
        (
            make_all(
                [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                16,
                false,
                1,
            ),
            10u64,
            6u64,
            5u64,
            2u64,
        ),
        (
            make_all(
                [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
                16,
                false,
                1,
            ),
            12u64,
            4u64,
            4u64,
            2u64,
        ),
        (
            make_all([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4], 4, true, 2),
            4u64,
            4u64,
            4u64,
            2u64,
        ),
        (
            make_all(
                [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                16,
                false,
                1,
            ),
            0u64,
            4u64,
            4u64,
            2u64,
        ),
        (
            make_all([0; COUNTER_STRIPES], 16, true, 3),
            0u64,
            4u64,
            4u64,
            4u64,
        ),
    ] {
        let policy = durable_policy_set(&initial_all)?.expect("consistent test policy");
        let limits = AuthSessionLimits {
            max_sessions: new_session_limit,
            max_credentials: new_cred_limit,
            max_flows: new_flow_limit,
            policy_epoch: target_epoch,
            ..AuthSessionLimits::default()
        };
        let (target_gen, updates) = plan_policy_transition(&initial_all, policy, &limits)?;
        assert_eq!(target_gen, target_epoch);
        assert_eq!(updates.len(), Kind::ALL.len() * COUNTER_STRIPES);
        let mut pks = BTreeSet::new();
        let mut after_all = initial_all;
        for update in &updates {
            let CounterStripeUpdate::Reconcile {
                pk,
                expected,
                target,
            } = update
            else {
                panic!("expected Reconcile update");
            };
            assert!(pks.insert(pk.clone()));
            let (kind, idx) = Kind::ALL
                .into_iter()
                .find_map(|k| {
                    (0..COUNTER_STRIPES)
                        .find(|&s| stripe_pk(k, s) == *pk)
                        .map(|s| (k, s))
                })
                .unwrap();
            assert_eq!(*expected, initial_all[kind.index()][idx]);
            after_all[kind.index()][idx] = *target;
        }
        let after_policy = durable_policy_set(&after_all)?.expect("coherent after policy");
        assert_eq!(after_policy.generation, target_epoch);
        assert!(after_policy.matches_limits(&limits));
        for kind in Kind::ALL {
            let total = sum_stripes(&after_all[kind.index()])?;
            assert_eq!(sum_stripes(&initial_all[kind.index()])?, total);
            assert!(is_valid_for_policy(
                &after_all[kind.index()],
                kind.limit(&limits),
                target_gen,
                total
            ));
        }
    }

    // Obsolete policy_epoch and conflicting limits at the current epoch fail closed.
    let current_all = make_all([0; COUNTER_STRIPES], 16, false, 3);
    let current_policy = durable_policy_set(&current_all)?.expect("consistent policy");
    let obsolete_limits = AuthSessionLimits {
        max_sessions: 10,
        max_credentials: 4,
        max_flows: 4,
        policy_epoch: 2,
        ..AuthSessionLimits::default()
    };
    assert!(matches!(
        plan_policy_transition(&current_all, current_policy, &obsolete_limits),
        Err(Error::Conflict(_))
    ));
    let conflicting_same_epoch = AuthSessionLimits {
        max_sessions: 16,
        max_credentials: 8,
        max_flows: 4,
        policy_epoch: 3,
        ..AuthSessionLimits::default()
    };
    assert!(matches!(
        plan_policy_transition(&current_all, current_policy, &conflicting_same_epoch),
        Err(Error::Conflict(_))
    ));
    let mut divergent_cred = current_all;
    divergent_cred[Kind::DavCredential.index()] = make_stripes([0; COUNTER_STRIPES], 9, false, 3);
    assert!(matches!(
        durable_policy_set(&divergent_cred),
        Err(Error::Corruption(_))
    ));

    // Drain-exit reconciliation preserves `(limit, generation)` and rejects stale callers.
    let draining = make_stripes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3], 4, true, 2);
    assert!(matches!(
        plan_drain_exit(Kind::Session, &draining, 16, 1),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        plan_drain_exit(Kind::Session, &draining, 4, 1),
        Err(Error::Conflict(_))
    ));
    let exit_updates = plan_drain_exit(Kind::Session, &draining, 4, 2)?;
    assert_eq!(exit_updates.len(), COUNTER_STRIPES);
    let mut after_exit = draining;
    for update in &exit_updates {
        let CounterStripeUpdate::Reconcile { pk, target, .. } = update else {
            panic!("expected Reconcile update");
        };
        let idx = (0..COUNTER_STRIPES)
            .find(|&s| stripe_pk(Kind::Session, s) == *pk)
            .unwrap();
        after_exit[idx] = *target;
    }
    assert!(is_valid_for_policy(&after_exit, 4, 2, 3));
    Ok(())
}

#[tokio::test]
async fn open_readonly_learns_durable_policy_admits_writes_and_fences_stale_gateways() -> Result<()>
{
    let table = Arc::new(ShardedMemTable::default());
    let writer = Authority::new(table.into_client(), test_cfg(10, 6, 4)).await?;
    assert_eq!(writer.policy_generation(), 1);

    // Stateless gateway boots via `open_readonly` with different local default limits (4096).
    // It must NOT write to `_gamja.auth.sessions`, must adopt the durable `(limit=6, gen=1)`
    // policy, and must admit legitimate credential writes up to the durable quota.
    let writes_before = table.next_tx_id.load(Ordering::SeqCst);
    let gw = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(table.next_tx_id.load(Ordering::SeqCst), writes_before);
    assert_eq!(gw.policy_generation(), 1);
    assert_eq!(gw.config.limits.max_credentials, 6);

    let future = crate::now()? + 3600;
    gw.create_counted(
        Kind::Credential,
        "auth/v1/credential/gw_admit_1".into(),
        &rec("gw_admit_1", future),
        gw.config.limits.max_credentials,
    )
    .await?;
    assert_eq!(total_stripe_count(&writer, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&writer, Kind::Credential).await?, 1);

    // Credential authority restarts with a lowered credential quota (6 -> 3, epoch=2), advancing
    // cluster policy_gen from 1 -> 2.
    let writer_v2 = Authority::new(table.into_client(), test_cfg_with_epoch(10, 3, 4, 2)).await?;
    assert_eq!(writer_v2.policy_generation(), 2);

    // The already-running `open_readonly` gateway still holds `(limit=6, gen=1)` and MUST be
    // fenced off fail-closed on admission without mutating the durable policy.
    assert!(matches!(
        gw.create_counted(
            Kind::Credential,
            "auth/v1/credential/gw_stale".into(),
            &rec("gw_stale", future),
            gw.config.limits.max_credentials,
        )
        .await,
        Err(Error::Conflict(_))
    ));
    let stripes = writer_v2.load_stripes(Kind::Credential).await?;
    assert!(
        stripes
            .iter()
            .all(|s| s.limit == 3 && s.generation == 2 && !s.draining)
    );

    // A newly booted `open_readonly` gateway learns `(limit=3, gen=2)` without writing and
    // admits legitimate writes under the new policy.
    let writes_before_v2 = table.next_tx_id.load(Ordering::SeqCst);
    let gw_v2 = Authority::open_readonly(table.into_client(), loopback_cfg()).await?;
    assert_eq!(table.next_tx_id.load(Ordering::SeqCst), writes_before_v2);
    assert_eq!(gw_v2.policy_generation(), 2);
    assert_eq!(gw_v2.config.limits.max_credentials, 3);
    gw_v2
        .create_counted(
            Kind::Credential,
            "auth/v1/credential/gw_admit_2".into(),
            &rec("gw_admit_2", future),
            gw_v2.config.limits.max_credentials,
        )
        .await?;
    assert_eq!(total_stripe_count(&writer_v2, Kind::Credential).await?, 2);
    assert_eq!(live_record_count(&writer_v2, Kind::Credential).await?, 2);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 2
    );
    Ok(())
}

fn static_key_cfg(max_static_keys: u64, policy_epoch: u64) -> Config {
    let mut cfg = test_cfg_with_epoch(16, 16, 16, policy_epoch);
    cfg.limits.max_static_keys = max_static_keys;
    cfg
}

fn static_key_req(name: &str) -> crate::static_key::CreateStaticKeyRequest {
    crate::static_key::CreateStaticKeyRequest {
        name: name.to_owned(),
        description: "multi-shard counter test".to_owned(),
        namespace: None,
        role_arn: None,
        policy_json: Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bench/*"}]}"#
                .to_owned(),
        ),
        expires_at: None,
    }
}

#[tokio::test]
async fn multi_shard_concurrent_static_key_creation_enforces_exact_quota_without_singleton_counter()
-> Result<()> {
    let limit = 24u64;
    let workers = 8usize;
    let per_worker = 5usize;
    let total_attempts = workers * per_worker;
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(
        table.into_client(),
        static_key_cfg(limit, INITIAL_POLICY_GENERATION),
    )
    .await?;

    let mut handles = Vec::with_capacity(workers);
    for worker in 0..workers {
        let auth = Arc::clone(&auth);
        handles.push(tokio::spawn(async move {
            let mut created = Vec::new();
            let mut exhausted = 0usize;
            for seq in 0..per_worker {
                match auth
                    .create_static_key_as_root(static_key_req(&format!(
                        "key-w{worker:02}-s{seq:02}"
                    )))
                    .await
                {
                    Ok(key) => created.push(key.access_key),
                    Err(Error::ResourceExhausted(msg))
                        if msg.contains("authority record limit reached") =>
                    {
                        exhausted += 1;
                    }
                    Err(other) => return Err(other),
                }
            }
            Ok::<(Vec<String>, usize), Error>((created, exhausted))
        }));
    }

    let mut created = Vec::new();
    let mut exhausted = 0usize;
    for handle in handles {
        let (keys, rej) = handle.await.unwrap()?;
        created.extend(keys);
        exhausted += rej;
    }

    assert_eq!(created.len(), limit as usize);
    assert_eq!(exhausted, total_attempts - limit as usize);
    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);

    let static_stripe_writes: BTreeMap<String, usize> = table
        .counter_row_writes
        .lock()
        .iter()
        .filter(|(pk, _)| pk.starts_with("cnt:static:"))
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    assert!(
        static_stripe_writes.len() >= 8,
        "expected static-key increments distributed across stripes, got {static_stripe_writes:?}"
    );
    let touched_shards: BTreeSet<usize> = static_stripe_writes
        .keys()
        .map(|pk| ShardedMemTable::shard_for_pk(pk))
        .collect();
    assert!(
        touched_shards.len() >= 2,
        "expected static-key counter writes across multiple shards, got {touched_shards:?}"
    );

    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, limit);
    assert_eq!(live_record_count(&auth, Kind::StaticKey).await?, limit);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + limit as usize
    );
    Ok(())
}

#[tokio::test]
async fn static_key_counted_creation_handles_conflicts_and_unknown_outcomes() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(
        table.into_client(),
        static_key_cfg(8, INITIAL_POLICY_GENERATION),
    )
    .await?;

    let key1 = "auth/v1/static/AKIA0000000000000001".to_owned();
    let rec1 = rec("static-1", 0);
    auth.create_counted(Kind::StaticKey, key1.clone(), &rec1, 8)
        .await?;
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 1);

    // Duplicate key must fail with Conflict without double-counting.
    assert!(matches!(
        auth.create_counted(Kind::StaticKey, key1.clone(), &rec1, 8)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::StaticKey).await?, 1);

    // OutcomeUnknown before commit must return OutcomeUnknown with zero residual record/count.
    let key_before = "auth/v1/static/AKIA0000000000000002".to_owned();
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.create_counted(Kind::StaticKey, key_before.clone(), &rec("before", 0), 8)
            .await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(auth.load(key_before, MAX_RECORD).await?.is_none());
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::StaticKey).await?, 1);

    // OutcomeUnknown after commit must reconcile idempotently to Ok(()) with exact count.
    let key_after = "auth/v1/static/AKIA0000000000000003".to_owned();
    let rec_after = rec("after", 0);
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    auth.create_counted(Kind::StaticKey, key_after.clone(), &rec_after, 8)
        .await?;
    assert!(auth.load(key_after, MAX_RECORD).await?.is_some());
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 2);
    assert_eq!(live_record_count(&auth, Kind::StaticKey).await?, 2);

    // Backend error before commit leaves zero residual record/count.
    let key_err = "auth/v1/static/AKIA0000000000000004".to_owned();
    table.set_next_fault(InjectedTransactFault::BackendErrorBeforeCommit);
    assert!(
        auth.create_counted(Kind::StaticKey, key_err.clone(), &rec("err", 0), 8)
            .await
            .is_err()
    );
    assert!(auth.load(key_err, MAX_RECORD).await?.is_none());
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 2);
    assert_eq!(live_record_count(&auth, Kind::StaticKey).await?, 2);
    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 2
    );
    Ok(())
}

#[tokio::test]
async fn static_key_durable_counts_survive_restart_failover_policy_transition_and_cleanup()
-> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(
        table.into_client(),
        static_key_cfg(8, INITIAL_POLICY_GENERATION),
    )
    .await?;

    let mut created_keys = Vec::new();
    for idx in 0..6 {
        let created = auth
            .create_static_key_as_root(static_key_req(&format!("pre-restart-{idx}")))
            .await?;
        created_keys.push(created.access_key);
    }
    assert_eq!(total_stripe_count(&auth, Kind::StaticKey).await?, 6);

    // Restart on the same 4-shard store: durable count persists and exact cap is enforced.
    let restarted = Authority::new(
        table.into_client(),
        static_key_cfg(8, INITIAL_POLICY_GENERATION),
    )
    .await?;
    assert_eq!(total_stripe_count(&restarted, Kind::StaticKey).await?, 6);
    for idx in 0..2 {
        let created = restarted
            .create_static_key_as_root(static_key_req(&format!("post-restart-{idx}")))
            .await?;
        created_keys.push(created.access_key);
    }
    assert!(matches!(
        restarted
            .create_static_key_as_root(static_key_req("over-limit-restart"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(total_stripe_count(&restarted, Kind::StaticKey).await?, 8);
    assert_eq!(
        table.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS + 8
    );

    // Primary -> Follower failover across all 4 shards.
    let promoted = table.promote_follower();
    let failover = Authority::new(
        promoted.into_client(),
        static_key_cfg(8, INITIAL_POLICY_GENERATION),
    )
    .await?;
    assert_eq!(total_stripe_count(&failover, Kind::StaticKey).await?, 8);
    assert_eq!(live_record_count(&failover, Kind::StaticKey).await?, 8);
    assert!(matches!(
        failover
            .create_static_key_as_root(static_key_req("over-limit-failover"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    for ak in &created_keys {
        assert!(failover.signing_session(ak).await?.is_some());
    }

    // Advance policy_epoch to raise max_static_keys (8 -> 10) and verify open_readonly learns it.
    let raised = Authority::new(promoted.into_client(), static_key_cfg(10, 2)).await?;
    assert_eq!(raised.policy_generation(), 2);
    let ro = Authority::open_readonly(promoted.into_client(), loopback_cfg()).await?;
    assert_eq!(ro.policy_generation(), 2);
    assert_eq!(ro.config.limits.max_static_keys, 10);
    for idx in 0..2 {
        let created = raised
            .create_static_key_as_root(static_key_req(&format!("post-raise-{idx}")))
            .await?;
        created_keys.push(created.access_key);
    }
    assert!(matches!(
        raised
            .create_static_key_as_root(static_key_req("over-limit-raised"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Lower max_static_keys (10 -> 4, epoch 3) while 10 exist -> draining fail-closed & stale fence.
    let lowered = Authority::new(promoted.into_client(), static_key_cfg(4, 3)).await?;
    assert_eq!(lowered.policy_generation(), 3);
    assert!(matches!(
        lowered
            .create_static_key_as_root(static_key_req("draining-blocked"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        ro.create_static_key_as_root(static_key_req("stale-ro-blocked"))
            .await,
        Err(Error::Conflict(_))
    ));

    // Clean up every created static key via delete_counted and verify exact zero residual records.
    for ak in &created_keys {
        let storage_key = crate::static_key::static_storage_key(ak)?;
        let raw = lowered
            .load(storage_key.clone(), MAX_RECORD)
            .await?
            .expect("created static key must exist");
        lowered
            .delete_counted(Kind::StaticKey, &storage_key, &raw)
            .await?;
    }
    assert_eq!(total_stripe_count(&lowered, Kind::StaticKey).await?, 0);
    assert_eq!(live_record_count(&lowered, Kind::StaticKey).await?, 0);
    assert_eq!(promoted.legacy_counter_touches.load(Ordering::Acquire), 0);
    assert_eq!(
        promoted.assert_replica_parity_and_row_count()?,
        EXPECTED_BASE_ROWS
    );
    Ok(())
}
