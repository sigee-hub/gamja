//! Multi-shard partitioning for `BatchGetItem`, `BatchWriteItem`, `TransactWriteItems`, and 2PC.
//!
//! All cross-shard transactions flow through the single canonical
//! [`transport::table_2pc::Table2pcCoordinator`] SSOT, and `CommitTransactReq`/`AbortTransactReq`
//! route deterministically in `O(1)` via `shard_for_table(req.table_id)`.
#![forbid(unsafe_code)]

use super::table::MicroStoreTableRouter;
use crate::table_runtime::TableRuntime;
use contracts::table::*;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::table_2pc::{
    ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver, extract_transact_action_key,
};

#[derive(Default)]
struct ShardReads {
    by_table: BTreeMap<TableId, u32>,
    ports: BTreeMap<u32, Arc<dyn TablePort>>,
}

impl batch_read::BatchRoute for ShardReads {
    type Target = u32;
    type Failure = Error;
    fn error(error: Error) -> Error {
        error
    }
    fn target(&self, table: TableId, _: &TableKey) -> Result<u32> {
        self.by_table.get(&table).copied().ok_or(Error::NotFound)
    }
    fn port(&self, id: u32) -> Result<Arc<dyn TablePort>> {
        self.ports.get(&id).cloned().ok_or(Error::NotFound)
    }
    fn refresh(&self, _: TableId) -> Result<()> {
        // The upstream directory owner must re-route partition moves.
        Err(Error::Conflict(PARTITION_OUT_OF_SPLIT_RANGE.into()))
    }
}

type ShardWriteGroup = (Arc<TableRuntime>, Vec<BatchWriteTableOps>);

struct MicroStoreTx2pcResolver<'a>(&'a MicroStoreTableRouter);

impl Tx2pcResolver for MicroStoreTx2pcResolver<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut out = Vec::with_capacity(req.items.len());

        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let shard = self
                .0
                .shard_for_table(table_id)
                .map_err(Tx2pcError::Request)?;
            let eng = self
                .0
                .resolve_shard_engine(&shard)
                .map_err(Tx2pcError::Request)?;
            let schema = eng
                .get_table_schema(table_id)
                .map_err(Tx2pcError::Request)?;
            let key = extract_transact_action_key(action, &schema)
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let composite = key
                .encode_composite_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            if !seen_keys.insert((table_id, composite)) {
                return Err(Tx2pcError::Validation(
                    "Transaction request cannot include multiple operations on one item".into(),
                ));
            }
            let port: Arc<dyn TablePort> = self.0.table_port_for_runtime(eng);
            out.push(ResolvedTxAction {
                index,
                table_id,
                partition_id: self.0.config.partition_id,
                participant_key: (shard.shard_id as u64, 0),
                port,
            });
        }
        Ok(out)
    }
}

impl MicroStoreTableRouter {
    pub(super) fn batch_get_sharded(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        req.validate()?;
        let mut routes = ShardReads::default();
        for entry in &req.tables {
            if routes.by_table.contains_key(&entry.table_id) {
                continue;
            }
            let shard = self.shard_for_table(entry.table_id)?;
            routes.by_table.insert(entry.table_id, shard.shard_id);
            if let std::collections::btree_map::Entry::Vacant(port) =
                routes.ports.entry(shard.shard_id)
            {
                port.insert(self.table_port_for_runtime(self.resolve_shard_engine(&shard)?));
            }
        }
        if routes.ports.len() == 1
            && let Some(port) = routes.ports.values().next()
        {
            return port.batch_get(req);
        }
        let mut max_item_bytes = MAX_ITEM_BYTES;
        for table in routes.by_table.keys() {
            max_item_bytes = max_item_bytes.max(self.get_table_schema(*table)?.max_item_bytes());
        }
        batch_read::collect(req, max_item_bytes, &routes).map(|(reply, _)| reply)
    }

    pub(super) fn batch_write_sharded(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let mut by_shard: BTreeMap<u32, ShardWriteGroup> = BTreeMap::new();
        for entry in &req.tables {
            let shard = self.shard_for_table(entry.table_id)?;
            let eng = self.resolve_shard_engine(&shard)?;
            by_shard
                .entry(shard.shard_id)
                .or_insert_with(|| (eng, Vec::new()))
                .1
                .push(entry.clone());
        }
        if by_shard.len() == 1
            && let Some((eng, _)) = by_shard.values().next()
        {
            return self
                .table_port_for_runtime(Arc::clone(eng))
                .batch_write(req);
        }
        let mut unprocessed = Vec::new();
        for (_, (eng, tables)) in by_shard {
            let sub_resp = self
                .table_port_for_runtime(eng)
                .batch_write(&BatchWriteReq { tables })?;
            unprocessed.extend(sub_resp.unprocessed);
        }
        Ok(BatchWriteResp { unprocessed })
    }

    pub(super) fn transact_write_sharded(
        &self,
        req: &TransactWriteReq,
    ) -> Result<TransactWriteResp> {
        let resolver = MicroStoreTx2pcResolver(self);
        Table2pcCoordinator::execute_with_limit(&resolver, req, MAX_PLATFORM_ITEM_BYTES)
            .map_err(Tx2pcError::into_model_error)
    }

    pub(super) fn prepare_transact_sharded(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        self.table_port_for_table(req.action.table_id())?
            .prepare_transact_item(req)
    }

    pub(super) fn commit_transact_sharded(&self, req: &CommitTransactReq) -> Result<()> {
        req.validate()?;
        self.table_port_for_table(req.table_id)?
            .commit_transact(req)
    }

    pub(super) fn abort_transact_sharded(&self, req: &AbortTransactReq) -> Result<()> {
        req.validate()?;
        self.table_port_for_table(req.table_id)?.abort_transact(req)
    }
}
