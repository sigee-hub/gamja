//! Parallel key-grouped `BatchGet` and `BatchWrite` fan-out across partitions for
//! [`PooledTableClient`], preserving deterministic merge order, `unprocessed_keys` /
//! `unprocessed` aggregation, and 1-hop stale-directory retry semantics.

use super::dispatch_fanout;
use crate::client::{TableClient, table_pooled::PooledTableClient};
use contracts::table::{
    BatchGetReq, BatchGetResp, BatchWriteOp, BatchWriteReq, BatchWriteResp, BatchWriteTableOps,
    PartitionDirectorySnapshot, PartitionId, TableId, TableKey, TablePort, batch_read,
    is_partition_moved_error,
};
use model::Result;
use std::{collections::BTreeMap, sync::Arc};

fn group_and_resolve<V: Clone, Req>(
    client: &PooledTableClient,
    dir: &PartitionDirectorySnapshot,
    items: &[V],
    encode_pk: impl Fn(&V) -> Result<Vec<u8>>,
    build_req: impl Fn(Vec<V>) -> Req,
) -> Result<Vec<(Arc<TableClient>, Req)>> {
    let mut grouped: BTreeMap<PartitionId, Vec<V>> = BTreeMap::new();
    for item in items {
        let range = dir.locate(&encode_pk(item)?)?;
        grouped.entry(range.id).or_default().push(item.clone());
    }
    grouped
        .into_iter()
        .map(|(pid, values)| Ok((client.client_for_partition_id(dir, pid)?, build_req(values))))
        .collect()
}

impl batch_read::BatchRoute for PooledTableClient {
    type Target = (TableId, Option<PartitionId>);
    type Failure = model::Error;

    fn error(error: model::Error) -> model::Error {
        error
    }

    fn target(&self, table: TableId, key: &TableKey) -> Result<Self::Target> {
        let dir = self.directory_for(table)?;
        let partition = if dir.partitions.len() <= 1 {
            None
        } else {
            Some(dir.locate(&key.encode_partition_key()?)?.id)
        };
        Ok((table, partition))
    }

    fn port(&self, (table, partition): Self::Target) -> Result<Arc<dyn TablePort>> {
        let dir = self.directory_for(table)?;
        Ok(match partition {
            Some(pid) => self.client_for_partition_id(&dir, pid)?,
            None => self.single_partition_client(&dir)?,
        })
    }

    fn refresh(&self, table: TableId) -> Result<()> {
        self.refresh_directory(table).map(drop)
    }
}

fn collect_unprocessed_ops(tables: Vec<BatchWriteTableOps>) -> Vec<BatchWriteOp> {
    tables.into_iter().flat_map(|t| t.ops).collect()
}

impl PooledTableClient {
    fn execute_batch_jobs<Req, Resp, F>(
        &self,
        table_id: TableId,
        jobs: Vec<(Arc<TableClient>, Req)>,
        allow_retry: bool,
        rpc: F,
    ) -> Result<Vec<(Req, Result<Resp>)>>
    where
        Req: Send + 'static,
        Resp: Send + 'static,
        F: Fn(&TableClient, &Req) -> Result<Resp> + Send + Sync + 'static,
    {
        let mut outcomes = dispatch_fanout(jobs, move |(client, req)| {
            let res = rpc(&client, &req);
            (req, res)
        })?;
        let mut moved = 0usize;
        let mut first_moved_idx = None;
        for idx in 0..outcomes.len() {
            match &outcomes[idx].1 {
                Ok(_) => {}
                Err(err) if allow_retry && is_partition_moved_error(err) => {
                    moved += 1;
                    first_moved_idx.get_or_insert(idx);
                }
                Err(_) => {
                    return outcomes.swap_remove(idx).1.map(|_| Vec::new());
                }
            }
        }
        if moved == outcomes.len()
            && let Some(idx) = first_moved_idx
        {
            return outcomes.swap_remove(idx).1.map(|_| Vec::new());
        }
        if moved > 0 {
            let _ = self.refresh_directory(table_id)?;
        }
        Ok(outcomes)
    }

    pub(in crate::client::table_pooled) fn execute_batch_get(
        &self,
        req: &BatchGetReq,
    ) -> Result<BatchGetResp> {
        batch_read::collect(req, self.max_item_bytes(), self).map(|(reply, _)| reply)
    }

    pub(in crate::client::table_pooled) fn execute_batch_write(
        &self,
        req: &BatchWriteReq,
    ) -> Result<BatchWriteResp> {
        let mut unprocessed = Vec::new();
        for entry in req.tables.iter().filter(|e| !e.ops.is_empty()) {
            let ops = self.batch_write_table(entry, Self::MAX_MOVED_RETRIES)?;
            if !ops.is_empty() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: entry.table_id,
                    ops,
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn batch_write_table(
        &self,
        entry: &BatchWriteTableOps,
        max_retries: usize,
    ) -> Result<Vec<BatchWriteOp>> {
        let mk_req = |ops| BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: entry.table_id,
                ops,
            }],
        };
        let dir = self.directory_for(entry.table_id)?;
        let schema = if dir.partitions.len() > 1
            && entry.ops.iter().any(|o| matches!(o, BatchWriteOp::Put(_)))
        {
            Some(self.schema_for(entry.table_id)?)
        } else {
            None
        };
        let outcomes = Self::with_partition_moved_retry(
            max_retries,
            dir,
            || self.refresh_directory(entry.table_id),
            |dir, attempt| {
                let jobs = if dir.partitions.len() <= 1 {
                    vec![(
                        self.single_partition_client(dir)?,
                        mk_req(entry.ops.clone()),
                    )]
                } else {
                    group_and_resolve(
                        self,
                        dir,
                        &entry.ops,
                        |op| match op {
                            BatchWriteOp::Put(item) => {
                                let s = schema.as_ref().ok_or(model::Error::NotFound)?;
                                TableKey::from_item(item, &s.key_schema)?.encode_partition_key()
                            }
                            BatchWriteOp::Delete(key) => key.encode_partition_key(),
                        },
                        mk_req,
                    )?
                };
                self.execute_batch_jobs(entry.table_id, jobs, attempt < max_retries, |c, r| {
                    c.batch_write(r)
                })
            },
        )?;
        let mut unprocessed = Vec::new();
        for (sub_req, res) in outcomes {
            if let Ok(resp) = res {
                unprocessed.extend(collect_unprocessed_ops(resp.unprocessed));
            } else {
                for sub in sub_req.tables {
                    unprocessed.extend(self.batch_write_table(&sub, 0)?);
                }
            }
        }
        Ok(unprocessed)
    }
}
