use crate::{
    engine::TableEngine,
    test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
        get, make_item, put, simple_schema, tkey,
    },
};
use contracts::{
    storage::KvDurabilityPort,
    table::{BatchGetReq, BatchGetTableKeys, Item, TableId, TablePort, TableSchema},
};
use model::{Error, Result};
use std::sync::Arc;

// Run the competing DDL synchronously inside the barrier so the interleaving
// cannot depend on scheduling or sleeps.
struct ReplaceAtFence {
    writer: TableEngine,
    schema: TableSchema,
    replacement: Item,
}

impl KvDurabilityPort for ReplaceAtFence {
    fn read_fence(&self, scope: u64, hint: Option<&[u8]>) -> Result<()> {
        let id = self.schema.id;
        assert_eq!(scope, id.0);
        assert_eq!(
            hint,
            Some(tkey("alice", Some(1)).pk.encode_order_key()?.as_slice())
        );
        self.writer.delete_table(id)?;
        self.writer.create_table(&self.schema)?;
        put(&self.writer, id, self.replacement.clone())
    }
}

fn verify_read_phase(cluster: &K4TableCluster, follower: bool, title: &str) -> Result<()> {
    let id = TableId(42);
    let key = tkey("alice", Some(1));
    let batch = BatchGetReq {
        page_bytes: None,
        tables: vec![BatchGetTableKeys {
            table_id: id,
            keys: vec![key.clone(), tkey("missing", Some(1))],
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        }],
    };
    for (i, writer) in cluster.primary_engines.iter().enumerate() {
        let (reader, store) = if follower {
            (&cluster.follower_engines[i], &cluster.follower_stores[i])
        } else {
            (writer, &cluster.primary_stores[i])
        };
        let old = reader.get_table_schema(id)?.incarnation_fingerprint();
        let replacement = make_item("alice", 1, 1, "order", title, None, None);
        let racing = TableEngine::with_bridge(
            Arc::clone(store),
            Arc::new(ReplaceAtFence {
                writer: writer.clone(),
                schema: simple_schema(id, "orders", "pk", true),
                replacement: replacement.clone(),
            }),
            cluster.slab.clone(),
        )
        .with_schema_fences(&[(id, old)]);
        let result = get(&racing, id, key.clone(), true);
        assert!(
            matches!(&result, Err(Error::Conflict(msg)) if msg.contains("schema mismatch")),
            "{result:?}"
        );
        let stale = reader.with_schema_fences(&[(id, old)]);
        let stale_batch = stale.batch_get(&batch);
        assert!(
            matches!(stale_batch, Err(Error::Conflict(_))),
            "shard {i} follower {follower} {stale_batch:?}"
        );
        assert!(matches!(stale.table_metrics(id), Err(Error::Conflict(_))));

        let new = writer.get_table_schema(id)?.incarnation_fingerprint();
        assert_ne!(old, new);
        let current = reader.with_schema_fences(&[(id, new)]);
        assert_eq!(
            get(&current, id, key.clone(), true)?.as_ref(),
            Some(&replacement)
        );
        assert_eq!(current.table_metrics(id)?.item_count, 1);

        let _held = (1..store.limits().max_read_views)
            .map(|_| store.snapshot())
            .collect::<Result<Vec<_>>>()?;
        let response = current.batch_get(&batch)?;
        assert_eq!(response.tables[0].items, [replacement]);
        assert!(response.tables[0].unprocessed_keys.is_empty());
    }
    Ok(())
}

#[test]
fn point_reads_pin_post_fence_schema_across_restart_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("point-reads")?;
    let id = TableId(42);
    let keys = vec![vec![tkey("alice", Some(1))]; cluster.shard_count()];
    for writer in &cluster.primary_engines {
        writer.create_table(&simple_schema(id, "orders", "pk", true))?;
        put(
            writer,
            id,
            make_item("alice", 1, 1, "order", "original", None, None),
        )?;
    }
    verify_read_phase(&cluster, false, "replacement")?;
    assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
    verify_read_phase(&cluster, true, "after restart")?;
    assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
    for writer in &cluster.primary_engines {
        writer.delete_table(id)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[id], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[id], &cluster.slab)
}
