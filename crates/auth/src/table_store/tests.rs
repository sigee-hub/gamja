use super::*;
use crate::test_support::CountingMemTable;
use std::sync::{Arc, atomic::Ordering};

#[test]
fn indexed_prefix_listing_uses_primary_and_by_key_gsi_with_zero_scans() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let client = counting.into_client();
    let sessions = AuthTable::new(client, AuthTableKind::Sessions);

    for (k, v) in [
        ("auth/v1/master", b"m".as_slice()),
        ("auth/v1/session/s1", b"1".as_slice()),
        ("auth/v1/session/s2", b"2".as_slice()),
        ("auth/v1/credential/c1", b"3".as_slice()),
        ("auth/v1/static/ak1", b"4".as_slice()),
    ] {
        sessions.save(k, v)?;
    }

    // Single-partition prefix routes to primary `(pk, sk)` QueryReq.
    let sess_page = sessions.list("auth/v1/session/", None, 10)?;
    assert_eq!(
        sess_page.keys,
        vec![
            "auth/v1/session/s1".to_owned(),
            "auth/v1/session/s2".to_owned()
        ]
    );
    assert_eq!(sess_page.next_cursor, None);

    // Cross-partition `"auth/v1/"` prefix routes to GSI `by_key` with cursor pagination.
    let p1 = sessions.list("auth/v1/", None, 2)?;
    assert_eq!(
        p1.keys,
        vec![
            "auth/v1/credential/c1".to_owned(),
            "auth/v1/master".to_owned(),
        ]
    );
    assert_eq!(p1.next_cursor.as_deref(), Some("auth/v1/master"));

    let p2 = sessions.list("auth/v1/", p1.next_cursor.as_deref(), 10)?;
    assert_eq!(
        p2.keys,
        vec![
            "auth/v1/session/s1".to_owned(),
            "auth/v1/session/s2".to_owned(),
            "auth/v1/static/ak1".to_owned(),
        ]
    );
    assert_eq!(p2.next_cursor, None);

    // Empty prefix also queries GSI `by_key` without any ScanReq.
    let all = sessions.list("", None, 10)?;
    assert_eq!(all.keys.len(), 5);
    assert!(counting.query_calls.load(Ordering::Acquire) >= 4);
    assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
    Ok(())
}

#[test]
fn load_projects_val_and_handles_missing_valid_and_malformed_items() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let table = AuthTable::new(counting.into_client(), AuthTableKind::Policies);
    assert_eq!(table.load("authz/v1/ns/a")?, None);

    table.save("authz/v1/ns/a", b"payload")?;
    assert_eq!(table.load("authz/v1/ns/a")?, Some(b"payload".to_vec()));
    assert_eq!(counting.last_get_projection().as_deref(), Some("val"));
    assert_eq!(table.load("authz/v1/ns/missing")?, None);

    let table_id = table.ensure_rw()?;
    for (key, bad_val) in [
        ("authz/v1/ns/no_val", None),
        (
            "authz/v1/ns/wrong_type",
            Some(AttributeValue::S("not-bytes".to_owned())),
        ),
    ] {
        let (pk, sk) = AuthTableKind::Policies.split_key(key);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
        ]);
        if let Some(v) = bad_val {
            item.insert("val".to_owned(), v);
        }
        table.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(table.load(key), Err(Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn list_since_epoch_projects_metadata_only_and_skips_malformed_rows() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let table = AuthTable::new(counting.into_client(), AuthTableKind::Policies);
    assert!(table.list_since_epoch(0, 10)?.is_empty());

    table.apply(&[
        AuthRecordMutation::put("authz/v1/ns/a", RecordCondition::Missing, b"pa".to_vec())
            .with_epoch(1),
        AuthRecordMutation::put("authz/v1/ns/b", RecordCondition::Missing, b"pb".to_vec())
            .with_epoch(2),
        AuthRecordMutation::put("authz/v1/ns/c", RecordCondition::Missing, b"pc".to_vec())
            .with_epoch(6),
        AuthRecordMutation::put("authz/v1/ns/empty", RecordCondition::Missing, Vec::new())
            .with_epoch(7),
    ])?;
    let table_id = table.ensure_rw()?;
    for (name, epoch, full_key, val) in [
        (
            "no_key",
            3,
            None,
            Some(AttributeValue::B(b"payload".to_vec())),
        ),
        ("no_val", 4, Some("authz/v1/ns/no_val"), None),
        (
            "wrong_type",
            5,
            Some("authz/v1/ns/wrong_type"),
            Some(AttributeValue::S("not-bytes".to_owned())),
        ),
    ] {
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S("namespaces".to_owned())),
            ("sk".to_owned(), AttributeValue::S(name.to_owned())),
            (
                "epoch_bucket".to_owned(),
                AttributeValue::S("all".to_owned()),
            ),
            ("epoch".to_owned(), AttributeValue::N(epoch.to_string())),
        ]);
        if let Some(key) = full_key {
            item.insert("full_key".to_owned(), AttributeValue::S(key.to_owned()));
        }
        if let Some(val) = val {
            item.insert("val".to_owned(), val);
        }
        table.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let rows = table.list_since_epoch(1, 10)?;
    assert_eq!(
        counting.last_query_projection().as_deref(),
        Some("full_key, epoch")
    );
    assert_eq!(
        rows,
        vec![
            EpochRecord {
                key: "authz/v1/ns/b".to_owned(),
                epoch: 2,
            },
            EpochRecord {
                key: "authz/v1/ns/c".to_owned(),
                epoch: 6,
            },
            EpochRecord {
                key: "authz/v1/ns/empty".to_owned(),
                epoch: 7,
            },
        ]
    );
    // Rejected rows still consume the evaluation budget; do not refill from epoch 6.
    assert_eq!(table.list_since_epoch(1, 4)?, rows[..1]);
    assert!(table.list_since_epoch(3, 1)?.is_empty());
    assert!(table.list_since_epoch(4, 1)?.is_empty());
    // A zero request limit still clamps to one evaluated row.
    assert_eq!(table.list_since_epoch(5, 0)?, rows[1..2]);
    assert_eq!(counting.read_calls(), 0);
    Ok(())
}

#[test]
fn load_batch_deduplicates_chunks_consistent_reads_and_rejects_malformed_items() -> Result<()> {
    let counting = Arc::new(CountingMemTable::default());
    let table = AuthTable::new(counting.into_client(), AuthTableKind::Policies);

    assert!(table.load_batch(&[])?.is_empty());
    assert_eq!(counting.read_calls(), 0);

    // Missing key on an empty table returns an empty map via a single consistent batch_get.
    assert!(
        table
            .load_batch(&["authz/v1/ns/missing".to_owned()])?
            .is_empty()
    );
    assert_eq!(counting.batch_get_calls(), 1);

    let total_saved = MAX_BATCH_GET_ITEMS + 5;
    let mut keys = Vec::with_capacity(total_saved + 3);
    for idx in 0..total_saved {
        let key = format!("authz/v1/ns/t/policy/p{idx:03}");
        table.save(&key, format!("val-{idx:03}").as_bytes())?;
        keys.push(key);
    }
    // Include duplicates and a missing key to verify deduplication and omission.
    keys.push(keys[0].clone());
    keys.push(keys[1].clone());
    keys.push("authz/v1/ns/t/policy/missing".to_owned());

    counting.reset_read_counts();
    let loaded = table.load_batch(&keys)?;
    assert_eq!(loaded.len(), total_saved);
    assert_eq!(
        loaded.get(&keys[0]).map(Vec::as_slice),
        Some(b"val-000".as_slice())
    );
    assert_eq!(
        loaded.get(&keys[total_saved - 1]).map(Vec::as_slice),
        Some(format!("val-{:03}", total_saved - 1).as_bytes())
    );
    assert!(!loaded.contains_key("authz/v1/ns/t/policy/missing"));
    assert_eq!(counting.get_calls(), 0);
    assert_eq!(counting.batch_get_calls(), 2);
    assert_eq!(
        counting.batch_get_key_counts(),
        vec![MAX_BATCH_GET_ITEMS, 6]
    );
    assert_eq!(counting.last_batch_get_consistent(), Some(true));
    assert_eq!(
        counting.last_batch_get_projection().as_deref(),
        Some("full_key, val")
    );

    // Malformed items missing full_key or binary val fail closed with Corruption.
    let table_id = table.ensure_rw()?;
    for (key, full_key_attr, val_attr) in [
        (
            "authz/v1/ns/bad_no_full_key",
            None,
            Some(AttributeValue::B(b"v".to_vec())),
        ),
        (
            "authz/v1/ns/bad_no_val",
            Some(AttributeValue::S("authz/v1/ns/bad_no_val".to_owned())),
            None,
        ),
        (
            "authz/v1/ns/bad_wrong_val",
            Some(AttributeValue::S("authz/v1/ns/bad_wrong_val".to_owned())),
            Some(AttributeValue::S("not-bytes".to_owned())),
        ),
    ] {
        let (pk, sk) = AuthTableKind::Policies.split_key(key);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
        ]);
        if let Some(fk) = full_key_attr {
            item.insert("full_key".to_owned(), fk);
        }
        if let Some(v) = val_attr {
            item.insert("val".to_owned(), v);
        }
        table.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert!(matches!(
            table.load_batch(&[key.to_owned()]),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}

#[test]
fn load_batch_retries_unprocessed_keys_and_fails_closed_when_exhausted() -> Result<()> {
    use contracts::{
        table::{
            AbortTransactReq, BatchGetResp, BatchGetTableItems, BatchWriteReq, BatchWriteResp,
            CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
            EnsurePlatformTablesRequest, GetItemResp, PartitionDirectoryPort,
            PartitionDirectorySnapshot, PartitionRange, PlatformTableEnsurePort,
            PrepareTransactReq, PrepareTransactResp, PutItemResp, QueryResp, TableMetricsSnapshot,
            TableName, TablePort, TableSchema, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
        test_support::MemTable,
    };
    use std::sync::atomic::AtomicUsize;

    struct UnprocessedBatchTable {
        inner: MemTable,
        remaining_partial_rounds: AtomicUsize,
        batch_calls: AtomicUsize,
    }

    impl TablePort for UnprocessedBatchTable {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.batch_calls.fetch_add(1, Ordering::AcqRel);
            let mut resp = self.inner.batch_get(req)?;
            if self
                .remaining_partial_rounds
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
            {
                let mut tables = Vec::with_capacity(req.tables.len());
                for t in &req.tables {
                    let split = t.keys.len() / 2;
                    let sub_req = BatchGetReq {
                        page_bytes: None,
                        tables: vec![BatchGetTableKeys {
                            table_id: t.table_id,
                            keys: t.keys[..split].to_vec(),
                            consistent_read: t.consistent_read,
                            projection_expr: t.projection_expr.clone(),
                            expr_attr_names: t.expr_attr_names.clone(),
                        }],
                    };
                    let mut items = if split > 0 {
                        self.inner
                            .batch_get(&sub_req)?
                            .tables
                            .into_iter()
                            .flat_map(|tb| tb.items)
                            .collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    };
                    items.reverse();
                    tables.push(BatchGetTableItems {
                        table_id: t.table_id,
                        items,
                        unprocessed_keys: t.keys[split..].to_vec(),
                    });
                }
                return Ok(BatchGetResp { tables });
            }
            for t in &mut resp.tables {
                t.items.reverse();
            }
            Ok(resp)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl PartitionDirectoryPort for UnprocessedBatchTable {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for UnprocessedBatchTable {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    let mock = Arc::new(UnprocessedBatchTable {
        inner: MemTable::new(),
        remaining_partial_rounds: AtomicUsize::new(2),
        batch_calls: AtomicUsize::new(0),
    });
    let table = AuthTable::new(
        PlatformTableClient::from_unified(Arc::clone(&mock)),
        AuthTableKind::Policies,
    );
    let keys = vec![
        "authz/v1/ns/a/policy/p1".to_owned(),
        "authz/v1/ns/a/policy/p2".to_owned(),
        "authz/v1/ns/a/policy/p3".to_owned(),
        "authz/v1/ns/a/policy/p4".to_owned(),
    ];
    for (i, k) in keys.iter().enumerate() {
        table.save(k, format!("v{i}").as_bytes())?;
    }

    // Two partial rounds succeed within MAX_BATCH_GET_RETRIES despite reversed item order.
    let loaded = table.load_batch(&keys)?;
    assert_eq!(loaded.len(), 4);
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(
            loaded.get(k).map(Vec::as_slice),
            Some(format!("v{i}").as_bytes())
        );
    }
    assert_eq!(mock.batch_calls.load(Ordering::Acquire), 3);

    // Exhausting MAX_BATCH_GET_RETRIES fails closed instead of silently dropping unprocessed keys.
    mock.remaining_partial_rounds
        .store(MAX_BATCH_GET_RETRIES + 5, Ordering::Release);
    let err = table.load_batch(&keys).unwrap_err();
    assert!(
        err.to_string().contains("unprocessed"),
        "expected unprocessed keys error, got: {err}"
    );
    Ok(())
}
