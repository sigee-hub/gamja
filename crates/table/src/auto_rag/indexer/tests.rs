use super::*;
use crate::{
    auto_rag::{
        schema::{ChunkHashProof, resolve_table_attrs},
        store::idx_key,
    },
    engine::TableEngine,
};
use contracts::{
    auto_rag::{AUTO_RAG_IDX_PREFIX, CreateAutoRagPolicyReq, EmbedEndpointConfig},
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteOp, BatchWriteReq,
        BatchWriteResp, BatchWriteTableOps, CommitTransactReq, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, Item, KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_TRANSACT_WRITE_ITEMS,
        PartitionDirectoryPort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, TableId, TableKey, TableMetricsSnapshot,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        validate_item_with_limit,
    },
    test_support::MemTable,
};
use model::{Result, cdc::FastCdcParams};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};
use volume::{Limits, Store, device::Group};

#[test]
fn source_identity_keys_preserve_golden_digests() {
    for (object_key, digest) in [
        (
            "guides/intro.md",
            "614b39a7f0e3c671ff4ae491888cca0474b1b9bcdf60f534df51a62cb0ddf1f9",
        ),
        (
            "guides/한글📚.md",
            "6b36edebf8835c4327527b97bfcc720b1add2ffcd5e2045ba60b5b6852527c8c",
        ),
    ] {
        assert_eq!(
            idx_key("policy", "docs", object_key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
        assert_eq!(
            object_partition_key("docs", object_key),
            format!("rag#docs#{object_key}")
        );
    }
}

#[test]
fn oversized_partition_keys_share_metadata_digest_at_byte_boundary() {
    let below_limit = MAX_PARTITION_KEY_BYTES - "rag#docs#".len() - 1;
    // Both keys are one byte below the limit, although the Unicode key has fewer characters.
    let unicode_key = format!(
        "{}{}",
        "é".repeat(below_limit / 2),
        "a".repeat(below_limit % 2)
    );
    for (mut key, digest) in [
        (
            "a".repeat(below_limit),
            "c0583ce788188032852848788758a409603c852b772fb0a879d2297849442464",
        ),
        (
            unicode_key,
            "904f1ad2d05463ee614d4ed71a57998c65008de3c206c8e5edd126fb3f32a054",
        ),
    ] {
        for expected_len in [MAX_PARTITION_KEY_BYTES - 1, MAX_PARTITION_KEY_BYTES] {
            let candidate = format!("rag#docs#{key}");
            assert_eq!(candidate.len(), expected_len);
            assert_eq!(object_partition_key("docs", &key), candidate);
            key.push('x');
        }
        assert_eq!(format!("rag#docs#{key}").len(), MAX_PARTITION_KEY_BYTES + 1);
        assert_eq!(
            object_partition_key("docs", &key),
            format!("rag#docs#h#{digest}")
        );
        assert_eq!(
            idx_key("policy", "docs", &key),
            [AUTO_RAG_IDX_PREFIX, b"policy/", digest.as_bytes()].concat()
        );
    }
}

fn test_policy() -> Result<AutoRagPolicy> {
    CreateAutoRagPolicyReq {
        policy_id: "idx-req-policy".into(),
        source_bucket: "docs".into(),
        prefix_filter: "guides/".into(),
        target_table: "rag_idx_req_tbl".into(),
        vector_index_name: None,
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        dense_embed: None,
        max_object_bytes: 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)
}

#[test]
fn index_object_request_indexes_and_skips_unchanged_payload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("idx-req.img"), 16 << 20)?;
    let store = Arc::new(Store::new(group, Limits::default())?);
    let engine = TableEngine::new_for_test(store);
    let policy = test_policy()?;
    ensure_rag_table(&engine, TableId(910), &policy)?;

    let indexer = AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    let payload = b"# Title\n\nFirst paragraph.\n\nSecond paragraph.";

    let first = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/intro.md",
        etag: Some("etag-1"),
        content_type: Some("TEXT/MARKDOWN"),
        payload,
        exact_source_chunks: None,
        prev_record: None,
        now_ms: 1_700_000_001_000,
    })?;
    assert!(first.indexed_chunks > 0);
    assert_eq!(first.skipped_unchanged_chunks, 0);
    assert_eq!(first.record.source_etag.as_deref(), Some("etag-1"));

    let second = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/intro.md",
        etag: Some("etag-1"),
        content_type: Some("TEXT/MARKDOWN"),
        payload,
        exact_source_chunks: None,
        prev_record: Some(&first.record),
        now_ms: 1_700_000_002_000,
    })?;
    assert_eq!(second.indexed_chunks, 0);
    assert_eq!(second.skipped_unchanged_chunks, first.indexed_chunks);
    Ok(())
}

/// Applies all requested operations except the last one on a designated batch call.
/// A later retry sees the actual partially updated state in the canonical in-memory fake.
struct PartialAckTarget {
    table: MemTable,
    partial_on_batch: Option<usize>,
    batch_sizes: Mutex<Vec<usize>>,
    payload_allocations: Option<Mutex<PayloadAllocations>>,
}

#[derive(Default)]
struct PayloadAllocations {
    queried: Vec<[(usize, usize); 2]>,
    written: Vec<[(usize, usize); 2]>,
}

fn payload_allocations(item: &Item) -> [(usize, usize); 2] {
    let (AttributeValue::S(body), AttributeValue::V(emb)) = (&item["body"], &item["emb"]) else {
        panic!("expected a dense chunk row");
    };
    [
        (body.as_ptr().addr(), body.capacity()),
        (emb.as_ptr().addr(), emb.capacity() * size_of::<f32>()),
    ]
}

impl PartialAckTarget {
    fn new(policy: &AutoRagPolicy, partial_on_batch: Option<usize>) -> Result<Self> {
        let schema = default_rag_table_schema(TableId(910), policy)?;
        Self::with_schema(&schema, partial_on_batch)
    }

    fn with_schema(schema: &TableSchema, partial_on_batch: Option<usize>) -> Result<Self> {
        let table = MemTable::new();
        table.create_table(schema)?;
        Ok(Self {
            table,
            partial_on_batch,
            batch_sizes: Mutex::new(Vec::new()),
            payload_allocations: None,
        })
    }

    fn chunk_count(&self, req: &IndexObjectRequest<'_>) -> Result<usize> {
        let schema = self.get_table_schema_by_name(&TableName::parse(&req.policy.target_table)?)?;
        let pk = object_partition_key(req.bucket, req.object_key);
        Ok(batch::query_object_items(self, &schema, &pk)?.len())
    }
}

impl AutoRagTableTarget for PartialAckTarget {
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.table.get_table_schema_by_name(name)
    }

    fn get_table_schema_by_id(&self, table_id: TableId) -> Result<TableSchema> {
        self.table.get_table_schema(table_id)
    }
}

impl TablePort for PartialAckTarget {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        panic!("unexpected put_item")
    }

    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        panic!("unexpected get_item")
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        panic!("unexpected update_item")
    }

    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        panic!("unexpected delete_item")
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let response = self.table.query(req)?;
        if let Some(allocations) = &self.payload_allocations {
            allocations
                .lock()
                .queried
                .extend(response.items.iter().map(payload_allocations));
        }
        Ok(response)
    }

    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        panic!("unexpected batch_get")
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        req.validate()?;
        let [entry] = req.tables.as_slice() else {
            panic!("expected single-table batch");
        };
        if let Some(allocations) = &self.payload_allocations {
            allocations
                .lock()
                .written
                .extend(entry.ops.iter().filter_map(|op| match op {
                    BatchWriteOp::Put(item) => Some(payload_allocations(item)),
                    BatchWriteOp::Delete(_) => None,
                }));
        }
        let mut sizes = self.batch_sizes.lock();
        sizes.push(entry.ops.len());
        if self.partial_on_batch != Some(sizes.len()) {
            return self.table.batch_write(req);
        }
        let mut applied = entry.clone();
        let unprocessed = applied.ops.pop().expect("validated non-empty batch");
        if !applied.ops.is_empty() {
            self.table.batch_write(&BatchWriteReq {
                tables: vec![applied],
            })?;
        }
        Ok(BatchWriteResp {
            unprocessed: vec![BatchWriteTableOps {
                table_id: entry.table_id,
                ops: vec![unprocessed],
            }],
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.table.transact_write(req)
    }

    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        panic!("unexpected prepare_transact_item")
    }

    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        panic!("unexpected commit_transact")
    }

    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        panic!("unexpected abort_transact")
    }

    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        panic!("unexpected table_metrics")
    }
}

fn exact_chunks(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| format!("Distinct document chunk {i}.").into_bytes())
        .collect()
}

fn exact_chunk_request<'a>(
    policy: &'a AutoRagPolicy,
    chunks: &'a [Vec<u8>],
) -> IndexObjectRequest<'a> {
    IndexObjectRequest {
        policy,
        bucket: "docs",
        object_key: "guides/chunks.txt",
        etag: Some("etag-1"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    }
}

const DENSE_DIM: usize = 1536;

struct DenseEmbedder;

impl ChunkEmbedder for DenseEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        Ok(texts
            .iter()
            .map(|text| {
                let hash = blake3::hash(text.as_bytes());
                hash.as_bytes()
                    .iter()
                    .cycle()
                    .take(DENSE_DIM)
                    .map(|&b| f32::from(b))
                    .collect()
            })
            .collect())
    }
}

#[test]
fn dense_reorder_reuses_the_queried_payload_allocations_across_batches() -> Result<()> {
    let mut policy = test_policy()?;
    policy.chunk_tokens = 1024;
    policy.dense_embed = Some(EmbedEndpointConfig {
        endpoint_url: "https://embeddings.example.com/v1".into(),
        model: "fixture".into(),
        api_key: None,
        dimensions: DENSE_DIM,
        allow_local_loopback: false,
    });
    let count = 8 * MAX_BATCH_WRITE_ITEMS + 1;
    let mut chunks: Vec<_> = (0..count)
        .map(|idx| {
            format!(
                "Distinct document chunk {idx:03}. {}",
                "payload ".repeat(120)
            )
            .into_bytes()
        })
        .collect();
    let mut target = PartialAckTarget::new(&policy, None)?;
    let initial_req = exact_chunk_request(&policy, &chunks);
    let first = AutoRagIndexer::new(&target, &DenseEmbedder, FastCdcParams::default())
        .index_object(initial_req)?;
    assert_eq!(first.indexed_chunks, count as u64);
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let pk = object_partition_key(initial_req.bucket, initial_req.object_key);
    let mut expected_rows = batch::query_object_items(&target, &schema, &pk)?;
    expected_rows.rotate_left(1);
    for (idx, item) in expected_rows.iter_mut().enumerate() {
        item.insert("sk".into(), AttributeValue::S(chunk_sort_key(idx)));
        item.insert("chunk_index".into(), AttributeValue::N(idx.to_string()));
    }

    chunks.rotate_left(1);
    target.batch_sizes.get_mut().clear();
    target.payload_allocations = Some(Mutex::new(PayloadAllocations::default()));
    let second = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::default())
        .index_object(IndexObjectRequest {
            prev_record: Some(&first.record),
            etag: Some("etag-2"),
            now_ms: first.record.updated_at_ms + 1,
            ..exact_chunk_request(&policy, &chunks)
        })?;
    assert_eq!(second.indexed_chunks, count as u64);
    assert_eq!(second.skipped_unchanged_chunks, count as u64);
    assert_eq!(
        *target.batch_sizes.lock(),
        [vec![MAX_BATCH_WRITE_ITEMS; 8], vec![1]].concat()
    );

    let observed = target.payload_allocations.take().unwrap().into_inner();
    let mut expected = observed.queried;
    assert_eq!(expected.len(), count);
    expected.rotate_left(1);
    // Count the actual large buffers at the query and write boundaries. Each
    // written payload keeps its queried address and capacity, so the move does
    // not add a second live body or vector allocation for any chunk.
    assert_eq!(observed.written, expected);
    assert_eq!(
        batch::query_object_items(&target, &schema, &pk)?,
        expected_rows
    );

    let mut expected_record = first.record;
    expected_record.source_chunk_hashes.rotate_left(1);
    expected_record.source_etag = Some("etag-2".into());
    expected_record.updated_at_ms += 1;
    assert_eq!(second.record, expected_record);
    Ok(())
}

#[test]
fn chunk_write_plan_preserves_put_delete_and_record_keys() -> Result<()> {
    let policy = test_policy()?;
    let req = exact_chunk_request(&policy, &[]);
    let schema = default_rag_table_schema(TableId(910), &policy)?;
    let attrs = resolve_table_attrs(&schema, &policy)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let plan = |texts: &[&'static str]| {
        texts
            .iter()
            .map(|&text| PlannedChunk {
                text: Rc::new(text.to_owned()),
                chunk_hash: Rc::new(text.to_owned()),
                source_chunk_hash: text,
                cached_emb: None,
            })
            .collect()
    };

    for (old, new, puts, deletes) in [
        (
            &["a", "b", "c", "d"][..],
            &["a", "x"][..],
            &[1][..],
            &[2, 3][..],
        ),
        (&["a", "b"], &["a", "x", "c"], &[1, 2], &[]),
        (&["a", "b"], &["a", "x"], &[1], &[]),
        (&["a", "b"], &["a", "b"], &[], &[]),
        (&["a", "b"], &[], &[], &[0, 1]),
        (&[], &["a", "b"], &[0, 1], &[]),
        (&[], &[], &[], &[]),
    ] {
        let (old_ops, _, _) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(old), BTreeMap::new());
        let by_sk = old_ops
            .into_iter()
            .map(|op| {
                let BatchWriteOp::Put(item) = op else {
                    panic!("an initial plan must contain only puts");
                };
                let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
                    panic!("a planned item must have a string sort key");
                };
                (
                    sk.clone(),
                    batch::ExistingItem::new(item, &attrs.body_attr, attrs.vec_attr_dim.as_ref()),
                )
            })
            .collect();

        let (ops, keys, indexed) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(new), by_sk);
        let (new_ops, _, _) =
            batch::build_chunk_write_ops(&req, &attrs, &pk, plan(new), BTreeMap::new());
        let mut expected_ops: Vec<_> = puts.iter().map(|&slot| new_ops[slot].clone()).collect();
        expected_ops.extend(deletes.iter().map(|&slot| {
            BatchWriteOp::Delete(TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(chunk_sort_key(slot))),
            })
        }));
        let expected_keys: Vec<_> = (0..new.len())
            .map(|slot| (pk.clone(), chunk_sort_key(slot)))
            .collect();

        assert_eq!(ops, expected_ops, "{old:?} -> {new:?}");
        assert_eq!(keys, expected_keys, "{old:?} -> {new:?}");
        assert_eq!(indexed, puts.len() as u64, "{old:?} -> {new:?}");
    }
    Ok(())
}

#[test]
fn index_object_retries_unprocessed_stale_slot_delete() -> Result<()> {
    let policy = test_policy()?;
    let chunks = exact_chunks(3);
    let req = exact_chunk_request(&policy, &chunks);
    let target = PartialAckTarget::new(&policy, Some(2))?;
    let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    let first = indexer.index_object(req)?;
    let shrink = IndexObjectRequest {
        exact_source_chunks: Some(&chunks[..1]),
        prev_record: Some(&first.record),
        ..req
    };

    let err = indexer
        .index_object(shrink)
        .expect_err("a stale slot left behind must prevent publishing the new record");
    assert!(
        err.to_string().contains("1 unprocessed operations"),
        "{err}"
    );
    assert_eq!(target.chunk_count(&req)?, 2);

    let recovered = indexer.index_object(shrink)?;
    assert_eq!(recovered.indexed_chunks, 0);
    assert_eq!(
        recovered.record.chunk_item_keys,
        first.record.chunk_item_keys[..1]
    );
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let attrs = resolve_table_attrs(&schema, &policy)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let items = batch::query_object_items(&target, &schema, &pk)?;
    let [retained] = items.as_slice() else {
        panic!("only the retained slot should exist after retry");
    };
    assert_eq!(
        retained.get(&attrs.sk_attr),
        Some(&AttributeValue::S(chunk_sort_key(0)))
    );
    assert_eq!(*target.batch_sizes.lock(), vec![3, 2, 1]);
    Ok(())
}

#[test]
fn index_object_rejects_partial_ack_and_only_counts_writes_on_success() -> Result<()> {
    let policy = test_policy()?;
    let max = MAX_BATCH_WRITE_ITEMS;
    // All-unprocessed singleton and partial acknowledgement in the second of three batches.
    for (count, failed_batch) in [(1, 1), (2 * max + 1, 2)] {
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, Some(failed_batch))?;
        let indexer =
            AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));

        let err = indexer
            .index_object(req)
            .expect_err("partial ack must not publish an outcome");
        let requested = count.min(max);
        assert!(
            err.to_string().contains(&format!(
                "1 unprocessed operations in batch {failed_batch} ({requested} requested)"
            )),
            "{err}"
        );
        assert_eq!(
            *target.batch_sizes.lock(),
            vec![count.min(max); failed_batch]
        );
        let acknowledged = (failed_batch * max).min(count) - 1;
        assert_eq!(target.chunk_count(&req)?, acknowledged);

        // No record was returned on failure. Replanning against existing data counts only new writes.
        let recovered = indexer.index_object(req)?;
        assert_eq!(recovered.indexed_chunks, (count - acknowledged) as u64);
        // Equal rows avoid redundant writes, but no derivation was committed.
        assert_eq!(recovered.skipped_unchanged_chunks, 0);
        assert_eq!(recovered.record.chunk_item_keys.len(), count);
        assert_eq!(target.chunk_count(&req)?, count);
    }
    Ok(())
}

#[test]
fn metadata_preflight_checks_both_counts_independently() -> Result<()> {
    use contracts::auto_rag::MAX_AUTO_RAG_SOURCE_CHUNKS as LIMIT;
    use pipeline::build_chunk_record;

    let policy = test_policy()?;
    let req = exact_chunk_request(&policy, &[]);
    // Empty strings exercise the real codec limits without building a million table items.
    let mut hashes =
        build_chunk_record(&req, None, vec![String::new(); LIMIT], vec![])?.source_chunk_hashes;
    hashes.push(String::new());
    assert!(build_chunk_record(&req, None, hashes, vec![]).is_err());
    let mut keys =
        build_chunk_record(&req, None, vec![], vec![Default::default(); LIMIT])?.chunk_item_keys;
    keys.push(Default::default());
    assert!(build_chunk_record(&req, None, vec![], keys).is_err());
    Ok(())
}

#[test]
fn metadata_preflight_checks_each_encoded_field() -> Result<()> {
    use contracts::{auto_rag::MAX_AUTO_RAG_ID_BYTES, validation::MAX_OBJECT_KEY_BYTES};
    use pipeline::build_chunk_record;

    let mut policy = test_policy()?;
    policy.policy_id = "p".repeat(MAX_AUTO_RAG_ID_BYTES);
    let bucket = "b".repeat(256);
    let etag = "e".repeat(1024);
    let hash = "h".repeat(512);
    let key = "k".repeat(MAX_OBJECT_KEY_BYTES);
    let mut req = exact_chunk_request(&policy, &[]);
    req.bucket = &bucket;
    req.etag = Some(&etag);
    req.object_key = &key;
    build_chunk_record(
        &req,
        None,
        vec![hash.clone()],
        vec![(key.clone(), key.clone())],
    )?;
    assert!(build_chunk_record(&req, None, vec![hash + "x"], vec![]).is_err());
    for pair in [
        (format!("{key}x"), key.clone()),
        (key.clone(), format!("{key}x")),
    ] {
        assert!(build_chunk_record(&req, None, vec![], vec![pair]).is_err());
    }
    let over = format!("{bucket}x");
    req.bucket = &over;
    assert!(build_chunk_record(&req, None, vec![], vec![]).is_err());
    policy.policy_id.push('x');
    assert!(build_chunk_record(&exact_chunk_request(&policy, &[]), None, vec![], vec![]).is_err());
    Ok(())
}

#[test]
fn metadata_preflight_preserves_generation_and_backfill_replacements() -> Result<()> {
    use crate::auto_rag::AutoRagWorker;
    use contracts::auto_rag::{AutoRagEventKind, AutoRagObjectEvent};

    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("preflight.img"), 16 << 20)?;
    let engine = TableEngine::new_for_test(Arc::new(Store::new(group, Limits::default())?));
    let policy = test_policy()?;
    let target = Arc::new(PartialAckTarget::new(&policy, None)?);
    let tid = target
        .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?
        .id;
    let worker = AutoRagWorker::zero_egress(engine).with_table_target(target.clone());
    worker.upsert_policy(&policy)?;
    let mut event = AutoRagObjectEvent {
        event_id: "nebula-147".into(),
        kind: AutoRagEventKind::Put,
        bucket: policy.source_bucket.clone(),
        object_key: "guides/nebula-147.txt".into(),
        etag: Some("e".repeat(1024)),
        content_type: Some("text/plain".into()),
        timestamp_ms: 123,
        payload: None,
        source_chunks: Some(exact_chunks(3)),
    };
    let generation = 7;
    let read = || {
        worker.get_index_record_for_generation(
            &policy.policy_id,
            generation,
            &event.bucket,
            &event.object_key,
        )
    };
    assert!(
        worker
            .process_event_for_generation(&policy, &event, Some(tid), generation, false)?
            .succeeded
    );
    let previous = read()?.unwrap();
    assert_eq!(previous.source_etag, event.etag);
    assert_eq!(previous.chunk_item_keys.len(), 3);

    event.source_chunks = Some(vec![b"replacement text".to_vec()]);
    event.etag.as_mut().unwrap().push('x');
    event.validate()?;
    let rejected =
        worker.process_event_for_generation(&policy, &event, Some(tid), generation, false)?;
    assert!(!rejected.succeeded);
    assert!(rejected.error.unwrap().contains("source_etag"));
    assert_eq!(read()?.as_ref(), Some(&previous));
    let stage = |event| {
        worker.stage_backfill_chunk_for_generation(
            &policy,
            vec![(event, Some(previous.clone()))],
            tid,
            generation,
            false,
        )
    };
    let ordinary = worker.process_event_for_policy(&policy, &event)?.unwrap();
    assert!(!ordinary.succeeded);
    assert!(ordinary.error.unwrap().contains("source_etag"));
    let mut large = event.clone();
    large.source_chunks = Some(exact_chunks(MAX_BATCH_WRITE_ITEMS + 1));
    let oversized_batch = stage(large)?;
    assert_eq!(oversized_batch.failed, 1);
    let invalid = stage(event.clone())?;
    assert_eq!(invalid.failed, 1);
    assert_eq!(
        worker.commit_backfill_meta_for_generation(
            &policy,
            vec![invalid, oversized_batch],
            generation
        )?,
        0
    );
    assert_eq!(read()?.as_ref(), Some(&previous));
    assert_eq!(*target.batch_sizes.lock(), [3]);

    event.etag = Some("next".into());
    let valid = stage(event.clone())?;
    assert_eq!(
        worker.commit_backfill_meta_for_generation(&policy, vec![valid], generation)?,
        1
    );
    let updated = read()?.unwrap();
    assert_eq!(updated.source_etag, event.etag);
    assert_eq!(updated.chunk_item_keys.len(), 1);
    assert_eq!(*target.batch_sizes.lock(), [3, 3]);
    Ok(())
}

#[test]
fn metadata_preflight_precedes_all_chunk_batches() -> Result<()> {
    use contracts::validation::MAX_OBJECT_KEY_BYTES;

    let policy = test_policy()?;
    let target = PartialAckTarget::new(&policy, None)?;
    let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    let chunks = exact_chunks(MAX_BATCH_WRITE_ITEMS + 1);
    let suffix = "/aurora-λ.txt";
    let key = format!(
        "{}{suffix}",
        "k".repeat(MAX_OBJECT_KEY_BYTES - suffix.len())
    );
    let over = format!("{key}x");
    let mut req = exact_chunk_request(&policy, &chunks);
    req.object_key = &over;
    assert!(indexer.index_object(req).is_err());
    assert!(target.batch_sizes.lock().is_empty());
    assert_eq!(target.chunk_count(&req)?, 0);

    req.object_key = &key;
    let outcome = indexer.index_object(req)?;
    assert_eq!(target.chunk_count(&req)?, chunks.len());
    assert_eq!(*target.batch_sizes.lock(), [MAX_BATCH_WRITE_ITEMS, 1]);
    let oversized_etag = "x".repeat(1025);
    req.etag = Some(&oversized_etag);
    req.prev_record = Some(&outcome.record);
    assert!(indexer.index_object(req).is_err());
    let replacement = exact_chunks(1);
    req.exact_source_chunks = Some(&replacement);
    assert!(indexer.index_object(req).is_err());
    assert_eq!(*target.batch_sizes.lock(), [MAX_BATCH_WRITE_ITEMS, 1]);
    assert_eq!(target.chunk_count(&req)?, chunks.len());
    Ok(())
}

#[test]
fn index_object_full_ack_respects_batch_boundaries_and_no_op() -> Result<()> {
    let policy = test_policy()?;
    let max = MAX_BATCH_WRITE_ITEMS;
    for (count, expected_batches) in [(max, vec![max]), (max + 1, vec![max, 1])] {
        let chunks = exact_chunks(count);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::new(&policy, None)?;
        let indexer =
            AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));

        let outcome = indexer.index_object(req)?;
        assert_eq!(outcome.indexed_chunks, count as u64);
        assert_eq!(outcome.skipped_unchanged_chunks, 0);
        assert_eq!(outcome.record.chunk_item_keys.len(), count);
        assert_eq!(target.chunk_count(&req)?, count);
        assert_eq!(*target.batch_sizes.lock(), expected_batches);

        let unchanged = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&outcome.record),
            ..req
        })?;
        assert_eq!(unchanged.indexed_chunks, 0);
        assert_eq!(unchanged.skipped_unchanged_chunks, count as u64);
        batch::apply_batch_ops(&target, TableId(910), Vec::new())?;
        assert_eq!(*target.batch_sizes.lock(), expected_batches);
    }
    Ok(())
}

#[test]
fn delete_object_chunks_rejects_partial_ack_above_transaction_limit() -> Result<()> {
    let policy = test_policy()?;
    let count = MAX_TRANSACT_WRITE_ITEMS + 1;
    let max = MAX_BATCH_WRITE_ITEMS;
    let chunks = exact_chunks(count);
    let req = exact_chunk_request(&policy, &chunks);
    let index_batches = count.div_ceil(max);
    let target = PartialAckTarget::new(&policy, Some(index_batches + 2))?;
    let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::new(2048, 4096, 8192));
    assert_eq!(indexer.index_object(req)?.indexed_chunks, count as u64);

    let err = indexer
        .delete_object_chunks(&policy, req.bucket, req.object_key, None)
        .expect_err("partial delete must not return a successful count");
    assert!(
        err.to_string().contains("1 unprocessed operations"),
        "{err}"
    );
    assert_eq!(target.batch_sizes.lock().len(), index_batches + 2);
    let remaining = count - (2 * max - 1);
    assert_eq!(target.chunk_count(&req)?, remaining);

    assert_eq!(
        indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
        remaining as u64
    );
    assert_eq!(target.chunk_count(&req)?, 0);
    assert_eq!(
        indexer.delete_object_chunks(&policy, req.bucket, req.object_key, None)?,
        0
    );
    assert_eq!(target.batch_sizes.lock().len(), index_batches + 2);
    Ok(())
}

struct CountingDenseEmbedder {
    dim: usize,
    embedded_texts: Mutex<Vec<String>>,
}

impl CountingDenseEmbedder {
    fn new(dim: usize) -> Self {
        Self {
            dim,
            embedded_texts: Mutex::new(Vec::new()),
        }
    }

    fn take_embedded_texts(&self) -> Vec<String> {
        std::mem::take(&mut *self.embedded_texts.lock())
    }
}

impl ChunkEmbedder for CountingDenseEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let mut seen = self.embedded_texts.lock();
        seen.extend(texts.iter().map(|t| (*t).to_owned()));
        Ok(texts
            .iter()
            .map(|text| {
                let hash = blake3::hash(text.as_bytes());
                hash.as_bytes()
                    .iter()
                    .cycle()
                    .take(self.dim)
                    .map(|&b| f32::from(b))
                    .collect()
            })
            .collect())
    }
}

fn recovery_policy(dense_dim: Option<usize>) -> Result<AutoRagPolicy> {
    CreateAutoRagPolicyReq {
        policy_id: "recovery-policy".into(),
        source_bucket: "docs".into(),
        prefix_filter: "guides/".into(),
        target_table: "rag_recovery_tbl".into(),
        vector_index_name: dense_dim.map(|_| "rag_vec".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 24,
        chunk_overlap: 4,
        sparse_bm25: true,
        dense_embed: dense_dim.map(|dimensions| EmbedEndpointConfig {
            endpoint_url: "https://embeddings.example.com/v1".into(),
            model: "fixture".into(),
            api_key: None,
            dimensions,
            allow_local_loopback: false,
        }),
        max_object_bytes: 1024 * 1024,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)
}

#[test]
fn document_and_chunk_reuse_require_current_derivation() -> Result<()> {
    use contracts::auto_rag::codec::{decode_chunk_index, encode_chunk_index};

    let mut policy = recovery_policy(Some(3))?;
    let target = PartialAckTarget::new(&policy, None)?;
    let embedder = CountingDenseEmbedder::new(3);
    let indexer = AutoRagIndexer::new(&target, &embedder, FastCdcParams::default());
    let chunks = [b"unique jade".to_vec(), b"fern".to_vec()];
    let first = indexer.index_object(exact_chunk_request(&policy, &chunks))?;
    assert_eq!(embedder.take_embedded_texts().len(), 2);
    let mut record = decode_chunk_index(&encode_chunk_index(&first.record)?)?;
    assert!(record.derivation.is_some());

    policy.dense_embed.as_mut().unwrap().api_key =
        Some(contracts::SecretString::new("rotated-key".to_owned()));
    let retry = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &chunks)
    })?;
    assert_eq!(retry.skipped_unchanged_chunks, 2);
    assert!(embedder.take_embedded_texts().is_empty());

    policy.dense_embed.as_mut().unwrap().model = "quartz-orbit@r17".into();
    let request = IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &chunks)
    };
    // A failed replacement cannot silently return the previous model's vectors.
    assert!(
        AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::default())
            .index_object(request)
            .is_err()
    );
    struct Quartz;
    impl ChunkEmbedder for Quartz {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            Ok(vec![vec![0.5; 3]; texts.len()])
        }
    }
    let swapped =
        AutoRagIndexer::new(&target, &Quartz, FastCdcParams::default()).index_object(request)?;
    assert_eq!(swapped.indexed_chunks, 2);
    assert_ne!(swapped.record.derivation, record.derivation);
    assert_eq!(swapped.skipped_unchanged_chunks, 0);
    record = swapped.record;

    let edited = [chunks[0].clone(), b"beryl".to_vec()];
    policy.chunk_overlap += 1;
    let updated = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&record),
        ..exact_chunk_request(&policy, &edited)
    })?;
    assert_eq!(updated.skipped_unchanged_chunks, 0);
    assert_eq!(embedder.take_embedded_texts(), ["unique jade", "beryl"]);
    policy.chunk_tokens += 1;
    let resized = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&updated.record),
        ..exact_chunk_request(&policy, &edited)
    })?;
    assert_eq!(embedder.take_embedded_texts().len(), 2);
    let mut missing = resized.record;
    missing.derivation = None;
    let missing = decode_chunk_index(&encode_chunk_index(&missing)?)?;
    for prev_record in [Some(&missing), None] {
        let result = indexer.index_object(IndexObjectRequest {
            prev_record,
            ..exact_chunk_request(&policy, &edited)
        })?;
        assert_eq!(result.skipped_unchanged_chunks, 0);
        assert_eq!(embedder.take_embedded_texts().len(), 2);
    }
    Ok(())
}

fn stale_row_from(template: &Item, stale_sk: &str, stale_idx: usize) -> Item {
    let mut row = template.clone();
    row.insert("sk".into(), AttributeValue::S(stale_sk.to_owned()));
    row.insert(
        "chunk_index".into(),
        AttributeValue::N(stale_idx.to_string()),
    );
    row
}

fn recovery_payload() -> Vec<u8> {
    (0..12)
        .map(|i| {
            format!(
                "## Section {i}\nParagraph {i} contains distinct recovery words alpha_{i} beta_{i} gamma_{i}.\n\n"
            )
        })
        .collect::<String>()
        .into_bytes()
}

#[test]
fn exact_match_recovers_missing_and_extra_rows_in_sparse_and_dense_modes() -> Result<()> {
    let payload = recovery_payload();
    // Test both single-source-chunk payload (multiple text chunks sharing one source_chunk_hash)
    // and dense/hybrid mode (4-dim embeddings).
    for dense_dim in [None, Some(4usize)] {
        let policy = recovery_policy(dense_dim)?;
        let embedder = CountingDenseEmbedder::new(dense_dim.unwrap_or(4));
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
        let pk = object_partition_key("docs", "guides/recovery.md");
        let indexer = AutoRagIndexer::new(&target, &embedder, FastCdcParams::new(2048, 4096, 8192));

        let req = IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/recovery.md",
            etag: Some("etag-v1"),
            content_type: Some("text/markdown"),
            payload: &payload,
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1_700_000_001_000,
        };
        let fresh = indexer.index_object(req)?;
        let total = fresh.record.chunk_item_keys.len();
        assert!(total >= 3, "expected at least 3 chunks, got {total}");
        assert_eq!(fresh.record.source_chunk_hashes.len(), 1);
        let expected_rows = batch::query_object_items(&target, &schema, &pk)?;
        assert_eq!(expected_rows.len(), total);
        embedder.take_embedded_texts();

        let reindex_req = IndexObjectRequest {
            prev_record: Some(&fresh.record),
            now_ms: 1_700_000_002_000,
            ..req
        };

        // 1. Missing one middle row: must repair without re-embedding intact chunks.
        let missing_sk = chunk_sort_key(1);
        let expected_missing_body = match expected_rows[1].get("body") {
            Some(AttributeValue::S(s)) => s.clone(),
            other => panic!("expected string body, got {other:?}"),
        };
        target.table.delete_item(&DeleteItemReq {
            table_id: schema.id,
            key: TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(missing_sk.clone())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?.len(),
            total - 1
        );

        let recovered_missing = indexer.index_object(reindex_req)?;
        assert_eq!(recovered_missing.indexed_chunks, 1);
        assert_eq!(
            recovered_missing.skipped_unchanged_chunks,
            (total - 1) as u64
        );
        assert_eq!(
            recovered_missing.record.chunk_item_keys,
            fresh.record.chunk_item_keys
        );
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );
        if dense_dim.is_some() {
            assert_eq!(
                embedder.take_embedded_texts(),
                vec![expected_missing_body.clone()]
            );
        } else {
            assert!(embedder.take_embedded_texts().is_empty());
        }

        // Subsequent unchanged re-index hits the fast path with zero writes and zero embeds.
        let writes_before = target.batch_sizes.lock().len();
        let fast = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&recovered_missing.record),
            now_ms: 1_700_000_003_000,
            ..req
        })?;
        assert_eq!(fast.indexed_chunks, 0);
        assert_eq!(fast.skipped_unchanged_chunks, total as u64);
        assert_eq!(target.batch_sizes.lock().len(), writes_before);
        assert!(embedder.take_embedded_texts().is_empty());

        // A sibling from the same source chunk can have valid metadata and payload at the wrong slot.
        assert_ne!(
            expected_rows[0]["chunk_hash"],
            expected_rows[1]["chunk_hash"]
        );
        assert_eq!(
            expected_rows[0]["source_chunk_hash"],
            expected_rows[1]["source_chunk_hash"]
        );
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: stale_row_from(&expected_rows[1], &chunk_sort_key(0), 0),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let recovered_sibling = indexer.index_object(reindex_req)?;
        assert_eq!(recovered_sibling.indexed_chunks, 1);
        assert_eq!(
            recovered_sibling.record.chunk_item_keys,
            fresh.record.chunk_item_keys
        );
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );
        if dense_dim.is_some() {
            let AttributeValue::S(first_body) = &expected_rows[0]["body"] else {
                panic!("expected a text chunk body");
            };
            assert_eq!(embedder.take_embedded_texts(), [first_body.as_str()]);
        }

        // 2. Extra stale row sharing the same source_chunk_hash: must delete stale row cleanly.
        let stale_sk = chunk_sort_key(total + 5);
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: stale_row_from(&expected_rows[0], &stale_sk, total + 5),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?.len(),
            total + 1
        );

        let recovered_extra = indexer.index_object(reindex_req)?;
        assert_eq!(recovered_extra.indexed_chunks, 0);
        assert_eq!(recovered_extra.skipped_unchanged_chunks, total as u64);
        assert_eq!(
            recovered_extra.record.chunk_item_keys,
            fresh.record.chunk_item_keys
        );
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );
        assert!(embedder.take_embedded_texts().is_empty());

        // 3. Simultaneous missing row + extra stale row (same total count `total`, wrong key set).
        target.table.delete_item(&DeleteItemReq {
            table_id: schema.id,
            key: TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(missing_sk)),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: stale_row_from(&expected_rows[0], &stale_sk, total + 5),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?.len(),
            total
        );

        let recovered_both = indexer.index_object(reindex_req)?;
        assert_eq!(recovered_both.indexed_chunks, 1);
        assert_eq!(recovered_both.skipped_unchanged_chunks, (total - 1) as u64);
        assert_eq!(
            recovered_both.record.chunk_item_keys,
            fresh.record.chunk_item_keys
        );
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );
        if dense_dim.is_some() {
            assert_eq!(embedder.take_embedded_texts(), vec![expected_missing_body]);
        } else {
            assert!(embedder.take_embedded_texts().is_empty());
        }

        // 4. All rows wiped while prev_record intact: restores every row to match fresh build.
        for (_, sk) in &fresh.record.chunk_item_keys {
            target.table.delete_item(&DeleteItemReq {
                table_id: schema.id,
                key: TableKey {
                    pk: KeyScalar::String(pk.clone()),
                    sk: Some(KeyScalar::String(sk.clone())),
                },
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        assert!(batch::query_object_items(&target, &schema, &pk)?.is_empty());

        let recovered_all = indexer.index_object(reindex_req)?;
        assert_eq!(recovered_all.indexed_chunks, total as u64);
        assert_eq!(recovered_all.skipped_unchanged_chunks, 0);
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );
        if dense_dim.is_some() {
            assert_eq!(embedder.take_embedded_texts().len(), total);
        } else {
            assert!(embedder.take_embedded_texts().is_empty());
        }
    }
    Ok(())
}

#[test]
fn exact_match_repairs_corrupted_body_without_reusing_its_vector() -> Result<()> {
    for vector_attr in ["emb", "chunk_hash"] {
        let policy = recovery_policy(Some(4))?;
        let mut schema = default_rag_table_schema(TableId(910), &policy)?;
        schema.vector_indexes[0].vector_attr = vector_attr.into();
        let chunks = exact_chunks(2);
        let req = exact_chunk_request(&policy, &chunks);
        let target = PartialAckTarget::with_schema(&schema, None)?;
        let pk = object_partition_key(req.bucket, req.object_key);
        let embedder = CountingDenseEmbedder::new(4);
        let indexer = AutoRagIndexer::new(&target, &embedder, FastCdcParams::default());

        let fresh = indexer.index_object(req)?;
        let expected_rows = batch::query_object_items(&target, &schema, &pk)?;
        embedder.take_embedded_texts();
        assert_ne!(
            expected_rows[0][vector_attr], expected_rows[1][vector_attr],
            "vector_attr={vector_attr}"
        );

        let mut corrupted = expected_rows[0].clone();
        corrupted.insert("body".into(), expected_rows[1]["body"].clone());
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: corrupted,
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let repaired = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
        assert_eq!(repaired.indexed_chunks, 1, "vector_attr={vector_attr}");
        let expected_skipped = u64::from(vector_attr != "chunk_hash");
        assert_eq!(
            repaired.skipped_unchanged_chunks, expected_skipped,
            "vector_attr={vector_attr}"
        );
        let repaired_rows = batch::query_object_items(&target, &schema, &pk)?;
        assert_eq!(
            repaired_rows[1][vector_attr], expected_rows[1][vector_attr],
            "vector_attr={vector_attr}"
        );
        assert_eq!(repaired_rows, expected_rows, "vector_attr={vector_attr}");
        let expected_embedded: &[&str] = if vector_attr == "chunk_hash" {
            &["Distinct document chunk 0.", "Distinct document chunk 1."]
        } else {
            &["Distinct document chunk 0."]
        };
        assert_eq!(
            embedder.take_embedded_texts(),
            expected_embedded,
            "vector_attr={vector_attr}"
        );
    }
    Ok(())
}

#[test]
fn exact_match_skips_adjacent_identical_source_chunks_with_vector_body() -> Result<()> {
    let mut policy = recovery_policy(Some(4))?;
    policy.sparse_bm25 = false;
    policy.sparse_index_name = None;
    let mut schema = default_rag_table_schema(TableId(910), &policy)?;
    schema.vector_indexes[0].vector_attr = "body".into();
    let target = PartialAckTarget::with_schema(&schema, None)?;
    let chunks = [
        b"Repeated source chunk.".to_vec(),
        b"Repeated source chunk.".to_vec(),
    ];
    let req = exact_chunk_request(&policy, &chunks);
    let pk = object_partition_key(req.bucket, req.object_key);
    let cdc = FastCdcParams::default();
    let embedder = CountingDenseEmbedder::new(4);

    let fresh = AutoRagIndexer::new(&target, &embedder, cdc).index_object(req)?;
    assert_eq!(fresh.indexed_chunks, 2);
    assert_eq!(fresh.record.source_chunk_hashes.len(), 2);
    assert_eq!(
        fresh.record.source_chunk_hashes[0],
        fresh.record.source_chunk_hashes[1]
    );
    assert_eq!(embedder.take_embedded_texts(), ["Repeated source chunk."]);
    let expected_rows = batch::query_object_items(&target, &schema, &pk)?;
    assert!(
        expected_rows
            .iter()
            .all(|row| matches!(row.get("body"), Some(AttributeValue::V(_))))
    );
    let writes_before = target.batch_sizes.lock().len();

    let unchanged =
        AutoRagIndexer::new(&target, &NoopEmbedder, cdc).index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
    assert_eq!(unchanged.indexed_chunks, 0);
    assert_eq!(unchanged.skipped_unchanged_chunks, 2);
    assert_eq!(
        unchanged.record.chunk_item_keys,
        fresh.record.chunk_item_keys
    );
    assert_eq!(target.batch_sizes.lock().len(), writes_before);
    assert_eq!(
        batch::query_object_items(&target, &schema, &pk)?,
        expected_rows
    );
    Ok(())
}

#[test]
fn exact_match_repairs_corrupted_attributes_and_empty_doc_stale_rows() -> Result<()> {
    let chunks = exact_chunks(3);

    // Sparse mode: stray attribute, corrupted body, and stale rows on empty payload.
    {
        let policy = recovery_policy(None)?;
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
        let req = exact_chunk_request(&policy, &chunks);
        let pk = object_partition_key(req.bucket, req.object_key);
        let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::default());

        let fresh = indexer.index_object(req)?;
        let expected_rows = batch::query_object_items(&target, &schema, &pk)?;

        // Corrupt slot 1 with a stray attribute + mismatched body.
        let mut corrupted = expected_rows[1].clone();
        corrupted.insert("body".into(), AttributeValue::S("corrupted text".into()));
        corrupted.insert("emb".into(), AttributeValue::V(vec![1.0, 2.0, 3.0, 4.0]));
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: corrupted,
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let repaired = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
        assert_eq!(repaired.indexed_chunks, 1);
        assert_eq!(repaired.skipped_unchanged_chunks, 2);
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );

        // Simulated partial-write revert: slot 0 overwritten with slot 1's valid row data
        // (same key count and valid chunk_hash, but source_chunk_hash order no longer matches).
        let mut swapped = expected_rows[1].clone();
        swapped.insert("sk".into(), AttributeValue::S(chunk_sort_key(0)));
        swapped.insert("chunk_index".into(), AttributeValue::N("0".into()));
        target.table.put_item(&PutItemReq {
            table_id: schema.id,
            item: swapped,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let repaired_swap = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
        assert_eq!(repaired_swap.indexed_chunks, 1);
        assert_eq!(
            batch::query_object_items(&target, &schema, &pk)?,
            expected_rows
        );

        // Stale prev_record with truncated/empty chunk_item_keys must not short-circuit.
        let mut stale_rec = fresh.record.clone();
        stale_rec.chunk_item_keys.clear();
        let repaired_rec = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&stale_rec),
            ..req
        })?;
        assert_eq!(repaired_rec.indexed_chunks, 0);
        assert_eq!(repaired_rec.skipped_unchanged_chunks, 3);
        assert_eq!(
            repaired_rec.record.chunk_item_keys,
            fresh.record.chunk_item_keys
        );

        // Empty payload with prev_record = None must still delete leftover stale rows.
        let empty_req = IndexObjectRequest {
            exact_source_chunks: Some(&[]),
            prev_record: None,
            ..req
        };
        let cleaned = indexer.index_object(empty_req)?;
        assert_eq!(cleaned.indexed_chunks, 0);
        assert!(cleaned.record.chunk_item_keys.is_empty());
        assert!(batch::query_object_items(&target, &schema, &pk)?.is_empty());
    }

    // Dense mode: non-finite embedding vector and wrong-dimension vector must be re-embedded.
    {
        let policy = recovery_policy(Some(4))?;
        let embedder = CountingDenseEmbedder::new(4);
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
        let req = exact_chunk_request(&policy, &chunks);
        let pk = object_partition_key(req.bucket, req.object_key);
        let indexer = AutoRagIndexer::new(&target, &embedder, FastCdcParams::default());

        let fresh = indexer.index_object(req)?;
        let expected_rows = batch::query_object_items(&target, &schema, &pk)?;
        embedder.take_embedded_texts();

        // Missing embedding attribute and wrong-dimension vector must both be re-embedded.
        for bad_emb in [None, Some(AttributeValue::V(vec![1.0, 2.0]))] {
            let mut corrupted = expected_rows[2].clone();
            match bad_emb {
                Some(val) => {
                    corrupted.insert("emb".into(), val);
                }
                None => {
                    corrupted.remove("emb");
                }
            }
            target.table.put_item(&PutItemReq {
                table_id: schema.id,
                item: corrupted,
                condition: None,
                return_values: ReturnValues::None,
            })?;

            let repaired = indexer.index_object(IndexObjectRequest {
                prev_record: Some(&fresh.record),
                ..req
            })?;
            assert_eq!(repaired.indexed_chunks, 1);
            assert_eq!(repaired.skipped_unchanged_chunks, 2);
            assert_eq!(
                batch::query_object_items(&target, &schema, &pk)?,
                expected_rows
            );
            assert_eq!(
                embedder.take_embedded_texts(),
                vec!["Distinct document chunk 2."]
            );
        }
    }
    Ok(())
}

#[test]
fn resolve_table_attrs_reports_chunk_hash_proof_availability() -> Result<()> {
    let policy = recovery_policy(Some(4))?;
    let base = default_rag_table_schema(TableId(911), &policy)?;
    assert_eq!(
        resolve_table_attrs(&base, &policy)?.chunk_hash_proof,
        ChunkHashProof::Available
    );

    let mut custom = base.clone();
    custom.vector_indexes[0].vector_attr = "custom_vec".into();
    custom.validate()?;
    assert_eq!(
        resolve_table_attrs(&custom, &policy)?.chunk_hash_proof,
        ChunkHashProof::Available
    );

    for mutate in [
        |s: &mut TableSchema| s.key_schema.partition_key.name = "chunk_hash".into(),
        |s: &mut TableSchema| {
            if let Some(sk) = s.key_schema.sort_key.as_mut() {
                sk.name = "chunk_hash".into();
            }
        },
        |s: &mut TableSchema| s.sparse_indexes[0].attribute = "chunk_hash".into(),
        |s: &mut TableSchema| s.vector_indexes[0].vector_attr = "chunk_hash".into(),
    ] {
        let mut schema = base.clone();
        mutate(&mut schema);
        schema.validate()?;
        assert_eq!(
            resolve_table_attrs(&schema, &policy)?.chunk_hash_proof,
            ChunkHashProof::Unavailable
        );
    }
    Ok(())
}

#[test]
fn custom_schema_with_body_attr_chunk_hash_takes_full_path_and_indexes_correctly() -> Result<()> {
    let cdc = FastCdcParams::default();
    let chunks = exact_chunks(2);

    // Sparse-only custom schema where the body attribute is named `chunk_hash`.
    {
        let policy = recovery_policy(None)?;
        let mut schema = default_rag_table_schema(TableId(912), &policy)?;
        schema.sparse_indexes[0].attribute = "chunk_hash".into();
        schema.validate()?;
        assert_eq!(
            resolve_table_attrs(&schema, &policy)?.chunk_hash_proof,
            ChunkHashProof::Unavailable
        );

        let target = PartialAckTarget::with_schema(&schema, None)?;
        let req = exact_chunk_request(&policy, &chunks);
        let pk = object_partition_key(req.bucket, req.object_key);
        let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, cdc);

        let fresh = indexer.index_object(req)?;
        assert_eq!(fresh.indexed_chunks, 2);
        let rows = batch::query_object_items(&target, &schema, &pk)?;
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].get("chunk_hash"),
            Some(&AttributeValue::S("Distinct document chunk 0.".into()))
        );
        assert_eq!(
            rows[1].get("chunk_hash"),
            Some(&AttributeValue::S("Distinct document chunk 1.".into()))
        );

        // Re-indexing skips the exact-match fast path (proof unavailable) and runs the full path.
        let reindexed = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
        assert_eq!(reindexed.indexed_chunks, 0);
        assert_eq!(reindexed.skipped_unchanged_chunks, 0);
        assert_eq!(batch::query_object_items(&target, &schema, &pk)?, rows);

        // Deleting a row is repaired cleanly on the full path.
        target.table.delete_item(&DeleteItemReq {
            table_id: schema.id,
            key: TableKey {
                pk: KeyScalar::String(pk.clone()),
                sk: Some(KeyScalar::String(chunk_sort_key(1))),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let repaired = indexer.index_object(IndexObjectRequest {
            prev_record: Some(&fresh.record),
            ..req
        })?;
        assert_eq!(repaired.indexed_chunks, 1);
        assert_eq!(repaired.skipped_unchanged_chunks, 0);
        assert_eq!(batch::query_object_items(&target, &schema, &pk)?, rows);
    }

    // Hybrid custom schema where the body attribute is named `chunk_hash`: proof is unavailable,
    // so unchanged re-index skips the fast path and re-embeds rather than trusting unverified rows.
    {
        let policy = recovery_policy(Some(4))?;
        let mut schema = default_rag_table_schema(TableId(913), &policy)?;
        schema.sparse_indexes[0].attribute = "chunk_hash".into();
        schema.validate()?;
        let target = PartialAckTarget::with_schema(&schema, None)?;
        let req = exact_chunk_request(&policy, &chunks);
        let pk = object_partition_key(req.bucket, req.object_key);
        let embedder = CountingDenseEmbedder::new(4);

        let fresh = AutoRagIndexer::new(&target, &embedder, cdc).index_object(req)?;
        assert_eq!(fresh.indexed_chunks, 2);
        assert_eq!(embedder.take_embedded_texts().len(), 2);

        let err = AutoRagIndexer::new(&target, &NoopEmbedder, cdc)
            .index_object(IndexObjectRequest {
                prev_record: Some(&fresh.record),
                ..req
            })
            .unwrap_err();
        assert!(matches!(err, model::Error::InvalidArgument(_)));

        let reindexed =
            AutoRagIndexer::new(&target, &embedder, cdc).index_object(IndexObjectRequest {
                prev_record: Some(&fresh.record),
                ..req
            })?;
        assert_eq!(reindexed.indexed_chunks, 0);
        assert_eq!(reindexed.skipped_unchanged_chunks, 0);
        assert_eq!(embedder.take_embedded_texts().len(), 2);

        let deleted =
            AutoRagIndexer::new(&target, &embedder, cdc).index_object(IndexObjectRequest {
                exact_source_chunks: Some(&chunks[..1]),
                prev_record: Some(&reindexed.record),
                ..req
            })?;
        assert_eq!(deleted.indexed_chunks, 0);
        assert_eq!(deleted.skipped_unchanged_chunks, 0);
        assert_eq!(embedder.take_embedded_texts().len(), 1);
        assert_eq!(batch::query_object_items(&target, &schema, &pk)?.len(), 1);
    }

    // Custom schema with `vector_attr == "chunk_hash"` also skips the fast path and re-embeds.
    {
        let policy = recovery_policy(Some(4))?;
        let mut schema = default_rag_table_schema(TableId(914), &policy)?;
        schema.vector_indexes[0].vector_attr = "chunk_hash".into();
        schema.validate()?;
        let target = PartialAckTarget::with_schema(&schema, None)?;
        let req = exact_chunk_request(&policy, &chunks);
        let pk = object_partition_key(req.bucket, req.object_key);
        let embedder = CountingDenseEmbedder::new(4);

        let fresh = AutoRagIndexer::new(&target, &embedder, cdc).index_object(req)?;
        assert_eq!(fresh.indexed_chunks, 2);
        embedder.take_embedded_texts();

        let err = AutoRagIndexer::new(&target, &NoopEmbedder, cdc)
            .index_object(IndexObjectRequest {
                prev_record: Some(&fresh.record),
                ..req
            })
            .unwrap_err();
        assert!(matches!(err, model::Error::InvalidArgument(_)));

        let deleted =
            AutoRagIndexer::new(&target, &embedder, cdc).index_object(IndexObjectRequest {
                exact_source_chunks: Some(&chunks[..1]),
                prev_record: Some(&fresh.record),
                ..req
            })?;
        assert_eq!(deleted.indexed_chunks, 0);
        assert_eq!(deleted.skipped_unchanged_chunks, 0);
        assert_eq!(embedder.take_embedded_texts().len(), 1);
        let remaining = batch::query_object_items(&target, &schema, &pk)?;
        assert_eq!(remaining.len(), 1);
        assert!(matches!(
            remaining[0].get("chunk_hash"),
            Some(AttributeValue::V(_))
        ));
    }

    Ok(())
}

#[test]
fn near_limit_exact_source_chunk_indexes_and_repairs_through_user_batch_path() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("near-limit.img"), 16 << 20)?;
    let store = Arc::new(Store::new(group, Limits::default())?);
    let engine = TableEngine::new_for_test(store);
    let policy = test_policy()?;
    let schema = ensure_rag_table(&engine, TableId(915), &policy)?;

    let bucket = "docs";
    let object_key = "near-limit.txt";
    let pk = object_partition_key(bucket, object_key);
    let non_body_bytes = "pk".len()
        + pk.len()
        + "sk".len()
        + chunk_sort_key(0).len()
        + "bucket".len()
        + bucket.len()
        + "object_key".len()
        + object_key.len()
        + "policy_id".len()
        + policy.policy_id.len()
        + "chunk_index".len()
        + "0".len()
        + "chunk_hash".len()
        + 64
        + "source_chunk_hash".len()
        + 64
        + "body".len();
    let target_row_bytes = 409_500usize;
    let body_bytes = target_row_bytes - non_body_bytes;
    let spaces = body_bytes - "alpha".len() - "omega".len();
    let chunk_text = format!("alpha{}omega", " ".repeat(spaces));
    assert_eq!(chunk_text.len(), body_bytes);

    let exact_chunks = [chunk_text.into_bytes()];
    let req = IndexObjectRequest {
        policy: &policy,
        bucket,
        object_key,
        etag: Some("etag-near-limit"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(&exact_chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    };
    let indexer = AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::default());

    let fresh = indexer.index_object(req)?;
    assert_eq!(fresh.indexed_chunks, 1);
    assert_eq!(fresh.skipped_unchanged_chunks, 0);

    let rows = batch::query_object_items(&engine, &schema, &pk)?;
    assert_eq!(rows.len(), 1);
    validate_item_with_limit(&rows[0], target_row_bytes)?;
    assert!(validate_item_with_limit(&rows[0], target_row_bytes - 1).is_err());

    // Unchanged re-index hits the exact-match fast path without rewriting the near-limit row.
    let unchanged = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&fresh.record),
        now_ms: 1_700_000_002_000,
        ..req
    })?;
    assert_eq!(unchanged.indexed_chunks, 0);
    assert_eq!(unchanged.skipped_unchanged_chunks, 1);

    // Delete the row and verify repair succeeds through TableEngine's user-table batch path.
    engine.delete_item(&DeleteItemReq {
        table_id: schema.id,
        key: TableKey {
            pk: KeyScalar::String(pk.clone()),
            sk: Some(KeyScalar::String(chunk_sort_key(0))),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert!(batch::query_object_items(&engine, &schema, &pk)?.is_empty());

    let repaired = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&fresh.record),
        now_ms: 1_700_000_003_000,
        ..req
    })?;
    assert_eq!(repaired.indexed_chunks, 1);
    assert_eq!(repaired.skipped_unchanged_chunks, 0);

    let restored = batch::query_object_items(&engine, &schema, &pk)?;
    assert_eq!(restored, rows);
    validate_item_with_limit(&restored[0], target_row_bytes)?;
    Ok(())
}

#[test]
fn target_admission_and_indexing_reject_incompatible_specs() -> Result<()> {
    use contracts::table::{AttributeType, DistanceMetric, SparseMetric, SparseTokenizerMode};

    let policy = recovery_policy(Some(4))?;
    let base = default_rag_table_schema(TableId(910), &policy)?;
    let check = |change: fn(&mut TableSchema), reason: &str| -> Result<()> {
        let mut schema = base.clone();
        change(&mut schema);
        let err = crate::auto_rag::validate_rag_target(&schema, &policy).unwrap_err();
        assert!(
            matches!(&err, Error::InvalidArgument(message) if message.contains(reason)),
            "{err}"
        );
        let target = PartialAckTarget::with_schema(&schema, None)?;
        let indexer = AutoRagIndexer::new(&target, &NoopEmbedder, FastCdcParams::default());
        let chunks = [b"example".to_vec()];
        let result = indexer.index_object(exact_chunk_request(&policy, &chunks));
        assert!(matches!(result, Err(Error::InvalidArgument(message)) if message.contains(reason)));
        Ok(())
    };
    check(
        |s| s.sparse_indexes[0].tokenizer = SparseTokenizerMode::PreTokenizedSparse,
        "tokenizer",
    )?;
    check(
        |s| s.sparse_indexes[0].metric = SparseMetric::DotProduct,
        "metric",
    )?;
    check(
        |s| {
            s.sparse_indexes[0].metric = SparseMetric::Bm25 {
                k1_millis: 900,
                b_millis: 750,
            }
        },
        "metric",
    )?;
    check(|s| s.vector_indexes[0].dimension += 1, "dimension")?;
    check(
        |s| s.vector_indexes[0].metric = DistanceMetric::Dot,
        "Cosine",
    )?;
    check(
        |s| s.vector_indexes[0].vector_attr = "body".into(),
        "distinct",
    )?;
    check(|s| s.sparse_indexes[0].attribute = "emb".into(), "distinct")?;
    check(
        |s| s.key_schema.partition_key.kind = AttributeType::Number,
        "partition key",
    )?;
    check(
        |s| s.key_schema.partition_key.name = "bucket".into(),
        "metadata",
    )?;
    check(
        |s| s.sparse_indexes[0].attribute = "chunk_index".into(),
        "metadata",
    )?;
    check(
        |s| s.sparse_indexes[0].attribute = "policy_id".into(),
        "metadata",
    )?;
    check(|s| s.key_schema.sort_key = None, "sort key")?;
    check(|s| s.sparse_indexes.clear(), "missing configured sparse")?;
    check(|s| s.vector_indexes.clear(), "missing configured vector")
}

#[test]
fn ensure_target_validates_existing_tables_and_creates_missing_ones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("admission.img"), 16 << 20)?;
    let engine = TableEngine::new_for_test(Arc::new(Store::new(group, Limits::default())?));
    let policy = test_policy()?;
    let indexer = AutoRagIndexer::new(&engine, &NoopEmbedder, FastCdcParams::default());
    let chunks = [b"example".to_vec()];
    assert!(matches!(
        indexer.index_object(exact_chunk_request(&policy, &chunks)),
        Err(Error::NotFound)
    ));
    let created = ensure_rag_table(&engine, TableId(910), &policy)?;
    let existing = ensure_rag_table(&engine, TableId(911), &policy)?;
    assert_eq!(created, existing);

    let mut other = policy;
    other.target_table = "pretokenized_target".into();
    let mut schema = default_rag_table_schema(TableId(912), &other)?;
    schema.sparse_indexes[0].tokenizer = contracts::table::SparseTokenizerMode::PreTokenizedSparse;
    engine.create_table(&schema)?;
    assert!(matches!(ensure_rag_table(&engine, TableId(913), &other),
        Err(Error::InvalidArgument(message)) if message.contains("tokenizer")));
    Ok(())
}

#[test]
fn dense_only_targets_check_all_sparse_projections_before_embedding() -> Result<()> {
    use contracts::table::SparseTokenizerMode::{PreTokenizedSparse, UnicodeWordCjk2Gram};

    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join("projection.img"), 16 << 20)?;
    let engine = TableEngine::new_for_test(Arc::new(Store::new(group, Limits::default())?));
    let mut policy = recovery_policy(Some(4))?;
    let mut schema = default_rag_table_schema(TableId(910), &policy)?;
    policy.sparse_bm25 = false;
    policy.sparse_index_name = None;
    let embedder = CountingDenseEmbedder::new(4);
    let indexer = AutoRagIndexer::new(&engine, &embedder, FastCdcParams::default());
    let chunks = [b"example".to_vec()];
    schema.sparse_indexes[0].tokenizer = PreTokenizedSparse;
    engine.create_table(&schema)?;
    assert!(matches!(ensure_rag_table(&engine, schema.id, &policy),
        Err(Error::InvalidArgument(message)) if message.contains("tokenizer")));
    assert!(
        matches!(indexer.index_object(exact_chunk_request(&policy, &chunks)),
        Err(Error::InvalidArgument(message)) if message.contains("tokenizer"))
    );
    assert!(embedder.take_embedded_texts().is_empty());

    // An unrelated pretokenized index sees no value. A text index on body can coexist.
    policy.target_table = "compatible_dense".into();
    schema.name = policy.target_table.clone();
    schema.id = TableId(911);
    schema.sparse_indexes[0].attribute = "unrelated".into();
    let mut extra = schema.sparse_indexes[0].clone();
    extra.name = "extra".into();
    extra.tokenizer = UnicodeWordCjk2Gram;
    extra.attribute = "body".into();
    schema.sparse_indexes.push(extra);
    engine.create_table(&schema)?;
    ensure_rag_table(&engine, schema.id, &policy)?;
    let result = indexer.index_object(exact_chunk_request(&policy, &chunks))?;
    assert_eq!(result.indexed_chunks, 1);

    for (attr, tokenizer) in [
        ("emb", UnicodeWordCjk2Gram),
        ("chunk_index", UnicodeWordCjk2Gram),
        ("bucket", PreTokenizedSparse),
        ("chunk_hash", PreTokenizedSparse),
        ("pk", PreTokenizedSparse),
    ] {
        schema.sparse_indexes[1].attribute = attr.into();
        schema.sparse_indexes[1].tokenizer = tokenizer;
        assert!(
            matches!(crate::auto_rag::validate_rag_target(&schema, &policy),
            Err(Error::InvalidArgument(message)) if message.contains("extra"))
        );
    }
    Ok(())
}

fn fresh_oracle_rows(
    policy: &AutoRagPolicy,
    dense_dim: Option<usize>,
    fastcdc: FastCdcParams,
    req: IndexObjectRequest<'_>,
) -> Result<(IndexedObjectOutcome, Vec<Item>)> {
    let target = PartialAckTarget::new(policy, None)?;
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let pk = object_partition_key(req.bucket, req.object_key);
    let fresh_req = IndexObjectRequest {
        prev_record: None,
        ..req
    };
    let outcome = match dense_dim {
        Some(dim) => {
            let embedder = CountingDenseEmbedder::new(dim);
            AutoRagIndexer::new(&target, &embedder, fastcdc).index_object(fresh_req)?
        }
        None => AutoRagIndexer::new(&target, &NoopEmbedder, fastcdc).index_object(fresh_req)?,
    };
    let rows = batch::query_object_items(&target, &schema, &pk)?;
    Ok((outcome, rows))
}

#[test]
fn repeated_sections_incremental_update_matches_fresh_index_oracle() -> Result<()> {
    let boilerplate: Vec<u8> = (0..18)
        .map(|i| format!("Repeated boilerplate clause {i:02} with deterministic words.\n\n"))
        .collect::<String>()
        .into_bytes();
    let inserted = b"Inserted unique paragraph between repeated sections.".to_vec();
    let fastcdc = FastCdcParams::new(512, 1024, 2048);

    for dense_dim in [None, Some(4)] {
        let policy = recovery_policy(dense_dim)?;
        let target = PartialAckTarget::new(&policy, None)?;
        let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
        let embedder = CountingDenseEmbedder::new(dense_dim.unwrap_or(4));
        let pk = object_partition_key("docs", "guides/repeated.md");

        let index_step = |chunks: &[Vec<u8>], prev: Option<&DocChunkIndexRecord>, now_ms: u64| {
            let req = IndexObjectRequest {
                policy: &policy,
                bucket: "docs",
                object_key: "guides/repeated.md",
                etag: Some("etag-rep"),
                content_type: Some("text/plain"),
                payload: &[],
                exact_source_chunks: Some(chunks),
                prev_record: prev,
                now_ms,
            };
            let outcome = match dense_dim {
                Some(_) => AutoRagIndexer::new(&target, &embedder, fastcdc).index_object(req)?,
                None => AutoRagIndexer::new(&target, &NoopEmbedder, fastcdc).index_object(req)?,
            };
            let actual_rows = batch::query_object_items(&target, &schema, &pk)?;
            let (oracle, expected_rows) = fresh_oracle_rows(&policy, dense_dim, fastcdc, req)?;
            assert_eq!(actual_rows, expected_rows);
            assert_eq!(
                outcome.record.source_chunk_hashes,
                oracle.record.source_chunk_hashes
            );
            assert_eq!(
                outcome.record.chunk_item_keys,
                oracle.record.chunk_item_keys
            );
            Ok::<_, model::Error>((outcome, actual_rows.len()))
        };

        // 1. Two identical multi-chunk sections.
        let initial_chunks = vec![boilerplate.clone(), boilerplate.clone()];
        let (step1, count1) = index_step(&initial_chunks, None, 1_700_000_001_000)?;
        assert!(count1 >= 4 && count1 % 2 == 0);
        let _ = embedder.take_embedded_texts();

        // 2. Insert a small paragraph between the two identical sections.
        let inserted_chunks = vec![boilerplate.clone(), inserted.clone(), boilerplate.clone()];
        let (step2, count2) = index_step(&inserted_chunks, Some(&step1.record), 1_700_000_002_000)?;
        assert_eq!(count2, count1 + 1);
        if dense_dim.is_some() {
            assert_eq!(
                embedder.take_embedded_texts(),
                vec!["Inserted unique paragraph between repeated sections."]
            );
        }

        // 3. Add a third identical boilerplate section: must not multiply rows quadratically
        //    and must reuse the cached boilerplate embeddings without re-embedding.
        let grown_chunks = vec![
            boilerplate.clone(),
            inserted.clone(),
            boilerplate.clone(),
            boilerplate.clone(),
        ];
        let (step3, count3) = index_step(&grown_chunks, Some(&step2.record), 1_700_000_003_000)?;
        assert_eq!(count3, count1 + 1 + count1 / 2);
        if dense_dim.is_some() {
            assert!(embedder.take_embedded_texts().is_empty());
        }

        // 4. Shrink back to a single boilerplate section: stale rows must be deleted cleanly.
        let shrunk_chunks = vec![boilerplate.clone()];
        let (_step4, count4) = index_step(&shrunk_chunks, Some(&step3.record), 1_700_000_004_000)?;
        assert_eq!(count4, count1 / 2);
        if dense_dim.is_some() {
            assert!(embedder.take_embedded_texts().is_empty());
        }
    }

    // Also verify end-to-end FastCDC splitting on raw bytes with repeated identical sections.
    let policy = recovery_policy(Some(4))?;
    let target = PartialAckTarget::new(&policy, None)?;
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let embedder = CountingDenseEmbedder::new(4);
    let pk = object_partition_key("docs", "guides/fastcdc-repeated.md");
    let section: String = (0..60)
        .map(|i| format!("FastCDC repeated section line {i:03} with stable content.\n"))
        .collect();
    let doc_v1 = format!("{section}\n{section}");
    let doc_v2 = format!("{section}\nInserted bridge paragraph for FastCDC.\n\n{section}");

    let req_v1 = IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/fastcdc-repeated.md",
        etag: Some("etag-v1"),
        content_type: Some("text/markdown"),
        payload: doc_v1.as_bytes(),
        exact_source_chunks: None,
        prev_record: None,
        now_ms: 1_700_000_010_000,
    };
    let out_v1 = AutoRagIndexer::new(&target, &embedder, fastcdc).index_object(req_v1)?;
    let _ = embedder.take_embedded_texts();

    let req_v2 = IndexObjectRequest {
        etag: Some("etag-v2"),
        payload: doc_v2.as_bytes(),
        prev_record: Some(&out_v1.record),
        now_ms: 1_700_000_011_000,
        ..req_v1
    };
    let out_v2 = AutoRagIndexer::new(&target, &embedder, fastcdc).index_object(req_v2)?;
    let actual_v2 = batch::query_object_items(&target, &schema, &pk)?;
    let (oracle_v2, expected_v2) = fresh_oracle_rows(&policy, Some(4), fastcdc, req_v2)?;
    assert_eq!(actual_v2, expected_v2);
    assert_eq!(
        out_v2.record.chunk_item_keys,
        oracle_v2.record.chunk_item_keys
    );
    assert_eq!(
        out_v2.record.source_chunk_hashes,
        oracle_v2.record.source_chunk_hashes
    );
    Ok(())
}

#[test]
fn identical_bytes_across_distinct_sources_rename_reingest_policy_and_empty_boundaries()
-> Result<()> {
    let policy = recovery_policy(Some(4))?;
    let target = PartialAckTarget::new(&policy, None)?;
    let schema = target.get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?;
    let embedder = CountingDenseEmbedder::new(4);
    let fastcdc = FastCdcParams::default();
    let indexer = AutoRagIndexer::new(&target, &embedder, fastcdc);

    let shared_chunks = vec![
        b"Shared identical document section alpha.".to_vec(),
        b"Shared identical document section alpha.".to_vec(),
    ];

    // 1. Two distinct sources with identical bytes stay isolated.
    let req_a = IndexObjectRequest {
        policy: &policy,
        bucket: "docs",
        object_key: "guides/a.md",
        etag: Some("etag-same"),
        content_type: Some("text/plain"),
        payload: &[],
        exact_source_chunks: Some(&shared_chunks),
        prev_record: None,
        now_ms: 1_700_000_001_000,
    };
    let req_b = IndexObjectRequest {
        object_key: "guides/b.md",
        ..req_a
    };
    let out_a = indexer.index_object(req_a)?;
    let out_b = indexer.index_object(req_b)?;
    let pk_a = object_partition_key("docs", "guides/a.md");
    let pk_b = object_partition_key("docs", "guides/b.md");
    let rows_a = batch::query_object_items(&target, &schema, &pk_a)?;
    let rows_b = batch::query_object_items(&target, &schema, &pk_b)?;
    assert_eq!(rows_a.len(), 2);
    assert_eq!(rows_b.len(), 2);
    assert!(
        rows_a
            .iter()
            .all(|r| r.get("object_key") == Some(&AttributeValue::S("guides/a.md".into())))
    );
    assert!(
        rows_b
            .iter()
            .all(|r| r.get("object_key") == Some(&AttributeValue::S("guides/b.md".into())))
    );

    // 2. Rename/move: indexing new key with identical bytes (even with old key's prev_record)
    //    must not short-circuit or reuse old key's identity.
    let _ = embedder.take_embedded_texts();
    let req_renamed = IndexObjectRequest {
        object_key: "guides/renamed.md",
        prev_record: Some(&out_a.record),
        now_ms: 1_700_000_002_000,
        ..req_a
    };
    let out_renamed = indexer.index_object(req_renamed)?;
    let pk_renamed = object_partition_key("docs", "guides/renamed.md");
    let rows_renamed = batch::query_object_items(&target, &schema, &pk_renamed)?;
    let (_oracle_renamed, expected_renamed) =
        fresh_oracle_rows(&policy, Some(4), fastcdc, req_renamed)?;
    assert_eq!(out_renamed.indexed_chunks, 2);
    assert_eq!(rows_renamed, expected_renamed);
    assert_eq!(
        embedder.take_embedded_texts(),
        vec!["Shared identical document section alpha."]
    );

    // 3. Delete source A: source B remains intact; re-ingest after delete (both fresh and
    //    with stale prev_record) restores exact rows.
    let deleted =
        indexer.delete_object_chunks(&policy, "docs", "guides/a.md", Some(&out_a.record))?;
    assert_eq!(deleted, 2);
    assert!(batch::query_object_items(&target, &schema, &pk_a)?.is_empty());
    assert_eq!(batch::query_object_items(&target, &schema, &pk_b)?, rows_b);

    let _ = embedder.take_embedded_texts();
    let reingested = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&out_a.record),
        now_ms: 1_700_000_003_000,
        ..req_a
    })?;
    assert_eq!(reingested.indexed_chunks, 2);
    assert_eq!(batch::query_object_items(&target, &schema, &pk_a)?, rows_a);
    assert_eq!(
        embedder.take_embedded_texts(),
        vec!["Shared identical document section alpha."]
    );

    // 4. Different policy_id targeting the same table/object must not reuse another policy's
    //    cached embedding even when chunk text is identical.
    let mut other_policy = policy.clone();
    other_policy.policy_id = "other-embed-policy".into();
    let _ = embedder.take_embedded_texts();
    let other_out = indexer.index_object(IndexObjectRequest {
        policy: &other_policy,
        prev_record: None,
        now_ms: 1_700_000_004_000,
        ..req_a
    })?;
    assert_eq!(other_out.indexed_chunks, 2);
    assert_eq!(other_out.skipped_unchanged_chunks, 0);
    assert_eq!(
        embedder.take_embedded_texts(),
        vec!["Shared identical document section alpha."]
    );

    // 5. Empty content boundary: transition non-empty -> empty -> non-empty cleanly.
    let empty_out = indexer.index_object(IndexObjectRequest {
        policy: &other_policy,
        exact_source_chunks: None,
        payload: b"",
        prev_record: Some(&other_out.record),
        now_ms: 1_700_000_005_000,
        ..req_a
    })?;
    assert_eq!(empty_out.indexed_chunks, 0);
    assert!(empty_out.record.chunk_item_keys.is_empty());
    assert!(empty_out.record.source_chunk_hashes.is_empty());
    assert!(batch::query_object_items(&target, &schema, &pk_a)?.is_empty());

    let restored_after_empty = indexer.index_object(IndexObjectRequest {
        policy: &policy,
        prev_record: Some(&empty_out.record),
        now_ms: 1_700_000_006_000,
        ..req_a
    })?;
    assert_eq!(restored_after_empty.indexed_chunks, 2);
    assert_eq!(batch::query_object_items(&target, &schema, &pk_a)?, rows_a);
    assert_eq!(batch::query_object_items(&target, &schema, &pk_b)?, rows_b);
    assert_eq!(out_b.indexed_chunks, 2);
    Ok(())
}

#[test]
fn hybrid_reuse_requires_matching_policy_even_when_text_equals_policy_id() -> Result<()> {
    struct ModelA;
    impl ChunkEmbedder for ModelA {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            Ok(vec![vec![-1.0; 4]; texts.len()])
        }
    }

    let policy_a = recovery_policy(Some(4))?;
    let mut policy_b = policy_a.clone();
    policy_b.policy_id = "second-policy".into();
    policy_b.dense_embed.as_mut().unwrap().model = "second-model".into();
    let schema = default_rag_table_schema(TableId(914), &policy_a)?;

    // Repeated text equal to B's ID must not authorize reuse of A's vectors.
    let chunks = vec![policy_b.policy_id.as_bytes().to_vec(); 2];
    let req_a = exact_chunk_request(&policy_a, &chunks);
    let req_b = exact_chunk_request(&policy_b, &chunks);
    let pk = object_partition_key(req_b.bucket, req_b.object_key);
    let cdc = FastCdcParams::default();
    let target = PartialAckTarget::with_schema(&schema, None)?;
    AutoRagIndexer::new(&target, &ModelA, cdc).index_object(req_a)?;

    let fresh = PartialAckTarget::with_schema(&schema, None)?;
    AutoRagIndexer::new(&fresh, &CountingDenseEmbedder::new(4), cdc).index_object(req_b)?;
    let expected = batch::query_object_items(&fresh, &schema, &pk)?;
    assert_eq!(expected.len(), 2);
    assert_ne!(batch::query_object_items(&target, &schema, &pk)?, expected);

    let model_b = CountingDenseEmbedder::new(4);
    let indexer = AutoRagIndexer::new(&target, &model_b, cdc);
    let updated = indexer.index_object(req_b)?;
    assert_eq!(batch::query_object_items(&target, &schema, &pk)?, expected);
    assert_eq!(model_b.take_embedded_texts(), [policy_b.policy_id.as_str()]);

    let repeated = indexer.index_object(IndexObjectRequest {
        prev_record: Some(&updated.record),
        ..req_b
    })?;
    assert_eq!(repeated.skipped_unchanged_chunks, 2);
    assert!(model_b.take_embedded_texts().is_empty());
    assert_eq!(batch::query_object_items(&target, &schema, &pk)?, expected);
    Ok(())
}
