#![forbid(unsafe_code)]
//! Incremental chunk planning, diffing, cache reuse, and embedding population for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, ChunkEmbedder, IndexObjectRequest, IndexedObjectOutcome, PlannedChunk,
    batch::{ExistingItem, apply_batch_ops, build_chunk_write_ops, query_object_items},
    chunk_sort_key, object_partition_key,
};
use crate::auto_rag::{
    chunker::{self, ContentFormat},
    diff::{self, SourceChunk},
    schema::{ChunkHashProof, ResolvedRagTableAttrs, resolve_table_attrs},
    store::encode_tagged_index,
};
use contracts::{
    auto_rag::{DerivationFingerprint, DocChunkIndexRecord},
    table::{AttributeValue, BatchWriteOp, Item, TableId, TableName, TableSchema},
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    rc::Rc,
};

impl AutoRagIndexer<'_> {
    /// Incrementally chunk, diff, optionally embed, and upsert object chunks into `target_table`.
    pub fn index_object(&self, req: IndexObjectRequest<'_>) -> Result<IndexedObjectOutcome> {
        let table_name = TableName::parse(&req.policy.target_table)?;
        let schema = self.target.get_table_schema_by_name(&table_name)?;
        self.index_object_into_schema(req, &schema)
    }

    /// Incrementally chunk, diff, optionally embed, and upsert object chunks into an explicit
    /// generation `target_table_id` (for staging generation `n+1` backfills).
    pub fn index_object_into_table_id(
        &self,
        req: IndexObjectRequest<'_>,
        target_table_id: TableId,
    ) -> Result<IndexedObjectOutcome> {
        let schema = self.target.get_table_schema_by_id(target_table_id)?;
        self.index_object_into_schema(req, &schema)
    }

    fn index_object_into_schema(
        &self,
        req: IndexObjectRequest<'_>,
        schema: &TableSchema,
    ) -> Result<IndexedObjectOutcome> {
        let (ops, outcome) = self.plan_object_write_ops(req, schema)?;
        apply_batch_ops(self.target, schema.id, ops)?;
        Ok(outcome)
    }

    /// Plan incremental chunk write operations and resulting [`IndexedObjectOutcome`]
    /// for an explicit `schema` without yet committing the [`BatchWriteOp`]s.
    pub(crate) fn plan_object_write_ops(
        &self,
        req: IndexObjectRequest<'_>,
        schema: &TableSchema,
    ) -> Result<(Vec<BatchWriteOp>, IndexedObjectOutcome)> {
        validate_object_request(&req)?;
        let attrs = resolve_table_attrs(schema, req.policy)?;

        let derivation = DerivationFingerprint::new(
            req.policy,
            schema,
            ContentFormat::detect(req.content_type, req.object_key) as u8,
            req.exact_source_chunks.is_none().then_some(self.fastcdc),
        );
        // Both reuse paths consume only a record proven to describe this derivation.
        let mut req = req;
        req.prev_record = req.prev_record.filter(|prev| {
            prev.derivation == Some(derivation)
                && prev.policy_id == req.policy.policy_id
                && prev.bucket == req.bucket
                && prev.object_key == req.object_key
        });
        let source_chunks: Vec<SourceChunk<'_>> = match req.exact_source_chunks {
            Some(chunks) => diff::from_exact_source_chunks(chunks),
            None => diff::split_fastcdc_source_chunks(req.payload, self.fastcdc),
        };
        let old_hashes = req
            .prev_record
            .map(|r| r.source_chunk_hashes.as_slice())
            .unwrap_or(&[]);
        let diff_res = diff::diff_source_chunks(old_hashes, &source_chunks);

        let pk = object_partition_key(req.bucket, req.object_key);
        let existing_items = query_object_items(self.target, schema, &pk)?;

        let mut planned = plan_chunks(&req, &source_chunks);
        if req.prev_record.is_some()
            && diff_res.exact_match
            && fast_path_matches_target(&req, &attrs, &pk, &planned, &existing_items)
        {
            let chunk_item_keys = req
                .prev_record
                .map(|r| r.chunk_item_keys.clone())
                .unwrap_or_default();
            return Ok((
                Vec::new(),
                IndexedObjectOutcome {
                    record: build_chunk_record(
                        &req,
                        Some(derivation),
                        diff_res.new_hashes,
                        chunk_item_keys,
                    )?,
                    indexed_chunks: 0,
                    skipped_unchanged_chunks: existing_items.len() as u64,
                },
            ));
        }

        let (by_sk, by_body) = index_existing_items(existing_items, &req, &attrs, &planned);
        let skipped_unchanged_chunks =
            reuse_cached_chunks(&mut planned, &by_body, attrs.vec_attr_dim.is_some());
        drop(by_body);
        if let Some((_, expected_dim)) = &attrs.vec_attr_dim {
            populate_missing_embeddings(
                &mut planned,
                self.embedder,
                self.embed_batch_size,
                *expected_dim,
            )?;
        }

        let (ops, chunk_item_keys, indexed_chunks) =
            build_chunk_write_ops(&req, &attrs, &pk, planned, by_sk);
        Ok((
            ops,
            IndexedObjectOutcome {
                record: build_chunk_record(
                    &req,
                    Some(derivation),
                    diff_res.new_hashes,
                    chunk_item_keys,
                )?,
                indexed_chunks,
                skipped_unchanged_chunks,
            },
        ))
    }
}

/// Coalesce identical missing texts over the whole bounded plan, not just each provider batch.
/// Each plan belongs to one indexing request and embedder configuration, so exact text equality
/// is sufficient here and no identity or embedding is retained across requests.
fn populate_missing_embeddings(
    planned: &mut [PlannedChunk<'_>],
    embedder: &dyn ChunkEmbedder,
    batch_size: usize,
    expected_dim: usize,
) -> Result<()> {
    let mut unique_missing = Vec::new();
    let mut duplicate_missing = Vec::new();
    {
        // Keep first occurrence order for batching and borrow the actual text (no digest
        // collisions or extra text allocations). Drop the lookup before mutating the plan.
        let mut first_by_text = HashMap::new();
        for (idx, chunk) in planned.iter().enumerate() {
            if chunk.cached_emb.is_some() {
                continue;
            }
            match first_by_text.entry(chunk.text.as_str()) {
                Entry::Vacant(entry) => {
                    entry.insert(idx);
                    unique_missing.push(idx);
                }
                Entry::Occupied(entry) => duplicate_missing.push((idx, *entry.get())),
            }
        }
    }

    for batch in unique_missing.chunks(batch_size) {
        let texts: Vec<&str> = batch.iter().map(|&i| planned[i].text.as_str()).collect();
        let vecs = embedder.embed_batch(&texts)?;
        if vecs.len() != batch.len() {
            return Err(Error::backend_message(
                "ChunkEmbedder returned mismatched embedding count",
            ));
        }
        for (&idx, vec) in batch.iter().zip(vecs) {
            if vec.len() != expected_dim || vec.iter().any(|x| !x.is_finite()) {
                return Err(Error::InvalidArgument(
                    "ChunkEmbedder returned invalid dimension or non-finite vector".into(),
                ));
            }
            planned[idx].cached_emb = Some(Rc::new(vec));
        }
    }
    for (idx, representative) in duplicate_missing {
        planned[idx].cached_emb = planned[representative].cached_emb.clone();
    }
    Ok(())
}

fn validate_object_request(req: &IndexObjectRequest<'_>) -> Result<()> {
    req.policy.validate()?;
    let total_bytes = req
        .exact_source_chunks
        .map(|chunks| chunks.iter().map(|c| c.len() as u64).sum::<u64>())
        .unwrap_or(req.payload.len() as u64);
    if total_bytes > req.policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    Ok(())
}

pub(super) fn build_chunk_record(
    req: &IndexObjectRequest<'_>,
    derivation: Option<DerivationFingerprint>,
    source_chunk_hashes: Vec<String>,
    chunk_item_keys: Vec<(String, String)>,
) -> Result<DocChunkIndexRecord> {
    let record = DocChunkIndexRecord {
        derivation,
        policy_id: req.policy.policy_id.clone(),
        bucket: req.bucket.to_owned(),
        object_key: req.object_key.to_owned(),
        source_etag: req.etag.map(str::to_owned),
        source_chunk_hashes,
        chunk_item_keys,
        updated_at_ms: req.now_ms,
    };
    // Validate the final record before either direct writes or backfill can
    // dispatch even the first delete. Encoding alone allocates no slab extent.
    encode_tagged_index(&record)?;
    Ok(record)
}

fn plan_chunks<'src>(
    req: &IndexObjectRequest<'_>,
    source_chunks: &'src [SourceChunk<'_>],
) -> Vec<PlannedChunk<'src>> {
    let format = ContentFormat::detect(req.content_type, req.object_key);
    let mut planned = Vec::new();
    for src in source_chunks {
        let Some(text) = src.as_text() else {
            continue;
        };
        let src_hash = src.blake3_hex.as_str();
        let chunks = chunker::chunk_text(
            text,
            format,
            req.policy.chunk_tokens,
            req.policy.chunk_overlap,
        );
        for tc in chunks {
            planned.push(PlannedChunk {
                chunk_hash: Rc::new(diff::blake3_hex(tc.text.as_bytes())),
                text: Rc::new(tc.text),
                source_chunk_hash: src_hash,
                cached_emb: None,
            });
        }
    }
    planned
}

fn reuse_cached_chunks(
    planned: &mut [PlannedChunk<'_>],
    by_body: &CachedBodies,
    requires_dense_emb: bool,
) -> u64 {
    let mut skipped_unchanged_chunks = 0;
    for chunk in planned {
        if let Some((body, emb)) = by_body.get_key_value(&chunk.text) {
            chunk.text = Rc::clone(body);
            chunk.cached_emb = emb.clone();
            if !requires_dense_emb || emb.is_some() {
                skipped_unchanged_chunks += 1;
            }
        }
    }
    skipped_unchanged_chunks
}

impl ResolvedRagTableAttrs {
    fn writes_body(&self) -> bool {
        !self
            .vec_attr_dim
            .as_ref()
            .is_some_and(|(attr, _)| attr == &self.body_attr)
    }

    fn payload_overrides(&self, attr: &str) -> bool {
        (self.writes_body() && attr == self.body_attr)
            || self.vec_attr_dim.as_ref().is_some_and(|(v, _)| v == attr)
    }
}

fn expected_item_attr_count(attrs: &ResolvedRagTableAttrs) -> usize {
    let writes_body = attrs.writes_body();
    let mut keys = [""; 6];
    let mut count = 0usize;
    let mut insert = |key: &'static str| {
        if !keys[..count].contains(&key) {
            keys[count] = key;
            count += 1;
        }
    };
    insert("bucket");
    insert("object_key");
    insert("policy_id");
    insert("chunk_index");
    insert("chunk_hash");
    insert("source_chunk_hash");

    let mut extra = 0usize;
    let dyn_keys: [Option<&str>; 4] = [
        Some(attrs.pk_attr.as_str()),
        Some(attrs.sk_attr.as_str()),
        writes_body.then_some(attrs.body_attr.as_str()),
        attrs.vec_attr_dim.as_ref().map(|(attr, _)| attr.as_str()),
    ];
    for (idx, key) in dyn_keys.into_iter().enumerate() {
        let Some(key) = key else { continue };
        if keys[..count].contains(&key) {
            continue;
        }
        if dyn_keys[..idx].contains(&Some(key)) {
            continue;
        }
        extra += 1;
    }
    count + extra
}

fn parse_chunk_slot(sk: &str, expected_keys: &[(String, String)]) -> Option<usize> {
    let idx = sk.strip_prefix("chunk#")?.parse::<usize>().ok()?;
    let (_, expected_sk) = expected_keys.get(idx)?;
    (expected_sk == sk).then_some(idx)
}

fn is_canonical_usize(raw: &str, expected: usize) -> bool {
    raw.bytes().all(|b| b.is_ascii_digit())
        && (raw.len() == 1 || !raw.starts_with('0'))
        && raw.parse::<usize>().ok() == Some(expected)
}

fn matches_source_identity(item: &Item, req: &IndexObjectRequest<'_>) -> bool {
    use crate::auto_rag::schema::chunk_fields::{BUCKET, OBJECT_KEY, POLICY_ID};

    matches!(item.get(POLICY_ID), Some(AttributeValue::S(v)) if v == &req.policy.policy_id)
        && matches!(item.get(BUCKET), Some(AttributeValue::S(v)) if v == req.bucket)
        && matches!(item.get(OBJECT_KEY), Some(AttributeValue::S(v)) if v == req.object_key)
}

fn fast_path_matches_target(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    planned: &[PlannedChunk<'_>],
    existing_items: &[Item],
) -> bool {
    if attrs.chunk_hash_proof != ChunkHashProof::Available {
        return false;
    }
    let Some(prev) = req.prev_record else {
        return false;
    };

    let expected_len = planned.len();
    if prev.chunk_item_keys.len() != expected_len || existing_items.len() != expected_len {
        return false;
    }
    if !prev
        .chunk_item_keys
        .iter()
        .enumerate()
        .all(|(idx, (rec_pk, rec_sk))| rec_pk == pk && *rec_sk == chunk_sort_key(idx))
    {
        return false;
    }

    let writes_body = attrs.writes_body();
    let expected_attr_count = expected_item_attr_count(attrs);

    let mut seen_slots = vec![false; expected_len];
    for item in existing_items {
        if item.len() != expected_attr_count {
            return false;
        }
        let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
            return false;
        };
        let Some(idx) = parse_chunk_slot(sk, &prev.chunk_item_keys) else {
            return false;
        };
        if seen_slots[idx] {
            return false;
        }
        seen_slots[idx] = true;
        let expected = &planned[idx];
        if !attrs.payload_overrides(&attrs.pk_attr)
            && !matches!(item.get(&attrs.pk_attr), Some(AttributeValue::S(v)) if v == pk)
        {
            return false;
        }
        if !matches_source_identity(item, req) {
            return false;
        }
        if !attrs.payload_overrides("chunk_index")
            && !matches!(
                item.get("chunk_index"),
                Some(AttributeValue::N(n)) if is_canonical_usize(n, idx)
            )
        {
            return false;
        }
        if writes_body
            && !matches!(item.get(&attrs.body_attr), Some(AttributeValue::S(body)) if body == &*expected.text)
        {
            return false;
        }
        if !verify_chunk_hash(item, attrs, &expected.chunk_hash) {
            return false;
        }
        if !attrs.payload_overrides("source_chunk_hash")
            && !matches!(item.get("source_chunk_hash"), Some(AttributeValue::S(h)) if h == expected.source_chunk_hash)
        {
            return false;
        }
        if let Some((vec_attr, dim)) = &attrs.vec_attr_dim
            && !matches!(
                item.get(vec_attr),
                Some(AttributeValue::V(v)) if v.len() == *dim && v.iter().all(|x| x.is_finite())
            )
        {
            return false;
        }
    }

    true
}

/// Verify that `item` carries independent `chunk_hash` proof for `expected_hash`.
///
/// Proof is only available when no resolved key, body, or vector attribute aliases `"chunk_hash"`.
fn verify_chunk_hash(item: &Item, attrs: &ResolvedRagTableAttrs, expected_hash: &str) -> bool {
    attrs.chunk_hash_proof == ChunkHashProof::Available
        && matches!(
            item.get("chunk_hash"),
            Some(AttributeValue::S(hash)) if hash == expected_hash
        )
}

type CachedBodies = HashMap<Rc<String>, Option<Rc<Vec<f32>>>>;

fn index_existing_items(
    items: Vec<Item>,
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    planned: &[PlannedChunk<'_>],
) -> (BTreeMap<String, ExistingItem>, CachedBodies) {
    // A row may move to another slot after editing. Reuse a single deduplicated payload
    // template per exact planned text only when the row's source/policy identity and
    // independent chunk-hash proof both match the current request.
    let expected_hashes_by_body: HashMap<_, _> = planned
        .iter()
        .map(|chunk| (chunk.text.as_str(), chunk.chunk_hash.as_str()))
        .collect();
    let mut by_sk = BTreeMap::new();
    let mut by_body = CachedBodies::new();

    for item in items {
        let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
            continue;
        };
        let sk = sk.clone();
        let body_matches_plan = req.prev_record.is_some()
            && matches_source_identity(&item, req)
            && matches!(
                item.get(&attrs.body_attr),
                Some(AttributeValue::S(body)) if expected_hashes_by_body
                    .get(body.as_str())
                    .is_some_and(|hash| verify_chunk_hash(&item, attrs, hash))
            );
        let vec_attr_dim = attrs.vec_attr_dim.as_ref();
        let existing = ExistingItem::new(item, &attrs.body_attr, vec_attr_dim);
        if body_matches_plan && let Some(body) = &existing.body {
            let emb = existing
                .emb
                .as_ref()
                .filter(|v| {
                    vec_attr_dim
                        .is_some_and(|(_, dim)| v.len() == *dim && v.iter().all(|x| x.is_finite()))
                })
                .cloned();
            match by_body.entry(Rc::clone(body)) {
                Entry::Vacant(slot) => {
                    slot.insert(emb);
                }
                Entry::Occupied(mut slot) => {
                    if slot.get().is_none() && emb.is_some() {
                        slot.insert(emb);
                    }
                }
            }
        }
        by_sk.insert(sk, existing);
    }
    (by_sk, by_body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_rag::indexer::PolicyRevisionSuperseded;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct CountingEmbedder {
        calls: Mutex<Vec<Vec<String>>>,
        fail_on_call: Option<usize>,
    }

    impl CountingEmbedder {
        fn embedding(text: &str) -> Vec<f32> {
            vec![text.len() as f32, text.bytes().map(f32::from).sum()]
        }
    }

    impl ChunkEmbedder for CountingEmbedder {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            let mut calls = self.calls.lock();
            calls.push(texts.iter().map(|text| (*text).to_owned()).collect());
            if self.fail_on_call == Some(calls.len()) {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            Ok(texts.iter().map(|text| Self::embedding(text)).collect())
        }
    }

    fn chunk(text: &str) -> PlannedChunk<'static> {
        let hash = diff::blake3_hex(text.as_bytes());
        PlannedChunk {
            text: Rc::new(text.to_owned()),
            chunk_hash: Rc::new(hash),
            source_chunk_hash: "test-source",
            cached_emb: None,
        }
    }

    #[test]
    fn coalesces_missing_texts_across_batches_and_preserves_cached_slots() -> Result<()> {
        let embedder = CountingEmbedder::default();
        let cached_emb = Rc::new(vec![7.0, 9.0]);
        let mut cached = chunk("cached");
        cached.cached_emb = Some(Rc::clone(&cached_emb));
        // Ten separately planned copies of the boilerplate, interleaved with distinct texts.
        let mut planned = vec![
            cached,
            chunk("boilerplate"),
            chunk("other"),
            chunk("boilerplate"),
            chunk("third"),
        ];
        planned.extend((0..8).map(|_| chunk("boilerplate")));

        populate_missing_embeddings(&mut planned, &embedder, 2, 2)?;

        assert_eq!(
            *embedder.calls.lock(),
            [vec!["boilerplate", "other"], vec!["third"]]
        );
        assert!(Rc::ptr_eq(
            planned[0].cached_emb.as_ref().unwrap(),
            &cached_emb
        ));
        let shared = planned[1].cached_emb.as_ref().unwrap();
        for slot in &planned[1..] {
            let emb = slot.cached_emb.as_ref().unwrap();
            assert_eq!(**emb, CountingEmbedder::embedding(&slot.text));
            if slot.text.as_str() == "boilerplate" {
                assert!(Rc::ptr_eq(emb, shared));
            }
        }

        // Warm and empty plans must not make empty or redundant requests.
        populate_missing_embeddings(&mut planned, &embedder, 2, 2)?;
        populate_missing_embeddings(&mut [], &embedder, 2, 2)?;
        assert_eq!(embedder.calls.lock().len(), 2);

        // Even the same embedder must recompute for an independent fresh plan.
        let mut fresh = [chunk("boilerplate"), chunk("boilerplate")];
        populate_missing_embeddings(&mut fresh, &embedder, 1, 2)?;
        assert_eq!(embedder.calls.lock()[2], ["boilerplate"]);
        assert_eq!(embedder.calls.lock().len(), 3);
        assert!(Rc::ptr_eq(
            fresh[0].cached_emb.as_ref().unwrap(),
            fresh[1].cached_emb.as_ref().unwrap()
        ));
        assert!(!Rc::ptr_eq(
            fresh[0].cached_emb.as_ref().unwrap(),
            planned[1].cached_emb.as_ref().unwrap()
        ));
        Ok(())
    }

    struct FixedResponseEmbedder(Vec<Vec<f32>>);

    impl ChunkEmbedder for FixedResponseEmbedder {
        fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
            assert_eq!(texts, ["repeated"]);
            Ok(self.0.clone())
        }
    }

    #[test]
    fn rejects_invalid_unique_embedding_responses_before_fanout() {
        for response in [vec![], vec![vec![1.0, 2.0], vec![3.0, 4.0]]] {
            let mut planned = [chunk("repeated"), chunk("repeated")];
            let error =
                populate_missing_embeddings(&mut planned, &FixedResponseEmbedder(response), 32, 2)
                    .unwrap_err();
            assert!(matches!(error, Error::Backend(_)));
            assert!(planned.iter().all(|slot| slot.cached_emb.is_none()));
        }
        for response in [
            vec![vec![1.0]],
            vec![vec![f32::NAN, 2.0]],
            vec![vec![1.0, f32::INFINITY]],
        ] {
            let mut planned = [chunk("repeated"), chunk("repeated")];
            let error =
                populate_missing_embeddings(&mut planned, &FixedResponseEmbedder(response), 32, 2)
                    .unwrap_err();
            assert!(matches!(error, Error::InvalidArgument(_)));
            assert!(planned.iter().all(|slot| slot.cached_emb.is_none()));
        }
    }

    #[test]
    fn propagates_later_batch_fencing_error_without_fanout() {
        let embedder = CountingEmbedder {
            fail_on_call: Some(2),
            ..Default::default()
        };
        let mut planned = [
            chunk("first"),
            chunk("first"),
            chunk("second"),
            chunk("third"),
        ];
        let error = populate_missing_embeddings(&mut planned, &embedder, 1, 2).unwrap_err();
        assert!(PolicyRevisionSuperseded::is_err(&error));
        assert_eq!(*embedder.calls.lock(), [vec!["first"], vec!["second"]]);
        assert!(planned[1..].iter().all(|slot| slot.cached_emb.is_none()));
    }

    fn plan_test_policy() -> Result<contracts::auto_rag::AutoRagPolicy> {
        contracts::auto_rag::CreateAutoRagPolicyReq {
            policy_id: "plan-utf8-policy".into(),
            source_bucket: "docs".into(),
            prefix_filter: "guides/".into(),
            target_table: "rag_plan_utf8_tbl".into(),
            vector_index_name: None,
            sparse_index_name: Some("rag_bm25".into()),
            chunk_tokens: 64,
            chunk_overlap: 0,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)
    }

    #[test]
    fn plan_chunks_preserves_full_cjk_coverage_across_mid_codepoint_exact_splits() -> Result<()> {
        let policy = plan_test_policy()?;
        let doc = "감자 스토리지 자동 인덱싱 문서입니다.\n\n다국어 텍스트 日本語と한국어와 🚀 이모지를 포함한 본문이 바이트 경계에서 분할되어도 손실이 없어야 합니다.";
        let raw = doc.as_bytes();

        // Contiguous single-buffer FastCDC baseline.
        let contiguous_src =
            diff::split_fastcdc_source_chunks(raw, model::cdc::FastCdcParams::default());
        let contiguous_req = IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/cjk.txt",
            etag: Some("etag-cjk"),
            content_type: Some("text/plain"),
            payload: raw,
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1_700_000_000_000,
        };
        let contiguous_planned = plan_chunks(&contiguous_req, &contiguous_src);
        let contiguous_text: String = contiguous_planned.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(contiguous_text, doc);

        // Split directly inside a 3-byte Korean character and a 4-byte emoji.
        let split_korean_a = doc.find("다국어").expect("needle present") + 1;
        let split_korean_b = doc.find("본문").expect("needle present") + 2;
        assert!(!doc.is_char_boundary(split_korean_a));
        assert!(!doc.is_char_boundary(split_korean_b));

        let exact_chunks = [
            vec![],
            raw[..split_korean_a].to_vec(),
            vec![],
            raw[split_korean_a..split_korean_b].to_vec(),
            raw[split_korean_b..].to_vec(),
            vec![],
        ];
        let exact_src = diff::from_exact_source_chunks(&exact_chunks);
        let exact_req = IndexObjectRequest {
            payload: &[],
            exact_source_chunks: Some(&exact_chunks),
            ..contiguous_req
        };
        let exact_planned = plan_chunks(&exact_req, &exact_src);
        let exact_text: String = exact_planned.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(exact_text, contiguous_text);

        // Also split inside a 4-byte emoji followed by whitespace (chunk_text trims chunk edges,
        // so verify zero character loss across all non-whitespace text).
        let split_emoji = doc.find('🚀').expect("emoji present") + 2;
        assert!(!doc.is_char_boundary(split_emoji));
        let emoji_chunks = [raw[..split_emoji].to_vec(), raw[split_emoji..].to_vec()];
        let emoji_src = diff::from_exact_source_chunks(&emoji_chunks);
        let emoji_planned = plan_chunks(
            &IndexObjectRequest {
                payload: &[],
                exact_source_chunks: Some(&emoji_chunks),
                ..contiguous_req
            },
            &emoji_src,
        );
        let strip_ws = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        let emoji_joined: String = emoji_planned.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(strip_ws(&emoji_joined), strip_ws(&contiguous_text));
        assert!(emoji_joined.contains('🚀'));
        Ok(())
    }

    #[test]
    fn plan_chunks_skips_truncated_invalid_utf8_and_empty_inputs_consistently() -> Result<()> {
        let policy = plan_test_policy()?;
        let base_req = IndexObjectRequest {
            policy: &policy,
            bucket: "docs",
            object_key: "guides/edge.txt",
            etag: Some("etag-edge"),
            content_type: Some("text/plain"),
            payload: &[],
            exact_source_chunks: None,
            prev_record: None,
            now_ms: 1_700_000_000_000,
        };

        // Empty caller chunks.
        let empty_chunks = [vec![], vec![]];
        let empty_src = diff::from_exact_source_chunks(&empty_chunks);
        assert!(plan_chunks(&base_req, &empty_src).is_empty());

        // Single chunk ending mid-codepoint (truncated UTF-8 at EOF).
        let truncated = ["한글".as_bytes()[..5].to_vec()];
        let truncated_src = diff::from_exact_source_chunks(&truncated);
        assert!(plan_chunks(&base_req, &truncated_src).is_empty());

        // Invalid UTF-8 in second chunk must not silently drop only one chunk and index the other.
        let invalid = [b"valid first chunk".to_vec(), vec![0xFF, 0xFE]];
        let invalid_src = diff::from_exact_source_chunks(&invalid);
        assert!(plan_chunks(&base_req, &invalid_src).is_empty());
        Ok(())
    }
}
