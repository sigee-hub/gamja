#![forbid(unsafe_code)]
//! `volume::Store` keyspace encoding and `SlabPort`-backed overflow persistence for Auto-RAG.

use super::object_digest_hex;
use crate::{
    engine::codec::{TaggedPayload, decode_tagged_or_slab, decode_tagged_payload_prefix},
    keys::prefix_end,
};
use contracts::{
    auto_rag::{
        AUTO_RAG_CREATION_PREFIX, AUTO_RAG_DLQ_PREFIX, AUTO_RAG_DOC_PREFIX, AUTO_RAG_IDX_PREFIX,
        AUTO_RAG_JOB_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_STATS_PREFIX, AutoRagDlqEntry,
        AutoRagDlqPage, AutoRagDocMeta, AutoRagPolicy, AutoRagPolicyDlqPage, AutoRagStats,
        BucketAutoIndexJobRecord, DLQ_PAGE_SIZE, DocChunkIndexRecord,
        bucket::AUTO_RAG_DISABLED_RESERVATION_PREFIX,
        codec::{
            AutoRagDlqRecord, decode_bucket_job, decode_chunk_index, decode_dlq_record,
            decode_doc_meta, decode_policy, decode_stats, encode_bucket_job,
            encode_chunk_index_with_prefix, encode_dlq_record_with_prefix, encode_doc_meta,
            encode_policy, encode_stats, project_dlq_record_entry,
        },
        validate_policy_id,
    },
    slab::SlabPort,
};
use model::{Error, Result};
use volume::{Snapshot, tree::MAX_VALUE_BYTES};

fn build_prefixed_key(prefix: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + a.len() + 1 + b.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(a);
    if !b.is_empty() {
        out.push(b'/');
        out.extend_from_slice(b);
    }
    out
}

pub(crate) fn policy_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_POLICY_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn stats_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_STATS_PREFIX, policy_id.as_bytes(), b"")
}

pub(crate) fn idx_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_IDX_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_IDX_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn idx_key(policy_id: &str, bucket: &str, object_key: &str) -> Vec<u8> {
    idx_key_for_generation(policy_id, 0, bucket, object_key)
}

/// Generation-aware chunk manifest key.
///
/// Generation 0 preserves the legacy `\x82rag_idx/<policy_id>/<digest>` key format;
/// generations `>= 1` key manifests under `\x82rag_idx/<policy_id>/g<gen>/<digest>`.
pub(crate) fn idx_key_for_generation(
    policy_id: &str,
    generation: u64,
    bucket: &str,
    object_key: &str,
) -> Vec<u8> {
    let digest = object_digest_hex(bucket, object_key);
    if generation == 0 {
        build_prefixed_key(AUTO_RAG_IDX_PREFIX, policy_id.as_bytes(), digest.as_bytes())
    } else {
        let mut out =
            Vec::with_capacity(AUTO_RAG_IDX_PREFIX.len() + policy_id.len() + 24 + digest.len());
        out.extend_from_slice(AUTO_RAG_IDX_PREFIX);
        out.extend_from_slice(policy_id.as_bytes());
        out.extend_from_slice(format!("/g{generation}/").as_bytes());
        out.extend_from_slice(digest.as_bytes());
        out
    }
}

pub(crate) fn idx_generation_prefix(policy_id: &str, generation: u64) -> Vec<u8> {
    if generation == 0 {
        idx_policy_prefix(policy_id)
    } else {
        let mut out = Vec::with_capacity(AUTO_RAG_IDX_PREFIX.len() + policy_id.len() + 24);
        out.extend_from_slice(AUTO_RAG_IDX_PREFIX);
        out.extend_from_slice(policy_id.as_bytes());
        out.extend_from_slice(format!("/g{generation}/").as_bytes());
        out
    }
}

/// Returns `true` when `key` belongs specifically to `(policy_id, generation)`.
///
/// Generation 0 excludes any nested `/g<n>/` generation keys (since hex digests never contain `/`).
pub(crate) fn is_idx_key_for_generation(policy_id: &str, generation: u64, key: &[u8]) -> bool {
    let pfx = idx_generation_prefix(policy_id, generation);
    let Some(rest) = key.strip_prefix(pfx.as_slice()) else {
        return false;
    };
    if generation == 0 {
        !rest.contains(&b'/')
    } else {
        !rest.is_empty()
    }
}

pub(crate) fn doc_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_DOC_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_DOC_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn doc_generation_prefix(policy_id: &str, generation: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_DOC_PREFIX.len() + policy_id.len() + 24);
    out.extend_from_slice(AUTO_RAG_DOC_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.extend_from_slice(format!("/g{generation}/").as_bytes());
    out
}

pub(crate) fn doc_key(policy_id: &str, generation: u64, object_key: &str) -> Vec<u8> {
    let mut out = doc_generation_prefix(policy_id, generation);
    out.extend_from_slice(object_key.as_bytes());
    out
}

pub(crate) fn disabled_reservation_key(policy_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DISABLED_RESERVATION_PREFIX,
        policy_id.as_bytes(),
        b"",
    )
}

pub(crate) fn bucket_creation_key(bucket: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_CREATION_PREFIX, bucket.as_bytes(), b"")
}

pub(crate) fn job_key(bucket: &str) -> Vec<u8> {
    build_prefixed_key(AUTO_RAG_JOB_PREFIX, bucket.as_bytes(), b"")
}

pub(crate) fn dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTO_RAG_DLQ_PREFIX.len() + policy_id.len() + 1);
    out.extend_from_slice(AUTO_RAG_DLQ_PREFIX);
    out.extend_from_slice(policy_id.as_bytes());
    out.push(b'/');
    out
}

pub(crate) fn dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    build_prefixed_key(
        AUTO_RAG_DLQ_PREFIX,
        policy_id.as_bytes(),
        entry_id.as_bytes(),
    )
}

pub(crate) fn dlq_prefix(policy_id: Option<&str>) -> Vec<u8> {
    policy_id.map_or_else(|| AUTO_RAG_DLQ_PREFIX.to_vec(), dlq_policy_prefix)
}

pub(crate) fn dlq_identity(key: &[u8]) -> Result<(&str, &str)> {
    key.strip_prefix(AUTO_RAG_DLQ_PREFIX)
        .and_then(|suffix| std::str::from_utf8(suffix).ok())
        .and_then(|suffix| suffix.split_once('/'))
        .filter(|(policy, entry)| !policy.is_empty() && !entry.is_empty())
        .ok_or_else(|| Error::corruption("invalid Auto-RAG DLQ key"))
}

pub(crate) fn validate_dlq_entry_key(key: &[u8], entry: &AutoRagDlqEntry) -> Result<()> {
    let (policy_id, entry_id) = dlq_identity(key)?;
    if entry.policy_id != policy_id || entry.entry_id != entry_id {
        return Err(Error::corruption("Auto-RAG DLQ entry does not match key"));
    }
    Ok(())
}

pub(crate) fn next_dlq_policy(
    snap: &Snapshot,
    after_policy: Option<&str>,
) -> Result<Option<String>> {
    let after = after_policy.and_then(|policy| prefix_end(&dlq_policy_prefix(policy)));
    let page = snap.scan_prefix(AUTO_RAG_DLQ_PREFIX, after.as_deref(), 1)?;
    page.entries
        .first()
        .map(|(key, _)| dlq_identity(key).map(|(policy, _)| policy.to_owned()))
        .transpose()
}

pub(crate) fn list_dlq_page(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: Option<&str>,
    limit: usize,
    after: Option<&str>,
) -> Result<AutoRagDlqPage> {
    if !(1..=DLQ_PAGE_SIZE).contains(&limit) {
        return Err(Error::InvalidArgument(
            format!("Auto-RAG DLQ limit must be in 1..={DLQ_PAGE_SIZE}").into(),
        ));
    }
    let after_key = after
        .map(|cursor| {
            let (policy, entry) = cursor
                .split_once('/')
                .ok_or_else(|| Error::InvalidArgument("invalid Auto-RAG DLQ cursor".into()))?;
            validate_policy_id(policy)?;
            validate_policy_id(entry)?;
            if policy_id.is_some_and(|id| id != policy) {
                return Err(Error::InvalidArgument(
                    "Auto-RAG DLQ cursor does not match policy".into(),
                ));
            }
            Ok(dlq_key(policy, entry))
        })
        .transpose()?;
    let page = snap.scan_prefix(&dlq_prefix(policy_id), after_key.as_deref(), limit)?;
    let mut entries = Vec::with_capacity(page.entries.len());
    for (key, raw) in &page.entries {
        let (bytes, complete) = decode_tagged_payload_prefix(slab, raw)?;
        let entry = project_dlq_record_entry(&bytes, complete)?;
        validate_dlq_entry_key(key, &entry)?;
        entries.push(entry);
    }
    let next_cursor = page
        .next_cursor
        .as_ref()
        .and_then(|_| entries.last())
        .map(AutoRagDlqEntry::cursor);
    Ok(AutoRagDlqPage {
        entries,
        next_cursor,
    })
}

pub(crate) fn list_policy_dlq_page(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    limit: usize,
    after: Option<&str>,
) -> Result<AutoRagPolicyDlqPage> {
    let policy = load_policy_snap(snap, policy_id)?.ok_or(Error::NotFound)?;
    let page = list_dlq_page(snap, slab, Some(policy_id), limit, after)?;
    Ok(AutoRagPolicyDlqPage {
        policy: (&policy).into(),
        page,
    })
}

fn check_inline_bound(bytes: Vec<u8>) -> Result<Vec<u8>> {
    if bytes.len() > MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "serialized Auto-RAG metadata exceeds Store max value bytes".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn encode_policy_inline(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    check_inline_bound(encode_policy(policy)?)
}

pub(crate) fn encode_stats_inline(stats: &AutoRagStats) -> Result<Vec<u8>> {
    check_inline_bound(encode_stats(stats)?)
}

pub(crate) fn encode_job_inline(job: &BucketAutoIndexJobRecord) -> Result<Vec<u8>> {
    check_inline_bound(encode_bucket_job(job)?)
}

pub(crate) fn encode_doc_meta_inline(meta: &AutoRagDocMeta) -> Result<Vec<u8>> {
    check_inline_bound(encode_doc_meta(meta)?)
}

pub(crate) fn load_idx_snap_for_generation(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    generation: u64,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key_for_generation(policy_id, generation, bucket, object_key);
    snap.get_with(&key, |raw| read_tagged_index_snap(slab, raw))
}

pub(crate) fn load_job_snap(
    snap: &Snapshot,
    bucket: &str,
) -> Result<Option<BucketAutoIndexJobRecord>> {
    snap.get_with(&job_key(bucket), decode_bucket_job)
}

pub(crate) fn decode_doc_meta_inline(raw: &[u8]) -> Result<AutoRagDocMeta> {
    decode_doc_meta(raw)
}

pub(crate) fn encode_tagged_dlq(record: &AutoRagDlqRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_dlq_record_with_prefix(record, prefix))
}

pub(crate) fn encode_tagged_index(record: &DocChunkIndexRecord) -> Result<TaggedPayload> {
    TaggedPayload::encode(|prefix| encode_chunk_index_with_prefix(record, prefix))
}

pub(crate) fn read_tagged_index_snap(
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<DocChunkIndexRecord> {
    decode_chunk_index(&decode_tagged_or_slab(slab, raw)?)
}

pub(crate) fn read_tagged_dlq_snap(slab: &dyn SlabPort, raw: &[u8]) -> Result<AutoRagDlqRecord> {
    decode_dlq_record(&decode_tagged_or_slab(slab, raw)?)
}

pub(crate) fn load_idx_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    policy_id: &str,
    bucket: &str,
    object_key: &str,
) -> Result<Option<DocChunkIndexRecord>> {
    let key = idx_key(policy_id, bucket, object_key);
    snap.get_with(&key, |raw| read_tagged_index_snap(slab, raw))
}

pub(crate) fn load_stats_snap(snap: &Snapshot, policy_id: &str) -> Result<AutoRagStats> {
    Ok(snap
        .get_with(&stats_key(policy_id), decode_stats)?
        .unwrap_or_else(|| AutoRagStats {
            policy_id: policy_id.to_owned(),
            ..AutoRagStats::default()
        }))
}

pub(crate) fn load_policy_snap(snap: &Snapshot, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
    snap.get_with(&policy_key(policy_id), decode_policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auto_rag::AutoRagWorker,
        engine::{
            TableEngine,
            codec::{decode_slab_row_ptrs, release_slab_blob_tx},
        },
        test_support::{open_store, slab_live_extent_count, temp_store},
    };
    use contracts::{
        auto_rag::{
            AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, CreateAutoRagPolicyReq,
            codec::{encode_chunk_index, encode_dlq_record},
        },
        slab::{Codec, CompactReport, ExtentPtr},
    };
    use model::cdc::Sketch;
    use replication::slab::SlabFabric;
    use std::{
        io::Read,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use volume::Store;

    fn fixture(
        name: &str,
    ) -> Result<(tempfile::TempDir, Arc<Store>, Arc<SlabFabric>, TableEngine)> {
        let (dir, store) = temp_store(name, 32 << 20)?;
        let (slab, engine) = open_engine(&store)?;
        Ok((dir, store, slab, engine))
    }

    fn open_engine(store: &Arc<Store>) -> Result<(Arc<SlabFabric>, TableEngine)> {
        let slab = Arc::new(SlabFabric::open_embedded_container(
            store.block_container(),
            None,
        )?);
        let engine = TableEngine::new(store.clone(), slab.clone());
        Ok((slab, engine))
    }

    fn dlq_record_at_size(size: usize, seed: u8) -> Result<AutoRagDlqRecord> {
        let mut rec = AutoRagDlqRecord {
            entry: AutoRagDlqEntry {
                entry_id: "failure".into(),
                policy_id: "policy".into(),
                event_type: "object.put".into(),
                bucket: "bucket".into(),
                object_key: "file".into(),
                error: "embedder unavailable".into(),
                retry_count: 0,
                failed_at_ms: 1,
            },
            event: AutoRagObjectEvent {
                event_id: "event".into(),
                kind: AutoRagEventKind::Put,
                bucket: "bucket".into(),
                object_key: "file".into(),
                etag: None,
                content_type: None,
                timestamp_ms: 1,
                payload: Some(Vec::new()),
                source_chunks: None,
            },
        };
        let mut body = vec![0; size - encode_dlq_record(&rec)?.len()];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut body);
        rec.event.payload = Some(body);
        assert_eq!(encode_dlq_record(&rec)?.len(), size);
        Ok(rec)
    }

    fn write_record(engine: &TableEngine, key: &[u8], payload: TaggedPayload) -> Result<()> {
        engine.commit_auto_rag_tx(|tx| {
            let old = tx.get(key)?;
            let stored = payload.store_tx(tx, old.as_deref())?;
            tx.put_auto_rag_kv(key, stored)
        })
    }

    fn delete_record(engine: &TableEngine, key: &[u8]) -> Result<()> {
        engine.commit_auto_rag_tx(|tx| {
            let old = tx.get(key)?;
            release_slab_blob_tx(tx, old.as_deref())?;
            tx.delete_auto_rag_kv(key)
        })
    }

    // Pin the original persisted format independently of the encoder's private
    // constants: 0x00 || body, 0x03 || ptr, or 0x04 || u16 count || ptrs.
    fn assert_legacy_envelope(
        slab: &dyn SlabPort,
        raw: &[u8],
        payload: &[u8],
        tag: u8,
        chunks: usize,
    ) -> Result<Vec<ExtentPtr>> {
        let ptrs = decode_slab_row_ptrs(raw)?;
        assert_eq!(ptrs.len(), chunks);
        let mut expected = vec![tag];
        if chunks == 0 {
            expected.extend_from_slice(payload);
        } else {
            if chunks > 1 {
                expected.extend_from_slice(&(chunks as u16).to_be_bytes());
            }
            for (ptr, body) in ptrs.iter().zip(payload.chunks(256 * 1024)) {
                ptr.encode_into(&mut expected)?;
                assert_eq!(slab.get(ptr)?.as_ref(), body);
            }
        }
        assert_eq!(raw, expected);
        Ok(ptrs)
    }

    fn assert_released(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) {
        for ptr in ptrs.iter().filter(|ptr| ptr.codec != Codec::Zero) {
            assert!(matches!(slab.pin(ptr), Err(Error::NotFound)));
        }
    }

    struct CountedSlab {
        inner: Arc<SlabFabric>,
        reads: AtomicUsize,
        bytes: AtomicUsize,
        failed_read: parking_lot::Mutex<Option<ExtentPtr>>,
    }

    impl SlabPort for CountedSlab {
        fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
            self.inner.put(raw)
        }

        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            self.inner.put_batch(chunks)
        }

        fn put_stream(&self, reader: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            self.inner.put_stream(reader)
        }

        fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
            self.inner.put_aligned(raw, frame_bytes)
        }

        fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            self.inner.pin(ptr)
        }

        fn get(&self, ptr: &ExtentPtr) -> Result<bytes::Bytes> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.bytes
                .fetch_add(ptr.raw_len as usize, Ordering::Relaxed);
            if self.failed_read.lock().as_ref() == Some(ptr) {
                return Err(Error::corruption("injected replay extent failure"));
            }
            self.inner.get(ptr)
        }

        fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
            ptrs.iter().map(|ptr| self.get(ptr)).collect()
        }

        fn release(&self, ptr: &ExtentPtr) -> Result<()> {
            self.inner.release(ptr)
        }

        fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
            self.inner.release_idempotent_batch(items)
        }

        fn compact(&self) -> Result<CompactReport> {
            self.inner.compact()
        }
    }

    fn install_dlq_policy(worker: &AutoRagWorker) -> Result<()> {
        let policy = CreateAutoRagPolicyReq {
            policy_id: "policy".into(),
            source_bucket: "bucket".into(),
            prefix_filter: String::new(),
            target_table: "rag_projection".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 64,
            chunk_overlap: 8,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 4 * 1024 * 1024,
            enabled: true,
        }
        .into_policy(1)?;
        worker.upsert_policy(&policy)
    }

    #[test]
    fn dlq_status_projects_one_extent_and_replay_reads_only_selected_records() -> Result<()> {
        let (_dir, store, slab, _) = fixture("dlq-projection.img")?;
        let counted = Arc::new(CountedSlab {
            inner: slab.clone(),
            reads: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            failed_read: parking_lot::Mutex::new(None),
        });
        let engine = TableEngine::new(store.clone(), counted.clone());
        let worker = AutoRagWorker::zero_egress(engine.clone());
        install_dlq_policy(&worker)?;

        let mut keys_and_ptrs = Vec::new();
        let mut summaries = Vec::new();
        for (i, size) in [256 * 1024 + 1, 2 * 1024 * 1024].into_iter().enumerate() {
            let mut rec = dlq_record_at_size(size, i as u8)?;
            rec.entry.entry_id = format!("failure-{i}");
            rec.entry.event_type = AutoRagEventKind::Delete.as_str().into();
            rec.event.kind = AutoRagEventKind::Delete;
            let key = dlq_key("policy", &rec.entry.entry_id);
            write_record(&engine, &key, encode_tagged_dlq(&rec)?)?;
            let raw = store.snapshot()?.get(&key)?.expect("persisted DLQ record");
            let ptrs = decode_slab_row_ptrs(&raw)?;
            assert!(ptrs.len() >= 2);
            keys_and_ptrs.push((key, ptrs));
            summaries.push(rec.entry);

            // Earlier entries also use multi-extent records. Each costs one bounded read.
            let entries = worker.status("policy")?.dlq_entries;
            assert_eq!(entries, summaries);
            assert_eq!(counted.reads.swap(0, Ordering::Relaxed), i + 1);
            assert_eq!(
                counted.bytes.swap(0, Ordering::Relaxed),
                (i + 1) * 256 * 1024
            );
        }

        let (blocked_key, blocked_ptrs) = &keys_and_ptrs[0];
        let (healthy_key, healthy_ptrs) = &keys_and_ptrs[1];
        *counted.failed_read.lock() = Some(blocked_ptrs[1]);
        assert_eq!(worker.status("policy")?.dlq_entries, summaries);
        counted.reads.store(0, Ordering::Relaxed);
        assert!(matches!(
            worker.replay_dlq_filtered(Some("policy"), Some("missing"), 1),
            Err(Error::NotFound)
        ));
        assert_eq!(counted.reads.load(Ordering::Relaxed), 0);
        let report = worker.replay_dlq_filtered(Some("policy"), Some("failure-1"), 1)?;
        assert_eq!((report.attempted, report.recovered), (1, 1));
        assert_eq!(counted.reads.load(Ordering::Relaxed), healthy_ptrs.len());
        assert!(store.snapshot()?.get(healthy_key)?.is_none());
        assert_released(slab.as_ref(), healthy_ptrs);

        assert!(matches!(
            worker.replay_dlq(Some("policy"), 1),
            Err(Error::Corruption(_))
        ));
        assert!(store.snapshot()?.get(blocked_key)?.is_some());
        assert_eq!(
            worker
                .list_dlq(Some("policy"), DLQ_PAGE_SIZE, None)?
                .entries,
            &summaries[..1]
        );
        worker.delete_policy("policy")?;
        assert!(store.snapshot()?.get(blocked_key)?.is_none());
        assert_released(slab.as_ref(), blocked_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 0);
        assert_eq!(slab.cas_index().live_bytes(), 0);
        Ok(())
    }

    #[test]
    fn dlq_status_and_listing_read_only_the_requested_page() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("dlq-pages.img")?;
        let counted = Arc::new(CountedSlab {
            inner: slab,
            reads: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            failed_read: parking_lot::Mutex::new(None),
        });
        let worker = AutoRagWorker::zero_egress(TableEngine::new(store.clone(), counted.clone()));
        install_dlq_policy(&worker)?;
        let mut inline = dlq_record_at_size(512, 10)?;
        let mut spilled = dlq_record_at_size(256 * 1024 + 1, 10)?;
        let mut expected = Vec::new();
        for policy in ["policy-x", "policy", "policy0"] {
            let count = if policy == "policy" {
                DLQ_PAGE_SIZE + 1
            } else {
                1
            };
            for i in 0..count {
                // Place spilled records on both sides of the page boundary.
                let record = if i == 0 || i + 2 >= count {
                    &mut spilled
                } else {
                    &mut inline
                };
                record.entry.policy_id = policy.into();
                record.entry.entry_id = format!("failure-{i:03}");
                let key = dlq_key(policy, &record.entry.entry_id);
                write_record(&engine, &key, encode_tagged_dlq(record)?)?;
                expected.push(record.entry.clone());
            }
        }

        let status = worker.status("policy")?;
        assert_eq!(status.dlq_entries, expected[1..=DLQ_PAGE_SIZE]);
        assert_eq!(counted.reads.swap(0, Ordering::Relaxed), 2);
        let before_last = status.dlq_entries[DLQ_PAGE_SIZE - 2].cursor();
        let continuation = worker.list_policy_dlq("policy", 1, Some(&before_last))?;
        assert_eq!(continuation.policy, (&status.policy).into());
        assert_eq!(
            continuation.page.entries,
            expected[DLQ_PAGE_SIZE..=DLQ_PAGE_SIZE]
        );
        assert_eq!(continuation.page.next_cursor, status.dlq_next_cursor);
        assert_eq!(counted.reads.swap(0, Ordering::Relaxed), 1);

        let cursor = status
            .dlq_next_cursor
            .as_deref()
            .expect("status continuation");
        let tail = worker.list_policy_dlq("policy", 1, Some(cursor))?;
        assert_eq!(
            tail.page.entries,
            expected[DLQ_PAGE_SIZE + 1..DLQ_PAGE_SIZE + 2]
        );
        assert_eq!(tail.page.next_cursor, None);
        assert_eq!(counted.reads.swap(0, Ordering::Relaxed), 1);

        let first = worker.list_dlq(None, DLQ_PAGE_SIZE, None)?;
        assert_eq!(first.entries, expected[..DLQ_PAGE_SIZE]);
        assert_eq!(counted.reads.swap(0, Ordering::Relaxed), 2);
        let cursor = first.next_cursor.as_deref().expect("listing continuation");
        let second = worker.list_dlq(None, DLQ_PAGE_SIZE, Some(cursor))?;
        assert_eq!(second.entries, expected[DLQ_PAGE_SIZE..]);
        assert_eq!(second.next_cursor, None);
        assert_eq!(counted.reads.swap(0, Ordering::Relaxed), 3);

        assert!(matches!(
            worker.list_dlq(Some("policy0"), 1, Some(cursor)),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            worker.list_dlq(None, DLQ_PAGE_SIZE + 1, None),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(counted.reads.load(Ordering::Relaxed), 0);

        let snap = store.snapshot()?;
        assert_eq!(next_dlq_policy(&snap, None)?.as_deref(), Some("policy-x"));
        assert_eq!(
            next_dlq_policy(&snap, Some("policy-x"))?.as_deref(),
            Some("policy")
        );
        assert_eq!(
            next_dlq_policy(&snap, Some("policy"))?.as_deref(),
            Some("policy0")
        );
        assert_eq!(next_dlq_policy(&snap, Some("policy0"))?, None);
        Ok(())
    }

    #[test]
    fn tagged_dlq_bytes_roundtrip_at_spill_boundaries_and_release_exactly() -> Result<()> {
        let name = "tagged-dlq.img";
        let (dir, store, slab, engine) = fixture(name)?;
        let key = dlq_key("policy", "failure");
        let mut old_ptrs = Vec::new();
        let cases = [
            (4095, 0x00, 0),
            (4096, 0x03, 1),
            (256 * 1024, 0x03, 1),
            (256 * 1024 + 1, 0x04, 2),
            (4095, 0x00, 0),
            (256 * 1024 + 1, 0x04, 2),
        ];
        for (i, (size, tag, chunks)) in cases.into_iter().enumerate() {
            let rec = dlq_record_at_size(size, i as u8)?;
            let payload = encode_dlq_record(&rec)?;
            write_record(&engine, &key, encode_tagged_dlq(&rec)?)?;
            let raw = store.snapshot()?.get(&key)?.expect("persisted DLQ record");
            let ptrs = assert_legacy_envelope(slab.as_ref(), &raw, &payload, tag, chunks)?;
            assert_eq!(read_tagged_dlq_snap(slab.as_ref(), &raw)?, rec);
            let (bytes, complete) = decode_tagged_payload_prefix(slab.as_ref(), &raw)?;
            assert_eq!(project_dlq_record_entry(&bytes, complete)?, rec.entry);

            assert_released(slab.as_ref(), &old_ptrs);
            assert_eq!(
                slab_live_extent_count(&slab),
                ptrs.iter().filter(|ptr| ptr.codec != Codec::Zero).count() as u64
            );
            old_ptrs = ptrs;
        }
        let raw = store.snapshot()?.get(&key)?.expect("final DLQ record");
        drop((engine, slab, store));
        let store = open_store(&dir.path().join(name));
        let (slab, engine) = open_engine(&store)?;
        assert_eq!(store.snapshot()?.get(&key)?.as_deref(), Some(&*raw));
        assert_eq!(
            read_tagged_dlq_snap(slab.as_ref(), &raw)?,
            dlq_record_at_size(256 * 1024 + 1, 5)?
        );
        delete_record(&engine, &key)?;
        assert!(store.snapshot()?.get(&key)?.is_none());
        assert_released(slab.as_ref(), &old_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 0);
        assert_eq!(slab.cas_index().live_bytes(), 0);
        Ok(())
    }

    #[test]
    fn tagged_index_roundtrips_all_envelopes_and_releases_on_delete() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-idx.img")?;
        for (hashes, tag, chunks) in [(1, 0x00, 0), (128, 0x03, 1), (5000, 0x04, 2)] {
            let rec = DocChunkIndexRecord {
                derivation: None,
                policy_id: "policy".into(),
                bucket: "bucket".into(),
                object_key: "file".into(),
                source_etag: None,
                source_chunk_hashes: (0..hashes).map(|i| format!("{i:064x}")).collect(),
                chunk_item_keys: Vec::new(),
                updated_at_ms: 1,
            };
            let key = idx_key(&rec.policy_id, &rec.bucket, &rec.object_key);
            let payload = encode_chunk_index(&rec)?;
            write_record(&engine, &key, encode_tagged_index(&rec)?)?;
            let snap = store.snapshot()?;
            let raw = snap.get(&key)?.expect("persisted chunk index");
            let ptrs = assert_legacy_envelope(slab.as_ref(), &raw, &payload, tag, chunks)?;
            assert_eq!(
                load_idx_snap(
                    &snap,
                    slab.as_ref(),
                    &rec.policy_id,
                    &rec.bucket,
                    &rec.object_key
                )?,
                Some(rec)
            );
            drop(snap);
            delete_record(&engine, &key)?;
            assert!(store.snapshot()?.get(&key)?.is_none());
            assert_released(slab.as_ref(), &ptrs);
            assert_eq!(slab_live_extent_count(&slab), 0);
            assert_eq!(slab.cas_index().live_bytes(), 0);
        }
        Ok(())
    }

    #[test]
    fn tagged_records_fail_closed_and_aborted_replacement_keeps_only_old_extents() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-abort.img")?;
        let key = dlq_key("policy", "failure");
        let old = dlq_record_at_size(4096, 42)?;
        let payload = encode_dlq_record(&old)?;
        for raw in [
            &[][..],
            &[0x01],
            &[0x00],
            &[0x03],
            &[0x04, 0, 0],
            &[0x04, 0, 1],
            payload.as_slice(), // A valid but untagged metadata frame is not accepted.
        ] {
            assert!(matches!(
                read_tagged_dlq_snap(slab.as_ref(), raw),
                Err(Error::Corruption(_))
            ));
        }

        write_record(&engine, &key, encode_tagged_dlq(&old)?)?;
        let raw = store.snapshot()?.get(&key)?.expect("old record");
        let old_ptrs = decode_slab_row_ptrs(&raw)?;
        let replacement = encode_tagged_dlq(&dlq_record_at_size(256 * 1024 + 1, 43)?)?;
        let mut aborted_ptrs = Vec::new();
        let err = engine.commit_auto_rag_tx(|tx| {
            let prior = tx.get(&key)?;
            let stored = replacement.store_tx(tx, prior.as_deref())?;
            aborted_ptrs = decode_slab_row_ptrs(&stored)?;
            assert_eq!(aborted_ptrs.len(), 2);
            tx.put_auto_rag_kv(&key, stored)?;
            Err(Error::Conflict("abort tagged replacement".into()))
        });
        assert!(matches!(err, Err(Error::Conflict(_))));
        assert_eq!(store.snapshot()?.get(&key)?.as_deref(), Some(&*raw));
        assert_eq!(read_tagged_dlq_snap(slab.as_ref(), &raw)?, old);
        assert_released(slab.as_ref(), &aborted_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 1);

        delete_record(&engine, &key)?;
        assert!(store.snapshot()?.get(&key)?.is_none());
        assert_released(slab.as_ref(), &old_ptrs);
        assert_eq!(slab_live_extent_count(&slab), 0);
        assert_eq!(slab.cas_index().live_bytes(), 0);
        Ok(())
    }

    #[test]
    fn tagged_inline_reuses_owned_capacity_and_borrows_body() -> Result<()> {
        let (_dir, store, slab, engine) = fixture("tagged-inline.img")?;
        assert!(matches!(
            TaggedPayload::encode(|_| Ok(Vec::new())),
            Err(Error::InvalidArgument(_))
        ));
        let key = idx_key("inline-policy", "bucket", "object");
        engine.commit_auto_rag_tx(|tx| {
            let mut original_ptr = None;
            // Even a body beginning with a slab marker is ordinary tagged inline metadata.
            let payload = TaggedPayload::encode(|prefix| {
                let mut bytes = Vec::with_capacity(prefix.len() + 3);
                bytes.extend_from_slice(prefix);
                bytes.extend_from_slice(&[0x03, 0x12, 0x34]);
                original_ptr = Some(bytes.as_ptr());
                Ok(bytes)
            })?;
            let raw = payload.store_tx(tx, None)?;
            assert_eq!(Some(raw.as_ptr()), original_ptr);
            assert_eq!(raw, [0x00, 0x03, 0x12, 0x34]);
            match decode_tagged_or_slab(slab.as_ref(), &raw)? {
                crate::engine::codec::RawOrSlab::Inline(body) => {
                    assert_eq!(body.as_ptr(), raw[1..].as_ptr());
                    assert_eq!(body, &raw[1..]);
                }
                other => panic!("expected inline body, got {other:?}"),
            }
            tx.put_auto_rag_kv(&key, raw)?;
            assert_eq!(
                tx.with_value(&key, |bytes| Ok(bytes.as_ptr()))?,
                original_ptr
            );
            Ok(())
        })?;
        assert_eq!(
            store.snapshot()?.get(&key)?.as_deref(),
            Some(&[0x00, 0x03, 0x12, 0x34][..])
        );
        assert_eq!(slab_live_extent_count(&slab), 0);
        Ok(())
    }
}
