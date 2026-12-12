#![forbid(unsafe_code)]
//! Single-authority compact BLAKE3-sealed binary codecs for persisted Auto-RAG
//! records (`\x82rag_policy/`, `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_dlq/`).
//!
//! Shared across `crates/table` and `apps/cli` without violating MSA crate DAG
//! isolation. No legacy JSON fallback decoders are permitted.

mod dlq;
mod index;
mod job;
mod policy;
mod stats;

pub use dlq::{
    AUTO_RAG_DLQ_ENTRY_MAGIC, AUTO_RAG_DLQ_RECORD_MAGIC, AutoRagDlqRecord, decode_dlq_entry,
    decode_dlq_record, encode_dlq_entry, encode_dlq_record, encode_dlq_record_with_prefix,
    project_dlq_record_entry,
};
pub use index::{
    AUTO_RAG_IDX_MAGIC, decode_chunk_index, encode_chunk_index, encode_chunk_index_with_prefix,
};
pub use job::{
    AUTO_RAG_DOC_MAGIC, AUTO_RAG_JOB_MAGIC, decode_bucket_creation_intent, decode_bucket_job,
    decode_doc_meta, encode_bucket_creation_intent, encode_bucket_job, encode_doc_meta,
};
pub use policy::{AUTO_RAG_POLICY_MAGIC, decode_policy, encode_policy};
pub use stats::{AUTO_RAG_STATS_MAGIC, decode_stats, encode_stats};

use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Big;

const MAX_BUCKET_BYTES: usize = 256;
const MAX_TABLE_OR_INDEX_BYTES: usize = 256;
const MAX_MODEL_OR_TYPE_BYTES: usize = 512;
const MAX_ETAG_BYTES: usize = 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_PREALLOC: usize = 4096;

/// Safe upper bound for persisted Auto-RAG error summaries so both DLQ records
/// and inline `AutoRagStats` records always fit well inside `MAX_VALUE_BYTES` (64 KiB).
pub const MAX_BOUNDED_ERROR_BYTES: usize = 4096;

/// Bound an Auto-RAG failure message to [`MAX_BOUNDED_ERROR_BYTES`] at a UTF-8 char boundary.
pub fn bound_dlq_error(message: &str) -> String {
    const SUFFIX: &str = "...[truncated]";
    if message.len() <= MAX_BOUNDED_ERROR_BYTES {
        return message.to_owned();
    }
    model::text::truncate_utf8_with_suffix(message, MAX_BOUNDED_ERROR_BYTES - SUFFIX.len(), SUFFIX)
        .0
}

fn read_usize_u32(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = reader.read_u32(ENDIAN)?;
    usize::try_from(raw).map_err(|_| {
        Error::Corruption(format!("corrupt auto_rag {field}: u32 exceeds usize").into())
    })
}

fn write_opt_str_u32(
    writer: &mut BinaryWriter,
    value: Option<&str>,
    max_len: usize,
    field: &'static str,
) -> Result<()> {
    match value {
        None => {
            writer.write_u8(0);
            Ok(())
        }
        Some(text) => {
            writer.write_u8(1);
            writer.write_str_u32(text, max_len, field, ENDIAN)
        }
    }
}

fn read_opt_str_u32(
    reader: &mut BinaryReader<'_>,
    max_len: usize,
    field: &'static str,
) -> Result<Option<String>> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => reader
            .read_str_u32(max_len, field, ENDIAN)
            .map(|s| Some(s.to_owned())),
        other => Err(Error::Corruption(
            format!("corrupt auto_rag {field}: invalid optional tag {other}").into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_rag::{
        AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
        CreateAutoRagPolicyReq, DocChunkIndexRecord, EmbedEndpointConfig,
    };

    fn sample_policy(dense: Option<EmbedEndpointConfig>) -> AutoRagPolicy {
        CreateAutoRagPolicyReq {
            policy_id: "docs-hybrid".into(),
            source_bucket: "knowledge-base".into(),
            prefix_filter: "guides/".into(),
            target_table: "rag_chunks".into(),
            vector_index_name: dense.as_ref().map(|_| "rag_dense".into()),
            sparse_index_name: Some("rag_bm25".into()),
            chunk_tokens: 256,
            chunk_overlap: 32,
            sparse_bm25: true,
            dense_embed: dense,
            max_object_bytes: 8 * 1024 * 1024,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)
        .unwrap()
    }

    fn assert_versioned_sealed_contract<T: PartialEq + std::fmt::Debug>(
        sample: &T,
        magic: model::binary::Magic,
        legacy_json: &[u8],
        encode: fn(&T) -> Result<Vec<u8>>,
        decode: fn(&[u8]) -> Result<T>,
    ) -> Result<()> {
        model::binary::assert_sealed_codec_contract(sample, magic, encode, decode);
        assert!(matches!(decode(legacy_json), Err(Error::Corruption(_))));

        // Wrong version (with recomputed trailer) must fail closed.
        let valid = encode(sample)?;
        let mut wrong_ver_body = valid[magic.len()..valid.len() - 32].to_vec();
        wrong_ver_body[0..2].copy_from_slice(&99u16.to_be_bytes());
        let wrong_ver = model::binary::seal_blake3_frame(magic.as_bytes(), &wrong_ver_body);
        assert!(matches!(decode(&wrong_ver), Err(Error::Corruption(_))));
        Ok(())
    }

    #[test]
    fn policy_stats_index_and_dlq_binary_codecs_roundtrip_and_reject_corruption() -> Result<()> {
        let pol_bm25 = sample_policy(None);
        assert_versioned_sealed_contract(
            &pol_bm25,
            model::binary::Magic::AutoRagPolicy,
            &serde_json::to_vec(&pol_bm25).unwrap(),
            encode_policy,
            decode_policy,
        )?;

        let pol_dense = sample_policy(Some(EmbedEndpointConfig {
            endpoint_url: "https://api.example.com/v1/embeddings".into(),
            model: "bge-m3".into(),
            api_key: Some("sk-secret-1234".into()),
            dimensions: 1024,
            allow_local_loopback: false,
        }));
        assert_versioned_sealed_contract(
            &pol_dense,
            model::binary::Magic::AutoRagPolicy,
            &serde_json::to_vec(&pol_dense).unwrap(),
            encode_policy,
            decode_policy,
        )?;

        let stats = AutoRagStats {
            policy_id: "docs-hybrid".into(),
            indexed_objects: 12,
            indexed_chunks: 98,
            skipped_unchanged_chunks: 41,
            deleted_objects: 3,
            failed_events: 2,
            dlq_count: 1,
            last_sync_ms: 1_700_000_005_000,
            last_error: Some("upstream 503".into()),
        };
        assert_versioned_sealed_contract(
            &stats,
            model::binary::Magic::AutoRagStats,
            &serde_json::to_vec(&stats).unwrap(),
            encode_stats,
            decode_stats,
        )?;

        let idx = DocChunkIndexRecord {
            derivation: Some(crate::auto_rag::DerivationFingerprint([42; 32])),
            policy_id: "docs-hybrid".into(),
            bucket: "knowledge-base".into(),
            object_key: "guides/intro.md".into(),
            source_etag: Some("etag-99".into()),
            source_chunk_hashes: vec!["h1".into(), "h2".into()],
            chunk_item_keys: vec![
                ("rag#knowledge-base#guides/intro.md".into(), "000000".into()),
                ("rag#knowledge-base#guides/intro.md".into(), "000001".into()),
            ],
            updated_at_ms: 1_700_000_006_000,
        };
        assert_versioned_sealed_contract(
            &idx,
            model::binary::Magic::AutoRagIndex,
            &serde_json::to_vec(&idx).unwrap(),
            encode_chunk_index,
            decode_chunk_index,
        )?;

        let dlq_entry = AutoRagDlqEntry {
            entry_id: "dlq-1700000007000-000001".into(),
            policy_id: "docs-hybrid".into(),
            event_type: "object.put".into(),
            bucket: "knowledge-base".into(),
            object_key: "guides/intro.md".into(),
            error: "503 Service Unavailable".into(),
            retry_count: 2,
            failed_at_ms: 1_700_000_007_000,
        };
        assert_versioned_sealed_contract(
            &dlq_entry,
            model::binary::Magic::AutoRagDlqEntry,
            &serde_json::to_vec(&dlq_entry).unwrap(),
            encode_dlq_entry,
            decode_dlq_entry,
        )?;

        let dlq_record = AutoRagDlqRecord {
            entry: dlq_entry.clone(),
            event: AutoRagObjectEvent {
                event_id: "evt-1".into(),
                kind: AutoRagEventKind::Put,
                bucket: "knowledge-base".into(),
                object_key: "guides/intro.md".into(),
                etag: Some("etag-99".into()),
                content_type: Some("text/markdown".into()),
                timestamp_ms: 1_700_000_007_000,
                payload: Some(b"# Hello Gamja".to_vec()),
                source_chunks: Some(vec![b"# Hello ".to_vec(), b"Gamja".to_vec()]),
            },
        };
        let legacy_rec = serde_json::json!({
            "entry": dlq_record.entry,
            "event": dlq_record.event,
        })
        .to_string()
        .into_bytes();
        assert_versioned_sealed_contract(
            &dlq_record,
            model::binary::Magic::AutoRagDlqRecord,
            &legacy_rec,
            encode_dlq_record,
            decode_dlq_record,
        )?;
        let mut encoded = encode_dlq_record(&dlq_record)?;
        assert_eq!(project_dlq_record_entry(&encoded, true)?, dlq_entry);
        let prefix_len = encode_dlq_entry(&dlq_entry)?.len() - model::binary::BLAKE3_TRAILER_LEN;
        assert_eq!(
            project_dlq_record_entry(&encoded[..prefix_len], false)?,
            dlq_entry
        );
        assert!(matches!(
            project_dlq_record_entry(&encoded[..prefix_len - 1], false),
            Err(Error::Corruption(_))
        ));
        encoded[prefix_len] ^= 1;
        assert!(matches!(
            project_dlq_record_entry(&encoded, true),
            Err(Error::Corruption(_))
        ));
        encoded[AUTO_RAG_DLQ_RECORD_MAGIC.len()] ^= 1;
        assert!(matches!(
            project_dlq_record_entry(&encoded[..prefix_len], false),
            Err(Error::Corruption(_))
        ));

        let delete_rec = AutoRagDlqRecord {
            entry: dlq_entry,
            event: AutoRagObjectEvent {
                event_id: "evt-2".into(),
                kind: AutoRagEventKind::Delete,
                bucket: "knowledge-base".into(),
                object_key: "guides/intro.md".into(),
                etag: None,
                content_type: None,
                timestamp_ms: 1_700_000_008_000,
                payload: None,
                source_chunks: None,
            },
        };
        assert_eq!(
            decode_dlq_record(&encode_dlq_record(&delete_rec)?)?,
            delete_rec
        );
        Ok(())
    }

    #[test]
    fn bounded_dlq_record_truncates_oversized_metadata_and_roundtrips() -> Result<()> {
        let ct_prefix = "text/markdown; note=";
        let oversized_ct = format!("{ct_prefix}{}", "é".repeat(400));
        assert!(oversized_ct.len() > MAX_MODEL_OR_TYPE_BYTES);

        let oversized_etag = "é".repeat(700);
        assert!(oversized_etag.len() > MAX_ETAG_BYTES);

        let oversized_err = "é".repeat(3000);
        assert!(oversized_err.len() > MAX_BOUNDED_ERROR_BYTES);

        let rec = AutoRagDlqRecord::bounded(
            AutoRagDlqEntry {
                entry_id: "dlq-1700000009000-000001".into(),
                policy_id: "docs-hybrid".into(),
                event_type: "put".into(),
                bucket: "knowledge-base".into(),
                object_key: "guides/oversized.md".into(),
                error: oversized_err,
                retry_count: 0,
                failed_at_ms: 1_700_000_009_000,
            },
            AutoRagObjectEvent {
                event_id: "evt-oversized".into(),
                kind: AutoRagEventKind::Put,
                bucket: "knowledge-base".into(),
                object_key: "guides/oversized.md".into(),
                etag: Some(oversized_etag),
                content_type: Some(oversized_ct),
                timestamp_ms: 1_700_000_009_000,
                payload: Some(b"# Replayable body".to_vec()),
                source_chunks: Some(vec![b"chunk-a".to_vec(), b"chunk-b".to_vec()]),
            },
        )?;

        let ct = rec.event.content_type.as_deref().unwrap();
        assert!(ct.len() <= MAX_MODEL_OR_TYPE_BYTES);
        assert!(ct.starts_with(ct_prefix));
        assert!(rec.event.etag.as_deref().unwrap().len() <= MAX_ETAG_BYTES);
        assert!(rec.entry.error.len() <= MAX_BOUNDED_ERROR_BYTES);
        assert!(rec.entry.error.ends_with("...[truncated]"));
        assert_eq!(rec.entry.bucket, "knowledge-base");
        assert_eq!(rec.entry.object_key, "guides/oversized.md");
        assert_eq!(
            rec.event.payload.as_deref(),
            Some(b"# Replayable body".as_slice())
        );
        assert_eq!(
            rec.event.source_chunks.as_deref(),
            Some(&[b"chunk-a".to_vec(), b"chunk-b".to_vec()][..])
        );

        let decoded = decode_dlq_record(&encode_dlq_record(&rec)?)?;
        assert_eq!(decoded, rec);
        Ok(())
    }

    #[test]
    fn event_validation_and_bounded_dlq_share_ssot_limits_and_fail_closed() {
        use crate::auto_rag::{MAX_AUTO_RAG_OBJECT_BYTES, MAX_AUTO_RAG_SOURCE_CHUNKS};

        let mk_entry = || AutoRagDlqEntry {
            entry_id: "dlq-1700000010000-000001".into(),
            policy_id: "docs-hybrid".into(),
            event_type: "put".into(),
            bucket: "knowledge-base".into(),
            object_key: "guides/huge.md".into(),
            error: "upstream 503".into(),
            retry_count: 0,
            failed_at_ms: 1_700_000_010_000,
        };
        let mk_event =
            |payload: Option<Vec<u8>>, source_chunks: Option<Vec<Vec<u8>>>| AutoRagObjectEvent {
                event_id: "evt-huge".into(),
                kind: AutoRagEventKind::Put,
                bucket: "knowledge-base".into(),
                object_key: "guides/huge.md".into(),
                etag: None,
                content_type: Some("text/plain".into()),
                timestamp_ms: 1_700_000_010_000,
                payload,
                source_chunks,
            };

        let oversized_payload = mk_event(
            Some(vec![0u8; MAX_AUTO_RAG_OBJECT_BYTES as usize + 1]),
            None,
        );
        assert!(matches!(
            oversized_payload.validate(),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            AutoRagDlqRecord::bounded(mk_entry(), oversized_payload),
            Err(Error::InvalidArgument(_))
        ));

        let oversized_chunk_count =
            mk_event(None, Some(vec![Vec::new(); MAX_AUTO_RAG_SOURCE_CHUNKS + 1]));
        assert!(matches!(
            oversized_chunk_count.validate(),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            AutoRagDlqRecord::bounded(mk_entry(), oversized_chunk_count),
            Err(Error::InvalidArgument(_))
        ));

        let half_plus_one = (MAX_AUTO_RAG_OBJECT_BYTES as usize / 2) + 1;
        let oversized_chunks_total = mk_event(
            None,
            Some(vec![vec![0u8; half_plus_one], vec![0u8; half_plus_one]]),
        );
        assert!(matches!(
            oversized_chunks_total.validate(),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            AutoRagDlqRecord::bounded(mk_entry(), oversized_chunks_total),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn bucket_job_doc_meta_and_table_generation_codecs_roundtrip_and_reject_corruption()
    -> Result<()> {
        use crate::{
            auto_rag::{
                AutoRagDocMeta, BucketAutoIndexJobRecord, GenerationRetirement, PendingGeneration,
                RetiringGeneration,
            },
            table::{TableGeneration, TableId},
        };

        let job = BucketAutoIndexJobRecord {
            bucket: "docs".into(),
            policy_id: "bucket.docs".into(),
            target_table: "rag.docs".into(),
            active_generation: 2,
            active_table_id: TableId(202),
            owned: true,
            activated_at: 1_700_000_000_000,
            active_provider_fingerprint: "fp-gen-2".into(),
            backfill_cursor_after_key: Some("guides/0010.txt".into()),
            backfill_done: true,
            backfill_indexed: 10_000,
            backfill_pending: 0,
            backfill_failed: 1,
            pending_generation: Some(PendingGeneration {
                generation: 3,
                table_id: TableId(203),
                provider_fingerprint: "fp-gen-3".into(),
                cursor_after_key: Some("guides/0500.txt".into()),
                indexed: 500,
                pending: 9500,
                failed: 0,
            }),
            retiring_generations: vec![RetiringGeneration {
                generation: 1,
                table_id: TableId(201),
                activated_at: Some(0),
                state: GenerationRetirement::Dropped,
                owned: true,
                swapped_at_ms: 1_700_000_000_000,
                drain_until_ms: 1_700_000_330_000,
            }],
            last_reconciled_ms: Some(1_700_000_005_000),
            updated_at_ms: 1_700_000_010_000,
        };
        assert_versioned_sealed_contract(
            &job,
            model::binary::Magic::AutoRagJob,
            &serde_json::to_vec(&job).unwrap(),
            encode_bucket_job,
            decode_bucket_job,
        )?;

        let intent = crate::auto_rag::BucketAutoIndexCreationIntent {
            target_table: "docs_rag".into(),
            incarnation: 42,
            provider_fingerprint: "provider-fp".into(),
        };
        assert_versioned_sealed_contract(
            &intent,
            model::binary::Magic::AutoRagCreation,
            br#"{"target_table":"docs_rag","incarnation":42,"provider_fingerprint":"provider-fp"}"#,
            encode_bucket_creation_intent,
            decode_bucket_creation_intent,
        )?;

        let doc = AutoRagDocMeta {
            etag: Some("etag-abc123".into()),
            indexed_at_ms: 1_700_000_001_000,
        };
        assert_versioned_sealed_contract(
            &doc,
            model::binary::Magic::AutoRagDoc,
            &serde_json::to_vec(&doc).unwrap(),
            encode_doc_meta,
            decode_doc_meta,
        )?;

        for activated_at_ms in [None, Some(1_700_000_000_000)] {
            let tg = TableGeneration {
                n: 3,
                provider_fingerprint: "fp-gen-3".into(),
                activated_at_ms,
            };
            assert_versioned_sealed_contract(
                &tg,
                model::binary::Magic::TableGeneration,
                &serde_json::to_vec(&tg).unwrap(),
                TableGeneration::encode,
                TableGeneration::decode,
            )?;
        }

        // Free-form create must reject the reserved `bucket.` prefix.
        let mut free_form = CreateAutoRagPolicyReq {
            policy_id: "bucket.docs".into(),
            source_bucket: "docs".into(),
            prefix_filter: String::new(),
            target_table: "rag.docs".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 256,
            chunk_overlap: 32,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024,
            enabled: true,
        };
        assert!(matches!(
            free_form.validate(),
            Err(Error::InvalidArgument(_))
        ));
        free_form.policy_id = "caller-policy".into();
        let mut policy = free_form.into_policy(1)?;
        policy.provider_id = Some("embed-openai".into());
        policy.include_prefixes = vec!["docs/".into()];
        policy.include_suffixes = vec![".md".into(), ".txt".into()];
        assert_versioned_sealed_contract(
            &policy,
            model::binary::Magic::AutoRagPolicy,
            &serde_json::to_vec(&policy).unwrap(),
            encode_policy,
            decode_policy,
        )?;
        assert!(policy.matches_object("docs", "docs/readme.md"));
        assert!(!policy.matches_object("docs", "docs/image.png"));
        assert!(!policy.matches_object("docs", "other/readme.md"));
        Ok(())
    }
}
