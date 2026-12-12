#![forbid(unsafe_code)]

use super::{
    CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_ETAG_BYTES, MAX_MODEL_OR_TYPE_BYTES, MAX_PREALLOC,
};
use crate::{
    auto_rag::{DocChunkIndexRecord, MAX_AUTO_RAG_ID_BYTES},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Result,
    binary::{Magic, open_sealed_frame, seal_versioned_frame_with_prefix},
};

/// Sealed frame magic for [`DocChunkIndexRecord`] records under `\x82rag_idx/`.
pub const AUTO_RAG_IDX_MAGIC: &[u8; 8] = &Magic::AutoRagIndex.as_8();

const MAX_CHUNK_HASH_COUNT: usize = 1_000_000;
const MAX_CHUNK_ITEM_COUNT: usize = 1_000_000;

/// Encode [`DocChunkIndexRecord`] into a compact BLAKE3-sealed binary frame.
pub fn encode_chunk_index(record: &DocChunkIndexRecord) -> Result<Vec<u8>> {
    encode_chunk_index_with_prefix(record, &[])
}

/// Encode a caller-owned prefix and a chunk index frame in the same buffer.
pub fn encode_chunk_index_with_prefix(
    record: &DocChunkIndexRecord,
    prefix: &[u8],
) -> Result<Vec<u8>> {
    let hint = 128
        + record.source_chunk_hashes.len().saturating_mul(66)
        + record.chunk_item_keys.len().saturating_mul(64);
    seal_versioned_frame_with_prefix(
        prefix,
        AUTO_RAG_IDX_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        hint,
        |w| {
            w.write_str_u16(
                &record.policy_id,
                MAX_AUTO_RAG_ID_BYTES,
                "policy_id",
                ENDIAN,
            )?;
            w.write_str_u16(&record.bucket, MAX_BUCKET_BYTES, "bucket", ENDIAN)?;
            w.write_str_u16(
                &record.object_key,
                MAX_OBJECT_KEY_BYTES,
                "object_key",
                ENDIAN,
            )?;
            w.write_opt_str_u16(
                record.source_etag.as_deref(),
                MAX_ETAG_BYTES,
                "source_etag",
                ENDIAN,
            )?;
            w.write_len_u32(
                record.source_chunk_hashes.len(),
                MAX_CHUNK_HASH_COUNT,
                "source_chunk_hashes",
                ENDIAN,
            )?;
            for hash in &record.source_chunk_hashes {
                w.write_str_u16(hash, MAX_MODEL_OR_TYPE_BYTES, "source_chunk_hash", ENDIAN)?;
            }
            w.write_len_u32(
                record.chunk_item_keys.len(),
                MAX_CHUNK_ITEM_COUNT,
                "chunk_item_keys",
                ENDIAN,
            )?;
            for (pk, sk) in &record.chunk_item_keys {
                w.write_str_u16(pk, MAX_OBJECT_KEY_BYTES, "chunk_item_pk", ENDIAN)?;
                w.write_str_u16(sk, MAX_OBJECT_KEY_BYTES, "chunk_item_sk", ENDIAN)?;
            }
            w.write_u64(record.updated_at_ms, ENDIAN);
            if let Some(proof) = record.derivation {
                w.write_bytes(&proof.0);
            }
            Ok(())
        },
    )
}

/// Decode a BLAKE3-sealed binary [`DocChunkIndexRecord`] frame. Rejects legacy JSON fail-closed.
pub fn decode_chunk_index(bytes: &[u8]) -> Result<DocChunkIndexRecord> {
    let mut r = open_sealed_frame(
        bytes,
        AUTO_RAG_IDX_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "auto_rag chunk index",
    )?;
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let bucket = r
        .read_str_u16(MAX_BUCKET_BYTES, "bucket", ENDIAN)?
        .to_owned();
    let object_key = r
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "object_key", ENDIAN)?
        .to_owned();
    let source_etag = r
        .read_opt_str_u16(MAX_ETAG_BYTES, "source_etag", ENDIAN)?
        .map(str::to_owned);
    let hash_count = r.read_len_u32(MAX_CHUNK_HASH_COUNT, "source_chunk_hashes", ENDIAN)?;
    let mut source_chunk_hashes = Vec::with_capacity(hash_count.min(MAX_PREALLOC));
    for _ in 0..hash_count {
        source_chunk_hashes.push(
            r.read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "source_chunk_hash", ENDIAN)?
                .to_owned(),
        );
    }
    let key_count = r.read_len_u32(MAX_CHUNK_ITEM_COUNT, "chunk_item_keys", ENDIAN)?;
    let mut chunk_item_keys = Vec::with_capacity(key_count.min(MAX_PREALLOC));
    for _ in 0..key_count {
        let pk = r
            .read_str_u16(MAX_OBJECT_KEY_BYTES, "chunk_item_pk", ENDIAN)?
            .to_owned();
        let sk = r
            .read_str_u16(MAX_OBJECT_KEY_BYTES, "chunk_item_sk", ENDIAN)?
            .to_owned();
        chunk_item_keys.push((pk, sk));
    }
    let updated_at_ms = r.read_u64(ENDIAN)?;
    // A sealed record without a proof remains useful for deleting stale slots.
    let derivation = if r.is_empty() {
        None
    } else {
        Some(crate::auto_rag::DerivationFingerprint(r.read_bytes()?))
    };
    r.finish()?;
    Ok(DocChunkIndexRecord {
        derivation,
        policy_id,
        bucket,
        object_key,
        source_etag,
        source_chunk_hashes,
        chunk_item_keys,
        updated_at_ms,
    })
}
