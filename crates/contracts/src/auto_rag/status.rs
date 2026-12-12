#![forbid(unsafe_code)]
//! Auto-RAG runtime statistics, document chunk tracking, DLQ entries, and object event contracts.

use super::{
    AutoRagPolicy, MAX_AUTO_RAG_OBJECT_BYTES, MAX_AUTO_RAG_SOURCE_CHUNKS, validate_rag_id,
};
#[cfg(feature = "control")]
use crate::events::CloudEvent;
use crate::validation::{validate_bucket_name, validate_object_key};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Cumulative indexing, incremental skip, deletion, and DLQ statistics for a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagStats {
    pub policy_id: String,
    pub indexed_objects: u64,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
    pub deleted_objects: u64,
    pub failed_events: u64,
    pub dlq_count: u64,
    pub last_sync_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Persisted source-chunk digest mapping for incremental FastCDC/BLAKE3 diff & atomic delete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocChunkIndexRecord {
    /// Missing proof permits cleanup by key but never cache reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivation: Option<super::DerivationFingerprint>,
    pub policy_id: String,
    pub bucket: String,
    pub object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_etag: Option<String>,
    #[serde(default)]
    pub source_chunk_hashes: Vec<String>,
    #[serde(default)]
    pub chunk_item_keys: Vec<(String, String)>,
    pub updated_at_ms: u64,
}

impl DocChunkIndexRecord {
    /// Validate record identifiers and bounded key/hash lists.
    pub fn validate(&self) -> Result<()> {
        validate_rag_id(&self.policy_id, "invalid DocChunkIndexRecord policy_id")?;
        validate_bucket_name(&self.bucket)?;
        validate_object_key(&self.object_key)?;
        Ok(())
    }
}

/// Dead-letter queue entry persisted under `\x82rag_dlq/` when async indexing/deletion fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagDlqEntry {
    pub entry_id: String,
    pub policy_id: String,
    pub event_type: String,
    pub bucket: String,
    pub object_key: String,
    pub error: String,
    pub retry_count: u32,
    pub failed_at_ms: u64,
}

/// Maximum number of summaries in an Auto-RAG DLQ page.
pub const DLQ_PAGE_SIZE: usize = 64;

impl AutoRagDlqEntry {
    /// Position in the DLQ key order used to resume a listing.
    pub fn cursor(&self) -> String {
        format!("{}/{}", self.policy_id, self.entry_id)
    }
}

/// One page of DLQ summaries in key order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagDlqPage {
    pub entries: Vec<AutoRagDlqEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Policy identity and resources used to authorize a policy-scoped DLQ page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagPolicySnapshot {
    pub policy_id: String,
    pub source_bucket: String,
    pub prefix_filter: String,
    pub target_table: String,
}

impl From<&AutoRagPolicy> for AutoRagPolicySnapshot {
    fn from(policy: &AutoRagPolicy) -> Self {
        Self {
            policy_id: policy.policy_id.clone(),
            source_bucket: policy.source_bucket.clone(),
            prefix_filter: policy.prefix_filter.clone(),
            target_table: policy.target_table.clone(),
        }
    }
}

/// Policy resources and DLQ summaries read from the same agent snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagPolicyDlqPage {
    pub policy: AutoRagPolicySnapshot,
    pub page: AutoRagDlqPage,
}

/// Combined policy, stats, and pending DLQ entries returned by Auto-RAG status queries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagStatusReply {
    pub policy: AutoRagPolicy,
    pub stats: AutoRagStats,
    #[serde(default)]
    pub dlq_entries: Vec<AutoRagDlqEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dlq_next_cursor: Option<String>,
}

/// Object mutation kind consumed by the async Auto-RAG outbox worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoRagEventKind {
    Put,
    Delete,
}

impl AutoRagEventKind {
    /// Parse canonical S3/CloudEvent `type` strings (`object.put`, `object.delete`, etc.).
    pub fn from_event_type(event_type: &str) -> Result<Self> {
        let norm = event_type.trim().to_ascii_lowercase();
        if norm == "object.put"
            || norm == "object.created"
            || norm.ends_with(".object.put")
            || norm.ends_with(".object.created")
        {
            return Ok(Self::Put);
        }
        if norm == "object.delete"
            || norm == "object.deleted"
            || norm.ends_with(".object.delete")
            || norm.ends_with(".object.deleted")
        {
            return Ok(Self::Delete);
        }
        Err(Error::InvalidArgument(
            "unsupported Auto-RAG event_type".into(),
        ))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Put => "object.put",
            Self::Delete => "object.delete",
        }
    }
}

/// S3 object change event processed asynchronously off the hot `PutObject`/`DeleteObject` path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagObjectEvent {
    pub event_id: String,
    pub kind: AutoRagEventKind,
    pub bucket: String,
    pub object_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_chunks: Option<Vec<Vec<u8>>>,
}

impl AutoRagObjectEvent {
    /// Decode an [`AutoRagObjectEvent`] from a canonical [`CloudEvent`] and optional object bytes.
    #[cfg(feature = "control")]
    pub fn from_cloud_event(event: &CloudEvent, payload: Option<Vec<u8>>) -> Result<Self> {
        event.validate()?;
        let kind = AutoRagEventKind::from_event_type(&event.event_type)?;
        let bucket = event
            .data
            .get("bucket")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(b, _)| b.to_owned()))
            .ok_or(Error::InvalidArgument("CloudEvent missing bucket".into()))?;
        let object_key = event
            .data
            .get("key")
            .or_else(|| event.data.get("object_key"))
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| event.subject.split_once('/').map(|(_, k)| k.to_owned()))
            .ok_or(Error::InvalidArgument(
                "CloudEvent missing object_key".into(),
            ))?;
        let etag = event
            .data
            .get("etag")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let content_type = event
            .data
            .get("content_type")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let out = Self {
            event_id: event.id.clone(),
            kind,
            bucket,
            object_key,
            etag,
            content_type,
            timestamp_ms: event.time_ms,
            payload,
            source_chunks: None,
        };
        out.validate()?;
        Ok(out)
    }

    /// Validate event fields against the canonical Auto-RAG admission and DLQ codec limits.
    pub fn validate(&self) -> Result<()> {
        validate_rag_id(&self.event_id, "invalid Auto-RAG event_id")?;
        validate_bucket_name(&self.bucket)?;
        validate_object_key(&self.object_key)?;
        if let Some(payload) = &self.payload
            && (payload.len() as u64) > MAX_AUTO_RAG_OBJECT_BYTES
        {
            return Err(Error::InvalidArgument(
                "Auto-RAG event payload exceeds MAX_AUTO_RAG_OBJECT_BYTES".into(),
            ));
        }
        if let Some(chunks) = &self.source_chunks {
            if chunks.len() > MAX_AUTO_RAG_SOURCE_CHUNKS {
                return Err(Error::InvalidArgument(
                    "Auto-RAG event source_chunks exceeds MAX_AUTO_RAG_SOURCE_CHUNKS".into(),
                ));
            }
            let mut total_bytes = 0u64;
            for chunk in chunks {
                total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                if total_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
                    return Err(Error::InvalidArgument(
                        "Auto-RAG event source_chunks total size exceeds MAX_AUTO_RAG_OBJECT_BYTES"
                            .into(),
                    ));
                }
            }
        }
        Ok(())
    }
}
