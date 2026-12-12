#![forbid(unsafe_code)]
//! Auto-RAG embed endpoint configuration, bucket-to-table policy, and creation request contracts.

use super::{
    DEFAULT_CHUNK_TOKENS, DEFAULT_MAX_BYTES, DEFAULT_OVERLAP, DEFAULT_SPARSE_IDX,
    DEFAULT_VECTOR_IDX, MAX_AUTO_RAG_CHUNK_TOKENS, MAX_AUTO_RAG_ID_BYTES,
    MAX_AUTO_RAG_OBJECT_BYTES, MIN_AUTO_RAG_CHUNK_TOKENS, validate_embed_url,
};
use crate::{
    secret::{SecretString, mask_secret},
    serde_defaults::default_true,
    table::{MAX_VECTOR_DIMENSION, TableName},
    validation::{
        MAX_OBJECT_KEY_BYTES, non_empty_text, validate_bucket_name, validate_identifier,
        validate_no_control_chars,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

const fn default_chunk_tokens() -> usize {
    DEFAULT_CHUNK_TOKENS
}

const fn default_chunk_overlap() -> usize {
    DEFAULT_OVERLAP
}

const fn default_max_object_bytes() -> u64 {
    DEFAULT_MAX_BYTES
}

/// Reserved prefix identifying toggle-owned per-bucket Auto-RAG policies (`bucket.<bucket>`).
pub const BUCKET_AUTO_INDEX_POLICY_PREFIX: &str = "bucket.";

/// Maximum number of `include_prefixes` or `include_suffixes` rules per policy.
pub const MAX_AUTO_RAG_FILTER_RULES: usize = 64;

/// Maximum byte length of an optional embedding `provider_id`.
pub const MAX_AUTO_RAG_PROVIDER_ID_BYTES: usize = 128;

/// Validate an Auto-RAG policy identifier (`1..=128` ASCII `[A-Za-z0-9._-]`, excluding `.` and `..`).
pub fn validate_policy_id(policy_id: &str) -> Result<()> {
    validate_identifier(
        policy_id,
        MAX_AUTO_RAG_ID_BYTES,
        "invalid Auto-RAG policy_id",
    )
}

/// Validate a free-form caller policy identifier, rejecting the toggle-reserved `bucket.` prefix.
pub fn validate_free_form_policy_id(policy_id: &str) -> Result<()> {
    validate_policy_id(policy_id)?;
    if is_bucket_auto_index_policy_id(policy_id) {
        return Err(Error::InvalidArgument(
            "policy_id starting with 'bucket.' is reserved for bucket auto-index".into(),
        ));
    }
    Ok(())
}

/// Canonical toggle-owned policy identifier for `bucket`: `bucket.<bucket>`.
pub fn bucket_auto_index_policy_id(bucket: &str) -> Result<String> {
    validate_bucket_name(bucket)?;
    let id = format!("{BUCKET_AUTO_INDEX_POLICY_PREFIX}{bucket}");
    validate_policy_id(&id)?;
    Ok(id)
}

/// Returns `true` when `policy_id` carries the toggle-ownership `bucket.` prefix.
#[inline]
pub fn is_bucket_auto_index_policy_id(policy_id: &str) -> bool {
    policy_id.starts_with(BUCKET_AUTO_INDEX_POLICY_PREFIX)
}

/// Default target RAG table name derived for a bucket auto-index toggle (`rag.<bucket>`).
pub fn default_bucket_auto_index_table(bucket: &str) -> Result<String> {
    validate_bucket_name(bucket)?;
    let name = format!("rag.{bucket}");
    TableName::validate_str(&name)?;
    Ok(name)
}

/// Optional external HTTP embedding service configuration with SSRF validation and zeroized secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbedEndpointConfig {
    pub endpoint_url: String,
    pub model: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub api_key: Option<SecretString>,
    pub dimensions: usize,
    #[serde(default)]
    pub allow_local_loopback: bool,
}

impl EmbedEndpointConfig {
    /// Validate endpoint URL (SSRF), model name, vector dimensionality, and optional API key.
    pub fn validate(&self) -> Result<()> {
        validate_embed_url(&self.endpoint_url, self.allow_local_loopback)?;
        non_empty_text(&self.model, 256, "invalid embed model name")?;
        if self.dimensions == 0 || self.dimensions > MAX_VECTOR_DIMENSION as usize {
            return Err(Error::InvalidArgument(
                "embed dimensions must be within 1..=16384".into(),
            ));
        }
        if let Some(key) = &self.api_key {
            non_empty_text(
                key.expose_secret(),
                MAX_OBJECT_KEY_BYTES,
                "embed api_key must be 1..=4096 non-control bytes",
            )?;
        }
        Ok(())
    }

    /// Return a copy suitable for status/UI responses with `api_key` masked.
    pub fn masked(&self) -> Self {
        Self {
            endpoint_url: self.endpoint_url.clone(),
            model: self.model.clone(),
            api_key: self
                .api_key
                .as_ref()
                .map(|k| SecretString::new(mask_secret(k.expose_secret()))),
            dimensions: self.dimensions,
            allow_local_loopback: self.allow_local_loopback,
        }
    }

    /// Preserve `prev.api_key` when updating the same endpoint and the incoming request
    /// either omits `api_key` or echoes the previously masked placeholder.
    pub fn preserve_secret_from(&mut self, prev: &Self) {
        if self.endpoint_url != prev.endpoint_url {
            return;
        }
        let masked_prev = prev.masked().api_key;
        let keep_secret =
            self.api_key.is_none() || (self.api_key.is_some() && self.api_key == masked_prev);
        if keep_secret {
            self.api_key = prev.api_key.clone();
        }
    }
}

/// Identity of a document derivation. Bump the domain version when the
/// chunker, tokenizer, format tags or embedding preprocessing changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivationFingerprint(pub(crate) [u8; 32]);

impl DerivationFingerprint {
    pub fn new(
        policy: &AutoRagPolicy,
        schema: &crate::table::TableSchema,
        format_tag: u8,
        cdc: Option<model::cdc::FastCdcParams>,
    ) -> Self {
        // Bucket generation owns provider, model, dimensions and chunk sizing.
        // API keys and transport permissions never participate.
        let mut bytes = b"gamja-auto-rag-derivation-v1\0".to_vec();
        bytes.extend_from_slice(policy.provider_fingerprint().as_bytes());
        bytes.extend_from_slice(&schema.incarnation_fingerprint().to_be_bytes());
        bytes.extend_from_slice(&schema.schema_version.to_be_bytes());
        for name in [
            policy.effective_sparse_index_name(),
            policy.effective_vector_index_name(),
        ] {
            bytes.extend_from_slice(&(name.len() as u64).to_be_bytes());
            bytes.extend_from_slice(name.as_bytes());
        }
        bytes.push(format_tag);
        if let Some(params) = cdc {
            for size in [
                params.min_bytes(),
                params.target_bytes(),
                params.max_bytes(),
            ] {
                bytes.extend_from_slice(&(size as u64).to_be_bytes());
            }
        }
        Self(model::crypto::sha256(&bytes))
    }
}

/// Bucket-to-Table Storage-Native Auto-RAG indexing policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoRagPolicy {
    pub policy_id: String,
    pub source_bucket: String,
    #[serde(default)]
    pub prefix_filter: String,
    pub target_table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_index_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_index_name: Option<String>,
    pub chunk_tokens: usize,
    pub chunk_overlap: usize,
    pub sparse_bm25: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dense_embed: Option<EmbedEndpointConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_suffixes: Vec<String>,
    pub max_object_bytes: u64,
    pub enabled: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl AutoRagPolicy {
    /// Validate policy bounds, target identifiers, chunk overlap, and embedder SSRF safety.
    pub fn validate(&self) -> Result<()> {
        validate_policy_id(&self.policy_id)?;
        validate_bucket_name(&self.source_bucket)?;
        validate_no_control_chars(
            &self.prefix_filter,
            MAX_OBJECT_KEY_BYTES,
            "invalid Auto-RAG prefix_filter",
        )?;
        TableName::validate_str(&self.target_table)?;
        if let Some(vidx) = &self.vector_index_name {
            TableName::validate_str(vidx).map_err(|_| {
                Error::InvalidArgument(
                    "vector_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]".into(),
                )
            })?;
        }
        if let Some(sidx) = &self.sparse_index_name {
            TableName::validate_str(sidx).map_err(|_| {
                Error::InvalidArgument(
                    "sparse_index_name must be 3..=255 ASCII [a-zA-Z0-9_.-]".into(),
                )
            })?;
        }
        if !(MIN_AUTO_RAG_CHUNK_TOKENS..=MAX_AUTO_RAG_CHUNK_TOKENS).contains(&self.chunk_tokens) {
            return Err(Error::InvalidArgument(
                "chunk_tokens must be within 16..=4096".into(),
            ));
        }
        if self.chunk_overlap >= self.chunk_tokens {
            return Err(Error::InvalidArgument(
                "chunk_overlap must be strictly less than chunk_tokens".into(),
            ));
        }
        if self.max_object_bytes == 0 || self.max_object_bytes > MAX_AUTO_RAG_OBJECT_BYTES {
            return Err(Error::InvalidArgument(
                "max_object_bytes must be within 1..=268435456 (256 MiB)".into(),
            ));
        }
        if !self.sparse_bm25 && self.dense_embed.is_none() {
            return Err(Error::InvalidArgument(
                "Auto-RAG policy must enable sparse_bm25 or dense_embed".into(),
            ));
        }
        if let Some(dense) = &self.dense_embed {
            dense.validate()?;
        }
        if let Some(provider_id) = &self.provider_id {
            validate_identifier(
                provider_id,
                MAX_AUTO_RAG_PROVIDER_ID_BYTES,
                "invalid Auto-RAG provider_id",
            )?;
        }
        if self.include_prefixes.len() > MAX_AUTO_RAG_FILTER_RULES {
            return Err(Error::InvalidArgument(
                "include_prefixes exceeds maximum of 64 entries".into(),
            ));
        }
        for pfx in &self.include_prefixes {
            validate_no_control_chars(
                pfx,
                MAX_OBJECT_KEY_BYTES,
                "invalid Auto-RAG include_prefix",
            )?;
        }
        if self.include_suffixes.len() > MAX_AUTO_RAG_FILTER_RULES {
            return Err(Error::InvalidArgument(
                "include_suffixes exceeds maximum of 64 entries".into(),
            ));
        }
        for sfx in &self.include_suffixes {
            non_empty_text(sfx, MAX_OBJECT_KEY_BYTES, "invalid Auto-RAG include_suffix")?;
        }
        Ok(())
    }

    /// Preserve `prev`'s embedded API secret when updating the same endpoint without a new secret.
    pub fn preserve_secrets_from(&mut self, prev: &Self) {
        if let (Some(next_dense), Some(prev_dense)) =
            (self.dense_embed.as_mut(), prev.dense_embed.as_ref())
        {
            next_dense.preserve_secret_from(prev_dense);
        }
    }

    /// Return the configured sparse index name or [`DEFAULT_SPARSE_IDX`].
    pub fn effective_sparse_index_name(&self) -> &str {
        self.sparse_index_name
            .as_deref()
            .unwrap_or(DEFAULT_SPARSE_IDX)
    }

    /// Return the configured vector index name or [`DEFAULT_VECTOR_IDX`].
    pub fn effective_vector_index_name(&self) -> &str {
        self.vector_index_name
            .as_deref()
            .unwrap_or(DEFAULT_VECTOR_IDX)
    }

    /// Deterministic fingerprint of the embedding/indexing provider configuration.
    ///
    /// Changes to `provider_id`, dense embed endpoint/model/dimensions, sparse mode, or chunk
    /// sizing produce a distinct fingerprint and trigger a new RAG table generation.
    pub fn provider_fingerprint(&self) -> String {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"gamja-auto-rag-provider-v1\0");
        match &self.provider_id {
            Some(pid) => {
                buf.push(1);
                buf.extend_from_slice(&(pid.len() as u32).to_be_bytes());
                buf.extend_from_slice(pid.as_bytes());
            }
            None => buf.push(0),
        }
        buf.push(u8::from(self.sparse_bm25));
        buf.extend_from_slice(&(self.chunk_tokens as u64).to_be_bytes());
        buf.extend_from_slice(&(self.chunk_overlap as u64).to_be_bytes());
        match &self.dense_embed {
            Some(cfg) => {
                buf.push(1);
                buf.extend_from_slice(&(cfg.endpoint_url.len() as u32).to_be_bytes());
                buf.extend_from_slice(cfg.endpoint_url.as_bytes());
                buf.extend_from_slice(&(cfg.model.len() as u32).to_be_bytes());
                buf.extend_from_slice(cfg.model.as_bytes());
                buf.extend_from_slice(&(cfg.dimensions as u64).to_be_bytes());
            }
            None => buf.push(0),
        }
        model::hex::encode(&model::crypto::sha256(&buf))
    }

    /// Return true when `(bucket, object_key)` matches an enabled policy's bucket, prefix,
    /// `include_prefixes`, and `include_suffixes`.
    pub fn matches_object(&self, bucket: &str, object_key: &str) -> bool {
        if !self.enabled
            || self.source_bucket != bucket
            || !object_key.starts_with(&self.prefix_filter)
        {
            return false;
        }
        if !self.include_prefixes.is_empty()
            && !self
                .include_prefixes
                .iter()
                .any(|pfx| object_key.starts_with(pfx))
        {
            return false;
        }
        if !self.include_suffixes.is_empty()
            && !self
                .include_suffixes
                .iter()
                .any(|sfx| object_key.ends_with(sfx))
        {
            return false;
        }
        true
    }

    /// Return a copy with any dense embedding `api_key` masked for UI/API responses.
    pub fn masked(&self) -> Self {
        let mut copy = self.clone();
        copy.dense_embed = self.dense_embed.as_ref().map(EmbedEndpointConfig::masked);
        copy
    }
}

/// Create/register request for an Auto-RAG bucket-to-table policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAutoRagPolicyReq {
    pub policy_id: String,
    pub source_bucket: String,
    #[serde(default)]
    pub prefix_filter: String,
    pub target_table: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_index_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_index_name: Option<String>,
    #[serde(default = "default_chunk_tokens")]
    pub chunk_tokens: usize,
    #[serde(default = "default_chunk_overlap")]
    pub chunk_overlap: usize,
    #[serde(default = "default_true")]
    pub sparse_bm25: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dense_embed: Option<EmbedEndpointConfig>,
    #[serde(default = "default_max_object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl CreateAutoRagPolicyReq {
    /// Validate and materialize a timestamped free-form [`AutoRagPolicy`].
    ///
    /// Rejects `policy_id` values with the toggle-reserved `bucket.` prefix.
    pub fn into_policy(self, now_ms: u64) -> Result<AutoRagPolicy> {
        validate_free_form_policy_id(&self.policy_id)?;
        let sparse_index_name = if self.sparse_bm25 && self.sparse_index_name.is_none() {
            Some(DEFAULT_SPARSE_IDX.to_owned())
        } else {
            self.sparse_index_name
        };
        let vector_index_name = if self.dense_embed.is_some() && self.vector_index_name.is_none() {
            Some(DEFAULT_VECTOR_IDX.to_owned())
        } else {
            self.vector_index_name
        };
        let policy = AutoRagPolicy {
            policy_id: self.policy_id,
            source_bucket: self.source_bucket,
            prefix_filter: self.prefix_filter,
            target_table: self.target_table,
            vector_index_name,
            sparse_index_name,
            chunk_tokens: self.chunk_tokens,
            chunk_overlap: self.chunk_overlap,
            sparse_bm25: self.sparse_bm25,
            dense_embed: self.dense_embed,
            provider_id: None,
            include_prefixes: Vec::new(),
            include_suffixes: Vec::new(),
            max_object_bytes: self.max_object_bytes,
            enabled: self.enabled,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validate request fields before materialization.
    pub fn validate(&self) -> Result<()> {
        self.clone().into_policy(0).map(|_| ())
    }
}
