//! Batch, transaction, vector search, metrics, and CDC stream DTOs for Table RPCs.

use super::{
    expr::{
        ConditionExpr, FilterExpr, UpdateExpr, validate_attr_names_map, validate_projection_opt,
    },
    item::{AttributeValue, Item, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{MAX_VECTOR_DIMENSION, PartitionId, TableId, validate_dynamo_identifier},
};
use crate::serde_defaults::default_true;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum keys requested in a single `BatchGetReq` across all tables.
pub const MAX_BATCH_GET_ITEMS: usize = 100;

/// Maximum write mutations in a single `BatchWriteReq` across all tables.
pub const MAX_BATCH_WRITE_ITEMS: usize = 25;

/// Maximum items in a single `TransactWriteReq`.
pub const MAX_TRANSACT_WRITE_ITEMS: usize = 100;

/// Maximum byte length of an idempotency `client_request_token`.
pub const MAX_REQ_TOKEN_BYTES: usize = 64;

/// Maximum `top_k` candidates returned by a vector search query.
pub const MAX_VECTOR_TOP_K: usize = 1024;

/// Maximum `nprobe` IVF lists scanned by a vector search query.
pub const MAX_VECTOR_NPROBE: usize = 1024;

/// Maximum candidate oversampling multiplier before exact reranking.
pub const MAX_VECTOR_OVERSAMPLE: usize = 64;

/// Maximum CDC events returned by a single `poll_cdc` page.
pub const MAX_CDC_POLL_LIMIT: usize = 1024;

/// Nonzero 16-byte distributed transaction identifier for 2PC table transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransactId(pub [u8; 16]);

impl TransactId {
    /// Generates a collision-free, nonzero 128-bit transaction identifier from the OS CSPRNG.
    #[cfg(feature = "object")]
    pub fn random() -> Result<Self> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(Error::backend)?;
        if raw == [0; 16] {
            raw[0] = 1;
        }
        Ok(Self(raw))
    }

    /// Derives a deterministic, nonzero 128-bit `base_tx` from `(client_request_token, req_digest)`
    /// via domain-separated BLAKE3 so idempotent retries across stateless gateways converge on
    /// the exact same transaction identity.
    pub fn from_token_and_digest(token: &str, req_digest: [u8; 32]) -> Self {
        const DOMAIN: &[u8] = b"gamja/table/2pc/base_tx/v1";
        let token_bytes = token.as_bytes();
        let mut input = Vec::with_capacity(DOMAIN.len() + 4 + token_bytes.len() + 32);
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(&(token_bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(token_bytes);
        input.extend_from_slice(&req_digest);
        let hash = model::ChunkId::from_bytes(&input).0;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&hash[..16]);
        if raw == [0; 16] {
            raw[0] = 1;
        }
        Self(raw)
    }

    /// Derives a deterministic, nonzero per-participant sub-transaction ID from `(self, index)`.
    pub fn derive_sub_tx_id(self, index: usize) -> Self {
        const DOMAIN: &[u8] = b"gamja/table/2pc/sub_tx/v1";
        let mut input = [0u8; 25 + 16 + 8];
        input[..25].copy_from_slice(DOMAIN);
        input[25..41].copy_from_slice(&self.0);
        input[41..49].copy_from_slice(&(index as u64).to_be_bytes());
        let hash = model::ChunkId::from_bytes(&input).0;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&hash[..16]);
        if raw == [0; 16] {
            raw[0] = 1;
        }
        Self(raw)
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == [0; 16] {
            return Err(Error::InvalidArgument(
                "transaction ID must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BatchGetTableKeys {
    pub table_id: TableId,
    pub keys: Vec<TableKey>,
    pub consistent_read: bool,
    pub projection_expr: Option<String>,
    pub expr_attr_names: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchGetReq {
    /// A router's reserved child frame, including headers and deferred keys.
    /// A child may yield its entire suffix to request more credit from the parent.
    pub page_bytes: Option<u32>,
    pub tables: Vec<BatchGetTableKeys>,
}

impl BatchGetReq {
    pub fn validate(&self) -> Result<()> {
        if self.tables.len() > MAX_BATCH_GET_ITEMS {
            return Err(Error::InvalidArgument("too many batch get tables".into()));
        }
        let mut total = 0usize;
        for entry in &self.tables {
            entry.table_id.validate()?;
            validate_projection_opt(entry.projection_expr.as_deref())?;
            validate_attr_names_map(&entry.expr_attr_names)?;
            for key in &entry.keys {
                key.validate()?;
            }
            total = total
                .checked_add(entry.keys.len())
                .filter(|&n| n <= MAX_BATCH_GET_ITEMS)
                .ok_or(Error::InvalidArgument(
                    "batch get exceeds 100 total requested keys".into(),
                ))?;
        }
        if total == 0 {
            return Err(Error::InvalidArgument(
                "batch get must request at least 1 key".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchGetTableItems {
    pub table_id: TableId,
    pub items: Vec<Item>,
    /// Remaining request suffix. Retry with the original projection and consistency.
    pub unprocessed_keys: Vec<TableKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchGetResp {
    pub tables: Vec<BatchGetTableItems>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BatchWriteOp {
    Put(Item),
    Delete(TableKey),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteTableOps {
    pub table_id: TableId,
    pub ops: Vec<BatchWriteOp>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteReq {
    pub tables: Vec<BatchWriteTableOps>,
}

impl BatchWriteOp {
    pub fn validate_with_limit(&self, limit: usize) -> Result<()> {
        match self {
            Self::Put(item) => validate_item_with_limit(item, limit),
            Self::Delete(key) => key.validate(),
        }
    }
}

impl BatchWriteReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.validate_structure()?;
        for op in self.tables.iter().flat_map(|entry| &entry.ops) {
            op.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }

    /// Check table IDs and request bounds before schema-specific operation validation.
    pub fn validate_structure(&self) -> Result<()> {
        let mut total = 0usize;
        for entry in &self.tables {
            entry.table_id.validate()?;
            total = total
                .checked_add(entry.ops.len())
                .filter(|&n| n <= MAX_BATCH_WRITE_ITEMS)
                .ok_or(Error::InvalidArgument(
                    "batch write exceeds 25 total operations".into(),
                ))?;
        }
        if total == 0 {
            return Err(Error::InvalidArgument(
                "batch write must contain at least 1 operation".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteResp {
    pub unprocessed: Vec<BatchWriteTableOps>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TransactWriteAction {
    ConditionCheck {
        table_id: TableId,
        key: TableKey,
        condition: ConditionExpr,
    },
    Put {
        table_id: TableId,
        item: Item,
        condition: Option<ConditionExpr>,
    },
    Update {
        table_id: TableId,
        key: TableKey,
        update: UpdateExpr,
        condition: Option<ConditionExpr>,
    },
    Delete {
        table_id: TableId,
        key: TableKey,
        condition: Option<ConditionExpr>,
    },
}

impl TransactWriteAction {
    /// Returns the target [`TableId`] for any transactional write action variant.
    #[inline]
    pub const fn table_id(&self) -> TableId {
        match self {
            Self::ConditionCheck { table_id, .. }
            | Self::Put { table_id, .. }
            | Self::Update { table_id, .. }
            | Self::Delete { table_id, .. } => *table_id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        match self {
            Self::ConditionCheck {
                table_id,
                key,
                condition,
            } => {
                table_id.validate()?;
                key.validate()?;
                condition.validate_with_limit(max_item_bytes)
            }
            Self::Put {
                table_id,
                item,
                condition,
            } => {
                table_id.validate()?;
                validate_item_with_limit(item, max_item_bytes)?;
                if let Some(cond) = condition {
                    cond.validate_with_limit(max_item_bytes)?;
                }
                Ok(())
            }
            Self::Update {
                table_id,
                key,
                update,
                condition,
            } => {
                table_id.validate()?;
                key.validate()?;
                update.validate_with_limit(max_item_bytes)?;
                if let Some(cond) = condition {
                    cond.validate_with_limit(max_item_bytes)?;
                }
                Ok(())
            }
            Self::Delete {
                table_id,
                key,
                condition,
            } => {
                table_id.validate()?;
                key.validate()?;
                if let Some(cond) = condition {
                    cond.validate_with_limit(max_item_bytes)?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransactWriteReq {
    pub client_request_token: Option<String>,
    pub items: Vec<TransactWriteAction>,
}

impl TransactWriteReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        if let Some(token) = &self.client_request_token
            && (token.is_empty() || token.len() > MAX_REQ_TOKEN_BYTES)
        {
            return Err(Error::InvalidArgument(
                "client request token must be 1..=64 bytes".into(),
            ));
        }
        if self.items.is_empty() || self.items.len() > MAX_TRANSACT_WRITE_ITEMS {
            return Err(Error::InvalidArgument(
                "transact write must contain 1..=100 items".into(),
            ));
        }
        for action in &self.items {
            action.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactWriteResp {
    pub committed_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PrepareTransactReq {
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
    pub action: TransactWriteAction,
}

impl PrepareTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.tx_id.validate()?;
        self.partition_id.validate()?;
        self.action.validate_with_limit(max_item_bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareTransactResp {
    pub prepared: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitTransactReq {
    pub table_id: TableId,
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
}

impl CommitTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.tx_id.validate()?;
        self.partition_id.validate()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortTransactReq {
    pub table_id: TableId,
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
}

impl AbortTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.tx_id.validate()?;
        self.partition_id.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorQueryReq {
    pub table_id: TableId,
    pub index_name: String,
    pub partition_key: Option<AttributeValue>,
    pub vector: Vec<f32>,
    pub top_k: usize,
    pub nprobe: Option<usize>,
    pub oversample: Option<usize>,
    pub filter: Option<FilterExpr>,
    pub consistent_read: bool,
    pub include_vector: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
}

impl VectorQueryReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        if let Some(pk) = &self.partition_key {
            pk.validate()?;
        }
        if self.vector.is_empty() || self.vector.len() > MAX_VECTOR_DIMENSION as usize {
            return Err(Error::InvalidArgument(
                "query vector dimension must be within 1..=16384".into(),
            ));
        }
        if self.vector.iter().any(|x| !x.is_finite()) {
            return Err(Error::InvalidArgument(
                "query vector must contain only finite f32 values".into(),
            ));
        }
        if self.top_k == 0 || self.top_k > MAX_VECTOR_TOP_K {
            return Err(Error::InvalidArgument(
                "top_k must be within 1..=1024".into(),
            ));
        }
        if let Some(nprobe) = self.nprobe
            && (nprobe == 0 || nprobe > MAX_VECTOR_NPROBE)
        {
            return Err(Error::InvalidArgument(
                "nprobe must be within 1..=1024".into(),
            ));
        }
        if let Some(oversample) = self.oversample
            && (oversample == 0 || oversample > MAX_VECTOR_OVERSAMPLE)
        {
            return Err(Error::InvalidArgument(
                "oversample factor must be within 1..=64".into(),
            ));
        }
        if let Some(filter) = &self.filter {
            filter.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorSearchHit {
    pub key: TableKey,
    pub item: Option<Item>,
    pub score: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorQueryResp {
    pub hits: Vec<VectorSearchHit>,
    pub probed_lists: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactVectorsReq {
    pub table_id: TableId,
    pub index_name: String,
    pub partition_id: Option<PartitionId>,
}

impl CompactVectorsReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        if let Some(pid) = self.partition_id {
            pid.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactVectorsResp {
    pub compacted_vectors: u64,
    pub segment_bytes: u64,
}

pub use crate::ops::table_telemetry::TableMetricsSnapshot;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CdcEventKind {
    Insert,
    Modify,
    Remove,
}

/// Ordered change-data-capture stream event emitted on table item mutations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableStreamRecord {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub kind: CdcEventKind,
    pub key: TableKey,
    pub old_image: Option<Item>,
    pub new_image: Option<Item>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCdcReq {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub after_sequence: u64,
    pub limit: usize,
}

impl PollCdcReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.partition_id.validate()?;
        if self.limit == 0 || self.limit > MAX_CDC_POLL_LIMIT {
            return Err(Error::InvalidArgument(
                "poll_cdc limit must be within 1..=1024".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PollCdcResp {
    pub records: Vec<TableStreamRecord>,
    pub high_watermark: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stream_generations: Vec<crate::table::schema::StreamGeneration>,
}

/// Optional branch & point-in-time selector wrapping a table RPC request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableBranchContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::KeyScalar;

    #[test]
    fn transact_write_action_table_id_covers_all_variants() {
        let key = TableKey {
            pk: KeyScalar::String("pk".into()),
            sk: None,
        };
        let cond = ConditionExpr {
            expression: "attribute_exists(pk)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        let upd = UpdateExpr {
            expression: "SET a = :v".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        assert_eq!(
            TransactWriteAction::ConditionCheck {
                table_id: TableId(1),
                key: key.clone(),
                condition: cond,
            }
            .table_id(),
            TableId(1)
        );
        assert_eq!(
            TransactWriteAction::Put {
                table_id: TableId(2),
                item: Item::new(),
                condition: None,
            }
            .table_id(),
            TableId(2)
        );
        assert_eq!(
            TransactWriteAction::Update {
                table_id: TableId(3),
                key: key.clone(),
                update: upd,
                condition: None,
            }
            .table_id(),
            TableId(3)
        );
        assert_eq!(
            TransactWriteAction::Delete {
                table_id: TableId(4),
                key,
                condition: None,
            }
            .table_id(),
            TableId(4)
        );
    }
}
