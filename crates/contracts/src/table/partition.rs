//! Partition ID, range, and deterministic binary-search directory snapshot routing.

use super::schema::{MAX_BOUNDARY_BYTES, MAX_PARTITIONS_PER_TABLE, TableId};
pub use crate::shared_ids::ReplicaGroupId;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// Nonzero logical partition identifier within a table.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct PartitionId(pub u64);

impl PartitionId {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument(
                "partition ID must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for PartitionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Half-open partition key range `[start_key, end_key)` owned by one replication group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionRange {
    pub id: PartitionId,
    pub table_id: TableId,
    pub start_key: Vec<u8>,
    pub end_key: Option<Vec<u8>>,
    pub group_id: ReplicaGroupId,
    pub epoch: u64,
}

impl PartitionRange {
    pub fn validate(&self) -> Result<()> {
        self.id.validate()?;
        self.table_id.validate()?;
        self.group_id.validate()?;
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "partition epoch must be nonzero".into(),
            ));
        }
        if self.start_key.len() > MAX_BOUNDARY_BYTES {
            return Err(Error::InvalidArgument(
                "partition start_key exceeds 2048 bytes".into(),
            ));
        }
        if let Some(end) = &self.end_key {
            if end.len() > MAX_BOUNDARY_BYTES {
                return Err(Error::InvalidArgument(
                    "partition end_key exceeds 2048 bytes".into(),
                ));
            }
            if self.start_key.as_slice() >= end.as_slice() {
                return Err(Error::InvalidArgument(
                    "partition start_key must be strictly less than end_key".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn contains(&self, pk_bytes: &[u8]) -> bool {
        pk_bytes >= self.start_key.as_slice()
            && self
                .end_key
                .as_ref()
                .is_none_or(|end| pk_bytes < end.as_slice())
    }
}

/// Contiguous, epoch-fenced partition map for a single table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionDirectorySnapshot {
    pub table_id: TableId,
    pub epoch: u64,
    pub partitions: Vec<PartitionRange>,
}

impl PartitionDirectorySnapshot {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "partition directory epoch must be nonzero".into(),
            ));
        }
        if self.partitions.is_empty() || self.partitions.len() > MAX_PARTITIONS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "partition directory count must be within 1..=4096".into(),
            ));
        }
        let mut seen_ids = HashSet::with_capacity(self.partitions.len());
        for (idx, part) in self.partitions.iter().enumerate() {
            part.validate()?;
            if part.table_id != self.table_id {
                return Err(Error::InvalidArgument(
                    "partition range table_id mismatches directory table_id".into(),
                ));
            }
            if !seen_ids.insert(part.id) {
                return Err(Error::InvalidArgument(
                    "duplicate partition ID in directory snapshot".into(),
                ));
            }
            if idx == 0 && !part.start_key.is_empty() {
                return Err(Error::InvalidArgument(
                    "first partition range must start at empty key".into(),
                ));
            }
            if idx > 0 && self.partitions[idx - 1].end_key.as_deref() != Some(&part.start_key) {
                return Err(Error::InvalidArgument(
                    "partition ranges must be contiguous and non-overlapping".into(),
                ));
            }
        }
        if self
            .partitions
            .last()
            .is_some_and(|last| last.end_key.is_some())
        {
            return Err(Error::InvalidArgument(
                "final partition range must be unbounded (end_key = None)".into(),
            ));
        }
        Ok(())
    }

    /// Deterministically route an encoded partition key in `O(log P)` via binary search.
    pub fn locate(&self, pk_bytes: &[u8]) -> Result<&PartitionRange> {
        if self.partitions.is_empty() {
            return Err(Error::InvalidArgument(
                "partition directory is empty".into(),
            ));
        }
        let idx = self
            .partitions
            .partition_point(|part| part.start_key.as_slice() <= pk_bytes);
        if idx == 0 {
            return Err(Error::NotFound);
        }
        let candidate = &self.partitions[idx - 1];
        if candidate.contains(pk_bytes) {
            Ok(candidate)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Deterministically locates the single owning partition for `(index_name, gsi_pk_bytes)`
    /// in `O(1)` via [`gsi_partition_index`].
    pub fn locate_gsi(&self, index_name: &str, gsi_pk_bytes: &[u8]) -> Result<&PartitionRange> {
        let idx = gsi_partition_index(index_name, gsi_pk_bytes, self.partitions.len())?;
        Ok(&self.partitions[idx])
    }
}

/// Deterministically hashes `(index_name, gsi_pk_bytes)` onto one partition index in
/// `0..partition_count` via domain-separated BLAKE3 + Jump Consistent Hash.
///
/// Shared SSOT used by both `RoutedGsiRecordSink` (write projection) and
/// `PooledTableClient` / `gw-table` (`O(1)` single-partition GSI `QueryReq` routing).
pub fn gsi_partition_index(
    index_name: &str,
    gsi_pk_bytes: &[u8],
    partition_count: usize,
) -> Result<usize> {
    if partition_count == 0 {
        return Err(Error::InvalidArgument(
            "partition directory is empty".into(),
        ));
    }
    if partition_count == 1 {
        return Ok(0);
    }
    const DOMAIN: &[u8] = b"gamja/table/gsi/partition/v1";
    let name_bytes = index_name.as_bytes();
    let mut input = Vec::with_capacity(DOMAIN.len() + 4 + name_bytes.len() + gsi_pk_bytes.len());
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
    input.extend_from_slice(name_bytes);
    input.extend_from_slice(gsi_pk_bytes);
    let hash = model::ChunkId::from_bytes(&input).0;
    let key = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    Ok(jump_consistent_hash(key, partition_count))
}

fn jump_consistent_hash(mut key: u64, num_buckets: usize) -> usize {
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < num_buckets as i64 {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        j = (((b + 1) as f64) * (((1i64 << 31) as f64) / (((key >> 33) + 1) as f64))) as i64;
    }
    b as usize
}

/// Stable wire and durable fence tags. Target ownership starts with import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SplitSealRole {
    Local = 0,
    SourceAcquire = 1,
    SourceAbort = 2,
    SourceRelease = 3,
    TargetComplete = 4,
}

impl TryFrom<u8> for SplitSealRole {
    type Error = Error;

    fn try_from(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Local),
            1 => Ok(Self::SourceAcquire),
            2 => Ok(Self::SourceAbort),
            3 => Ok(Self::SourceRelease),
            4 => Ok(Self::TargetComplete),
            _ => Err(Error::corruption("invalid split seal role")),
        }
    }
}

/// Request to seal/fence a table partition range with optional conditional owner-token CAS
/// and monotonic split operation identity guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitSealReq {
    pub role: SplitSealRole,
    pub table_id: TableId,
    pub start_pk: Vec<u8>,
    pub end_pk: Option<Vec<u8>>,
    /// When `Some(expected)`, the seal succeeds only if the current persisted `owner_token`
    /// equals `expected` (or the fence is already identically in the target state for `op_id`).
    pub expected_owner_token: Option<u64>,
    /// Owner token to persist on the fence (`0` = steady-state unowned, `> 0` = active split op).
    pub owner_token: u64,
    /// Monotonic split operation identity (`0` = local/test-only unguarded seal, `> 0` = RPC/controller op).
    pub op_id: u64,
}

impl SplitSealReq {
    /// Unconditional seal into steady-state (`owner_token = 0`, `op_id = 0`) for direct unit tests.
    pub fn unconditional(table_id: TableId, start_pk: Vec<u8>, end_pk: Option<Vec<u8>>) -> Self {
        Self {
            role: SplitSealRole::Local,
            table_id,
            start_pk,
            end_pk,
            expected_owner_token: None,
            owner_token: 0,
            op_id: 0,
        }
    }

    fn retire(
        role: SplitSealRole,
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        expected: u64,
        op_id: u64,
    ) -> Self {
        Self {
            role,
            table_id,
            start_pk,
            end_pk,
            expected_owner_token: Some(expected),
            owner_token: 0,
            op_id,
        }
    }

    /// Guarded steady-state target seal bound to split operation `op_id` (`owner_token = 0`),
    /// requiring the target to currently be owned by `op_id` (or already retired by `op_id`).
    pub fn target_seal(
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        op_id: u64,
    ) -> Self {
        Self::retire(
            SplitSealRole::TargetComplete,
            table_id,
            start_pk,
            end_pk,
            op_id,
            op_id,
        )
    }

    /// Restore the original source range after the controller commits abort.
    pub fn source_abort(
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        owner_token: u64,
        op_id: u64,
    ) -> Self {
        Self::retire(
            SplitSealRole::SourceAbort,
            table_id,
            start_pk,
            end_pk,
            owner_token,
            op_id,
        )
    }

    /// Retire the source without changing the retained range after purge.
    pub fn source_release(
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        owner_token: u64,
        op_id: u64,
    ) -> Self {
        Self::retire(
            SplitSealRole::SourceRelease,
            table_id,
            start_pk,
            end_pk,
            owner_token,
            op_id,
        )
    }

    /// Conditional fence/transition requiring `expected_owner_token` to match the current owner.
    pub fn conditional(
        table_id: TableId,
        start_pk: Vec<u8>,
        end_pk: Option<Vec<u8>>,
        expected_owner_token: u64,
        owner_token: u64,
    ) -> Self {
        Self {
            role: SplitSealRole::Local,
            table_id,
            start_pk,
            end_pk,
            expected_owner_token: Some(expected_owner_token),
            owner_token,
            op_id: 0,
        }
    }

    /// Bind a conditional source acquisition to its controller operation.
    #[must_use]
    pub fn with_op_id(mut self, op_id: u64) -> Self {
        self.role = SplitSealRole::SourceAcquire;
        self.op_id = op_id;
        self
    }
}

/// Request to purge one bounded write-budget batch of out-of-range rows after a partition split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPurgeReq {
    pub table_id: TableId,
    pub keep_start_pk: Vec<u8>,
    pub keep_end_pk: Option<Vec<u8>>,
    /// Exclusive row-key cursor from the previous [`SplitPurgePage::next_cursor`].
    pub after_row_key: Option<Vec<u8>>,
    /// Monotonic split operation identity (`0` = unguarded direct test purge, `> 0` = controller op).
    pub op_id: u64,
}

/// Result of one bounded write-budget batch of split range purge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPurgePage {
    pub purged: u64,
    pub next_cursor: Option<Vec<u8>>,
    pub complete: bool,
}
