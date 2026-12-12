//! Canonical pure-KV durability port ([`KvDurabilityPort`]) and `TKV1` binary batch codec SSOT
//! shared across all 7 pure-KV engines (`Table`, `Branch`, `Auto-RAG`, `RDB`, `SQS`, `Projection`, `Catalog`).
#![forbid(unsafe_code)]

use model::{
    Error, Result,
    binary::{BinaryReader, Magic, checked_u32_len},
};

/// 4-byte binary framing magic for Tier 1 Approval Journal `TKV1` pure-KV batches.
pub const TKV1_MAGIC: &[u8; 4] = &Magic::TableKvMutation.as_4();
/// Wire operation tag for `TKV1` KV put.
pub const TKV1_OP_PUT: u8 = 1;
/// Wire operation tag for `TKV1` KV delete.
pub const TKV1_OP_DELETE: u8 = 2;
/// Wire operation tag for `TKV1` precondition asserting a key does not exist.
pub const TKV1_OP_ASSERT_ABSENT: u8 = 3;
/// Wire operation tag for `TKV1` precondition asserting a key equals expected bytes.
pub const TKV1_OP_ASSERT_EQ: u8 = 4;
const TKV1_HEADER_BYTES: usize = TKV1_MAGIC.len() + size_of::<u32>();
const TKV1_OP_PREFIX_BYTES: usize = size_of::<u8>() + size_of::<u32>();
const TKV1_PUT_PREFIX_BYTES: usize = TKV1_OP_PREFIX_BYTES + size_of::<u32>();
const TKV1_MAX_OPS: usize = 65_536;

/// Reserved `volume::Store` keyspace prefix for all table engine records.
pub const TABLE_KEY_PREFIX: &[u8] = b"\x82tbl/";
/// Reserved `volume::Store` keyspace prefix for per-branch overlays.
pub const BRANCH_OVERLAY_PREFIX: &[u8] = b"\x82br/";
/// Reserved `volume::Store` keyspace prefix for branch catalog/pin/history metadata.
pub const BRANCH_META_PREFIX: &[u8] = b"\x82branch";
/// Reserved `volume::Store` keyspace prefix for Auto-RAG metadata/index/DLQ records.
pub const AUTO_RAG_KEY_PREFIX: &[u8] = b"\x82rag";
/// Reserved `volume::Store` keyspace prefixes for RDB SQL rows, indexes, sequences, outbox, and vector indexes.
pub const RDB_KEY_PREFIX: &[u8] = b"\x82rdb/";
pub const RDB_DATA_PREFIX: &[u8] = b"\x83rdb/";
pub const RDB_INTERNAL_PREFIX: &[u8] = b"\x83rdb_";
/// Reserved `volume::Store` keyspace prefixes for SQS queue cells and deduplication records.
pub const SQS_KEY_PREFIX: &[u8] = b"\x82sqs/";
pub const SQS_CELL_PREFIX: &[u8] = b"SQS1\0";
/// Reserved `volume::Store` keyspace prefix for projection catalog records.
pub const PROJ_PREFIX: &[u8] = b"\x82proj/";
/// Reserved `volume::Store` keyspace prefix for projection virtual inode metadata.
pub const PROJ_INODE_PREFIX: &[u8] = b"\x82proj_inode/";
/// Reserved `volume::Store` keyspace prefixes for container catalog KV records.
pub const CAT_KEY_PREFIX: &[u8] = b"\x82cat/";
pub const CATALOG_PROTOCOL_KV_PREFIX: &[u8] = b"\x81pool/protocol/v1/\x0acontainers\0";

/// Reserved `volume::Store` keyspace prefix for replicated immutable WORM lock metadata.
pub const WORM_KEY_PREFIX: &[u8] = b"\x82worm_";
/// Reserved `volume::Store` keyspace prefix for durable commit-time S3 object-event outbox entries.
pub const S3_EVENT_KEY_PREFIX: &[u8] = b"\x82s3evt/";
/// Reserved `volume::Store` keyspace prefix for per-subscriber S3 object-event outbox cursors.
pub const S3_EVENT_CURSOR_PREFIX: &[u8] = b"\x82s3evt_cursor/";
/// Reserved `volume::Store` keyspace prefix for block volume metadata and sectors.
pub const BLOCK_KEY_PREFIX: &[u8] = b"\x82pool/block/v1/";
/// Exact byte length of a replicated block sector key (`PREFIX + shard(4) + volume(16) + sector(8)`).
/// Restricting `TKV1` block writes to exact sector keys prevents forging 35-byte volume control/attachment state.
pub const BLOCK_SECTOR_KEY_BYTES: usize = BLOCK_KEY_PREFIX.len() + 4 + 16 + 8;
/// Reserved `volume::Store` keyspace prefix for replicated Tier 2 pending shard deletions.
pub const PENDING_SHARD_DELETE_KEY_PREFIX: &[u8] = b"\x80repl/pending-shard-delete/v1/";
/// Exact byte length of a replicated pending shard delete key (`PREFIX + slab_id(8) + shard_index(1) + replica(16)`).
pub const PENDING_SHARD_DELETE_KEY_BYTES: usize =
    PENDING_SHARD_DELETE_KEY_PREFIX.len() + 8 + 1 + 16;
/// Reserved `volume::Store` key for the replicated durable count of pending Tier 2 shard deletions.
pub const PENDING_SHARD_DELETE_COUNT_KEY: &[u8] = b"\x80repl/pending-shard-delete-count/v1";

/// Returns `true` when `key` belongs to one of the authoritative pure-KV engine namespaces
/// replicated through `TKV1` Tier-1 `ApprovalJournal` batches.
pub fn is_authoritative_kv_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(BRANCH_OVERLAY_PREFIX)
        || key.starts_with(BRANCH_META_PREFIX)
        || key.starts_with(AUTO_RAG_KEY_PREFIX)
        || key.starts_with(RDB_KEY_PREFIX)
        || key.starts_with(RDB_DATA_PREFIX)
        || key.starts_with(RDB_INTERNAL_PREFIX)
        || key.starts_with(SQS_KEY_PREFIX)
        || key.starts_with(SQS_CELL_PREFIX)
        || key.starts_with(PROJ_PREFIX)
        || key.starts_with(PROJ_INODE_PREFIX)
        || key.starts_with(CAT_KEY_PREFIX)
        || key.starts_with(CATALOG_PROTOCOL_KV_PREFIX)
        || crate::ops::is_replicated_ops_key(key)
        || key.starts_with(WORM_KEY_PREFIX)
        || key.starts_with(S3_EVENT_KEY_PREFIX)
        || key.starts_with(S3_EVENT_CURSOR_PREFIX)
        || (key.starts_with(BLOCK_KEY_PREFIX) && key.len() == BLOCK_SECTOR_KEY_BYTES)
        || (key.starts_with(PENDING_SHARD_DELETE_KEY_PREFIX)
            && key.len() == PENDING_SHARD_DELETE_KEY_BYTES)
        || key == PENDING_SHARD_DELETE_COUNT_KEY
}

/// Outcome of committing a conditional `TKV1` batch through [`KvDurabilityPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvCommitStatus {
    /// Standalone/no-op durability port declined replication; caller commits directly to `Store`.
    Unbridged,
    /// Batch was durably ordered/replicated and all preconditions held; mutations were applied.
    Committed,
    /// Batch was ordered and projected, but a `TKV1` precondition failed; zero mutations applied.
    ConditionFailed,
}

/// Canonical pure-KV durability, fencing, and Tier-1 quorum replication port across
/// `Table`, `Branch`, `Auto-RAG`, `RDB`, `SQS`, `Projection`, and `Catalog`.
pub trait KvDurabilityPort: Send + Sync {
    /// Maximum encoded batch size when the port enforces a TKV1 transfer cap.
    fn tkv1_transfer_limit(&self) -> Option<usize> {
        None
    }

    /// Enforce linearizability (e.g., quorum `ReadFence`) before serving a consistent read.
    fn read_fence(&self, scope_id: u64, key_hint: Option<&[u8]>) -> Result<()> {
        let _ = (scope_id, key_hint);
        Ok(())
    }

    /// Gate a mutation before acquiring local write locks or staging a KV batch.
    fn before_write(&self, scope_id: u64) -> Result<()> {
        let _ = scope_id;
        Ok(())
    }

    /// Commit a `TKV1` binary KV batch through writer fencing and Tier-1 quorum replication.
    ///
    /// Returns `Ok(true)` when the port replicated and projected the batch onto the shard `Store`,
    /// or `Ok(false)` when running unbridged/standalone so the caller commits directly to `Store`.
    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let _ = (scope_id, encoded_ops);
        Ok(false)
    }

    /// Commit a conditional `TKV1` batch (containing `AssertAbsent` / `AssertEq` preconditions)
    /// through writer fencing and Tier-1 quorum replication, evaluating preconditions at commit
    /// order so predicate mismatches are distinct from leadership/fencing errors.
    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<KvCommitStatus> {
        let _ = (scope_id, encoded_ops);
        Ok(KvCommitStatus::Unbridged)
    }

    /// Invoked after a KV batch commits at storage `generation`.
    fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
        let _ = (scope_id, generation);
        Ok(())
    }

    /// Encode and commit a pure-KV batch through writer fencing (`before_write`) and Tier-1
    /// quorum replication, failing closed if the backing durability port declines the commit.
    fn commit_replicated_batch(
        &self,
        scope_id: u64,
        ops: &[KvBatchOp<'_>],
        capacity_hint: usize,
    ) -> Result<()> {
        self.before_write(scope_id)?;
        let encoded = encode_tkv1_ops(ops.iter().copied(), capacity_hint)?;
        if !self.commit_kv_ops(scope_id, &encoded)? {
            return Err(Error::Conflict(
                "replicated KV durability port declined batch commit".into(),
            ));
        }
        Ok(())
    }
}

/// Standalone local [`KvDurabilityPort`] for unit tests without a Tier-1 approval runtime.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopKvDurabilityPort;

impl KvDurabilityPort for NoopKvDurabilityPort {}

/// Borrowed `TKV1` mutation or precondition operation decoded from or encoded into a `TKV1` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvBatchOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
    AssertAbsent(&'a [u8]),
    AssertEq(&'a [u8], &'a [u8]),
}

/// Owned `TKV1` mutation or precondition operation for standalone codec round-trip proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedKvBatchOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    AssertAbsent(Vec<u8>),
    AssertEq(Vec<u8>, Vec<u8>),
}

impl OwnedKvBatchOp {
    pub fn as_borrowed(&self) -> KvBatchOp<'_> {
        match self {
            Self::Put(k, v) => KvBatchOp::Put(k, v),
            Self::Delete(k) => KvBatchOp::Delete(k),
            Self::AssertAbsent(k) => KvBatchOp::AssertAbsent(k),
            Self::AssertEq(k, v) => KvBatchOp::AssertEq(k, v),
        }
    }
}

/// Storage-agnostic bounds enforced when decoding and validating a `TKV1` batch frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tkv1Limits {
    pub max_transfer_bytes: usize,
    pub max_ops: usize,
    pub max_write_bytes: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
}

impl Default for Tkv1Limits {
    fn default() -> Self {
        Self {
            max_transfer_bytes: 16 * 1024 * 1024,
            max_ops: TKV1_MAX_OPS,
            max_write_bytes: 16 * 1024 * 1024,
            max_key_bytes: 8192,
            max_value_bytes: 65_536,
        }
    }
}

/// Encoded size of an all-put batch given its operation count and total key and value bytes.
pub fn tkv1_put_batch_bytes(operations: usize, logical_bytes: usize) -> usize {
    TKV1_HEADER_BYTES
        .saturating_add(operations.saturating_mul(TKV1_PUT_PREFIX_BYTES))
        .saturating_add(logical_bytes)
}

/// Apply the TKV1 frame transfer limit to actual or preflighted encoded bytes.
pub fn check_tkv1_transfer(bytes: usize, limit: usize) -> Result<()> {
    if bytes > limit {
        return Err(Error::InvalidArgument(
            "TKV1 batch exceeds store transfer limit".into(),
        ));
    }
    Ok(())
}

/// Encode `ops` into the canonical `TKV1` binary batch format.
pub fn encode_tkv1_ops<'a, I>(ops: I, capacity_hint: usize) -> Result<Vec<u8>>
where
    I: IntoIterator<Item = KvBatchOp<'a>>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = ops.into_iter();
    let count = u32::try_from(iter.len())
        .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(capacity_hint.max(TKV1_HEADER_BYTES));
    out.extend_from_slice(TKV1_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for op in iter {
        match op {
            KvBatchOp::Put(key, value) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                let vlen = checked_u32_len(value.len(), "TKV1 value")?;
                out.push(TKV1_OP_PUT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(value);
            }
            KvBatchOp::Delete(key) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                out.push(TKV1_OP_DELETE);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
            }
            KvBatchOp::AssertAbsent(key) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                out.push(TKV1_OP_ASSERT_ABSENT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
            }
            KvBatchOp::AssertEq(key, value) => {
                let klen = checked_u32_len(key.len(), "TKV1 key")?;
                let vlen = checked_u32_len(value.len(), "TKV1 value")?;
                out.push(TKV1_OP_ASSERT_EQ);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(value);
            }
        }
    }
    Ok(out)
}

/// Encode owned operations via [`encode_tkv1_ops`].
pub fn encode_tkv1_owned(ops: &[OwnedKvBatchOp]) -> Result<Vec<u8>> {
    encode_tkv1_ops(ops.iter().map(OwnedKvBatchOp::as_borrowed), 64)
}

/// A `TKV1` decoder with a bounded operation count available before visiting the body.
pub struct Tkv1Decoder<'a> {
    reader: BinaryReader<'a>,
    count: usize,
    limits: Tkv1Limits,
}

impl<'a> Tkv1Decoder<'a> {
    pub fn new(bytes: &'a [u8], limits: Tkv1Limits) -> Result<Self> {
        check_tkv1_transfer(bytes.len(), limits.max_transfer_bytes)?;
        let mut reader = BinaryReader::new(bytes, "TKV1 batch");
        reader.expect_magic(TKV1_MAGIC)?;
        let count = reader.read_u32_be()? as usize;
        if count > limits.max_ops.min(TKV1_MAX_OPS) {
            return Err(Error::InvalidArgument(
                "TKV1 batch operation count exceeds store write limit".into(),
            ));
        }
        if count > reader.len() / TKV1_OP_PREFIX_BYTES {
            return Err(Error::Corruption(
                "TKV1 operation count exceeds available frame bytes".into(),
            ));
        }
        Ok(Self {
            reader,
            count,
            limits,
        })
    }

    /// The bounded declared count. Use it to size scratch space before visiting operations.
    pub fn operation_count(&self) -> usize {
        self.count
    }

    /// Validate the entire batch while visiting each operation without allocating.
    /// Visitors may stage descriptors, but must wait for success before applying mutations.
    pub fn visit(
        self,
        is_allowed_kv_key: impl Fn(&[u8]) -> bool,
        mut on_op: impl FnMut(KvBatchOp<'a>),
    ) -> Result<()> {
        let Self {
            mut reader,
            count,
            limits,
        } = self;
        let mut write_bytes = 0usize;
        for _ in 0..count {
            let tag = reader.read_u8()?;
            let klen = reader.read_u32_be()? as usize;
            if klen > limits.max_key_bytes {
                return Err(Error::InvalidArgument(
                    "TKV1 key exceeds max key bytes".into(),
                ));
            }
            let key = reader.read_slice(klen)?;
            if !is_allowed_kv_key(key) {
                return Err(Error::InvalidArgument(
                    "TKV1 key outside authoritative pure-KV engine namespaces".into(),
                ));
            }
            write_bytes = write_bytes.saturating_add(key.len());

            let op = match tag {
                TKV1_OP_PUT | TKV1_OP_ASSERT_EQ => {
                    let vlen = reader.read_u32_be()? as usize;
                    if vlen > limits.max_value_bytes {
                        return Err(Error::InvalidArgument(
                            "TKV1 value exceeds max value bytes".into(),
                        ));
                    }
                    let val = reader.read_slice(vlen)?;
                    write_bytes = write_bytes.saturating_add(vlen);
                    if tag == TKV1_OP_PUT {
                        KvBatchOp::Put(key, val)
                    } else {
                        KvBatchOp::AssertEq(key, val)
                    }
                }
                TKV1_OP_DELETE => KvBatchOp::Delete(key),
                TKV1_OP_ASSERT_ABSENT => KvBatchOp::AssertAbsent(key),
                _ => return Err(Error::Corruption("unknown TKV1 operation tag".into())),
            };
            on_op(op);
        }

        reader.finish()?;
        if write_bytes > limits.max_write_bytes {
            return Err(Error::InvalidArgument(
                "TKV1 batch write cost exceeds store write limit".into(),
            ));
        }
        Ok(())
    }
}

/// Decode a `TKV1` batch into caller-owned operation values.
pub fn decode_tkv1_with<'a, T>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
    mut on_op: impl FnMut(KvBatchOp<'a>) -> T,
) -> Result<Vec<T>> {
    let decoder = Tkv1Decoder::new(bytes, *limits)?;
    let mut ops = Vec::with_capacity(decoder.operation_count());
    decoder.visit(is_allowed_kv_key, |op| ops.push(on_op(op)))?;
    Ok(ops)
}

/// Decode and validate a `TKV1` binary batch frame against `limits` and key-namespace rules.
pub fn decode_tkv1_ops<'a>(
    bytes: &'a [u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<KvBatchOp<'a>>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |op| op)
}

/// Decode owned operations via [`decode_tkv1_ops`].
pub fn decode_tkv1_owned(
    bytes: &[u8],
    limits: &Tkv1Limits,
    is_allowed_kv_key: impl Fn(&[u8]) -> bool,
) -> Result<Vec<OwnedKvBatchOp>> {
    decode_tkv1_with(bytes, limits, is_allowed_kv_key, |op| match op {
        KvBatchOp::Put(key, val) => OwnedKvBatchOp::Put(key.to_vec(), val.to_vec()),
        KvBatchOp::Delete(key) => OwnedKvBatchOp::Delete(key.to_vec()),
        KvBatchOp::AssertAbsent(key) => OwnedKvBatchOp::AssertAbsent(key.to_vec()),
        KvBatchOp::AssertEq(key, val) => OwnedKvBatchOp::AssertEq(key.to_vec(), val.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{assert_rejects_legacy_json, assert_unchecksummed_codec_contract};

    #[test]
    fn ops_namespace_preserves_persisted_prefixes_and_separates_durability() -> Result<()> {
        use crate::ops::{
            ILM_COLD_MARKER_PREFIX, OPS_KEY_PREFIX, QUOTA_DATASET_BYTES_PREFIX, ROLLUP_1H_PREFIX,
            ROLLUP_1M_PREFIX, ROLLUP_5M_PREFIX, SNAP_SCHED_STATE_PREFIX,
        };

        // Pin the on-disk bytes independently of the producer constants.
        assert_eq!(OPS_KEY_PREFIX, b"\x82ops/");
        for (prefix, persisted) in [
            (ROLLUP_1M_PREFIX, b"\x82ops/1m/".as_slice()),
            (ROLLUP_5M_PREFIX, b"\x82ops/5m/".as_slice()),
            (ROLLUP_1H_PREFIX, b"\x82ops/1h/".as_slice()),
            (SNAP_SCHED_STATE_PREFIX, b"\x82ops/snap_sched/".as_slice()),
            (ILM_COLD_MARKER_PREFIX, b"\x82ops/ilm/cold/".as_slice()),
            (
                QUOTA_DATASET_BYTES_PREFIX,
                b"\x82ops/quota/ds_bytes/".as_slice(),
            ),
        ] {
            assert_eq!(prefix, persisted);
            assert!(prefix.starts_with(OPS_KEY_PREFIX));
        }

        let dataset = 42u64.to_be_bytes();
        let authoritative = [
            [SNAP_SCHED_STATE_PREFIX, b"schedule-a"].concat(),
            [ILM_COLD_MARKER_PREFIX, &dataset, b"/object"].concat(),
            [QUOTA_DATASET_BYTES_PREFIX, &dataset].concat(),
        ];
        let ops: Vec<_> = authoritative
            .iter()
            .map(|key| KvBatchOp::Put(key, b"value"))
            .collect();
        for key in &authoritative {
            assert!(is_authoritative_kv_key(key));
        }
        let limits = Tkv1Limits::default();
        let encoded = encode_tkv1_ops(ops.iter().copied(), 0)?;
        assert_eq!(
            decode_tkv1_ops(&encoded, &limits, is_authoritative_kv_key)?,
            ops
        );

        let timestamp = 3_600_000u64.to_be_bytes();
        let non_authoritative = [
            [ROLLUP_1M_PREFIX, &timestamp, b"/metric"].concat(),
            [ROLLUP_5M_PREFIX, &timestamp, b"/metric"].concat(),
            [ROLLUP_1H_PREFIX, &timestamp, b"/metric"].concat(),
            b"\x82ops/ring_replay_seq".to_vec(),
            b"\x82ops/rollup_retirement_v2".to_vec(),
            OPS_KEY_PREFIX.to_vec(),
            b"\x82ops/unknown/key".to_vec(),
            b"\x82ops/snap_sched".to_vec(),
            b"\x82ops/snap_sched_extra/key".to_vec(),
            b"\x82ops/ilm/coldish/key".to_vec(),
            b"\x82ops/quota/ds_bytes_extra/key".to_vec(),
            b"\x82ops-other/snap_sched/key".to_vec(),
        ];
        for key in &non_authoritative {
            assert!(
                !is_authoritative_kv_key(key),
                "admitted non-authoritative key {key:?}"
            );
            // A local telemetry key must reject the entire batch even after a valid
            // replicated operation; it must not be accepted by any TKV1 operation tag.
            for op in [
                KvBatchOp::Put(key, b"value"),
                KvBatchOp::Delete(key),
                KvBatchOp::AssertAbsent(key),
                KvBatchOp::AssertEq(key, b"value"),
            ] {
                let encoded = encode_tkv1_ops([ops[0], op], 0)?;
                assert!(matches!(
                    decode_tkv1_ops(&encoded, &limits, is_authoritative_kv_key),
                    Err(Error::InvalidArgument(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn tkv1_put_batch_size_matches_encoder() -> Result<()> {
        let puts = [
            KvBatchOp::Put(b"\x82br/test\0a", b"live"),
            KvBatchOp::Put(b"\x82br/test\0bc", b"\0"),
        ];
        for ops in [&puts[..0], &puts[..1], &puts[..]] {
            let logical_bytes = ops
                .iter()
                .map(|op| match op {
                    KvBatchOp::Put(key, value) => key.len() + value.len(),
                    _ => unreachable!(),
                })
                .sum();
            let encoded = encode_tkv1_ops(ops.iter().copied(), 0)?;
            assert_eq!(
                tkv1_put_batch_bytes(ops.len(), logical_bytes),
                encoded.len()
            );
        }
        Ok(())
    }

    #[test]
    fn tkv1_codec_satisfies_binary_contract_and_covers_all_seven_engines() {
        let sample = vec![
            OwnedKvBatchOp::Put(b"\x82tbl/1/item/a".to_vec(), b"tbl-val".to_vec()),
            OwnedKvBatchOp::Put(b"\x82br/dev\0k".to_vec(), b"br-val".to_vec()),
            OwnedKvBatchOp::Put(b"\x82rag_policy/p1".to_vec(), b"rag-val".to_vec()),
            OwnedKvBatchOp::Put(b"\x82rdb/r/1".to_vec(), b"rdb-val".to_vec()),
            OwnedKvBatchOp::Put(b"\x83rdb/r/2".to_vec(), b"rdb-data".to_vec()),
            OwnedKvBatchOp::Put(b"\x83rdb_ob/1".to_vec(), b"rdb-ob".to_vec()),
            OwnedKvBatchOp::Put(b"\x82sqs/q1".to_vec(), b"sqs-val".to_vec()),
            OwnedKvBatchOp::AssertAbsent(b"SQS1\0m\0abcdefgh".to_vec()),
            OwnedKvBatchOp::AssertEq(b"SQS1\0d\0abcdefgh".to_vec(), b"prev-dedup".to_vec()),
            OwnedKvBatchOp::Put(b"SQS1\0m\0abcdefgh".to_vec(), b"sqs-cell".to_vec()),
            OwnedKvBatchOp::Put(b"\x82proj/p1".to_vec(), b"proj-val".to_vec()),
            OwnedKvBatchOp::Put(b"\x82proj_inode/p1\0i1".to_vec(), b"inode".to_vec()),
            OwnedKvBatchOp::Put(b"\x82cat/c1".to_vec(), b"cat-val".to_vec()),
            OwnedKvBatchOp::Delete(b"\x81pool/protocol/v1/\x0acontainers\0old".to_vec()),
            OwnedKvBatchOp::Put(b"\x82ops/snap_sched/s1".to_vec(), b"sched".to_vec()),
            OwnedKvBatchOp::Put(b"\x82ops/ilm/cold/1/k".to_vec(), b"cold".to_vec()),
            OwnedKvBatchOp::Put(b"\x82ops/quota/ds_bytes/1".to_vec(), b"1024".to_vec()),
            OwnedKvBatchOp::Put(b"\x82worm_lock/w1".to_vec(), b"worm".to_vec()),
            OwnedKvBatchOp::Put(
                [
                    PENDING_SHARD_DELETE_KEY_PREFIX,
                    &1u64.to_be_bytes(),
                    &[2u8],
                    &[3u8; 16],
                ]
                .concat(),
                b"pending-delete".to_vec(),
            ),
            OwnedKvBatchOp::Put(
                PENDING_SHARD_DELETE_COUNT_KEY.to_vec(),
                1u64.to_le_bytes().to_vec(),
            ),
        ];

        assert_unchecksummed_codec_contract(
            &sample,
            Magic::TableKvMutation,
            |ops| encode_tkv1_owned(ops),
            |bytes| decode_tkv1_owned(bytes, &Tkv1Limits::default(), is_authoritative_kv_key),
        );
        assert_rejects_legacy_json(|bytes| {
            decode_tkv1_owned(bytes, &Tkv1Limits::default(), is_authoritative_kv_key)
        });

        // Unauthorized namespaces and malformed-length pending-delete keys must fail closed.
        for bad_key in [
            b"\x80pool/secret".as_slice(),
            b"\x80repl/meta/v1".as_slice(),
            b"\x80repl/pending-shard-delete/v1/short".as_slice(),
            b"\x80repl/pending-shard-delete-count/v1/extra".as_slice(),
        ] {
            let bad = encode_tkv1_owned(&[OwnedKvBatchOp::Put(bad_key.to_vec(), b"bad".to_vec())])
                .unwrap();
            assert!(matches!(
                decode_tkv1_owned(&bad, &Tkv1Limits::default(), is_authoritative_kv_key),
                Err(Error::InvalidArgument(_))
            ));
        }
    }
}
