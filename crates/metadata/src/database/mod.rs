use crate::format::*;
use kv::Database;
use model::{DatasetId, Error, Result, cache::ShardedCache};
use std::{
    ops::Bound,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

const OP_BATCH_SHARDS: usize = 16;
const OP_BATCH_CAPACITY: usize = 1024;
pub(crate) const COUNTER_CAS_RETRIES: usize = 16;

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpBatch {
    pub next: u128,
    pub end: u128,
}

pub struct MetadataStore {
    pub(crate) database: Database,
    pub(crate) allocator: Option<Arc<dyn contracts::OperationAllocator>>,
    pub(crate) outbox_len: Arc<AtomicU64>,
    pub(crate) op_batches: Arc<ShardedCache<u64, OpBatch>>,
    pub(crate) track_dataset_bytes: bool,
    pub(crate) s3_events: Arc<crate::s3_events::S3EventOutboxState>,
}

fn collect_prefix_keys(
    table: &kv::Table<'_, '_, &[u8], &[u8]>,
    prefix: &[u8; 8],
    limit: usize,
) -> Result<Vec<Vec<u8>>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    for row in table.range::<&[u8]>((Bound::Included(prefix.as_slice()), Bound::Unbounded))? {
        let (k, _) = row?;
        if !k.value().starts_with(prefix) {
            break;
        }
        keys.push(k.value().to_vec());
        if keys.len() >= limit {
            break;
        }
    }
    Ok(keys)
}

fn remove_prefix_keys(
    table: &mut kv::Table<'_, '_, &[u8], &[u8]>,
    prefix: &[u8; 8],
    limit: usize,
) -> Result<usize> {
    let keys = collect_prefix_keys(table, prefix, limit)?;
    let mut removed = 0usize;
    for k in &keys {
        if table.remove(k.as_slice())?.is_some() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn count_prefix_keys(table: &kv::ReadOnlyTable<&[u8], &[u8]>, prefix: &[u8; 8]) -> Result<usize> {
    let mut count = 0usize;
    for row in table.range::<&[u8]>((Bound::Included(prefix.as_slice()), Bound::Unbounded))? {
        let (k, _) = row?;
        if !k.value().starts_with(prefix) {
            break;
        }
        count += 1;
    }
    Ok(count)
}

impl MetadataStore {
    pub fn initialize(database: Database) -> Result<Self> {
        let transaction = database.begin_write()?;
        {
            let mut system = transaction.open_table(SYSTEM)?;
            system.insert("schema_version", SCHEMA_VERSION)?;
            system.insert("decision_outbox_version", 1)?;
            system.insert("object_publication_version", 1)?;
        }
        transaction.open_table(OP_COUNTERS)?;
        transaction.open_table(OPERATIONS)?;
        transaction.open_table(OBJECTS)?;
        transaction.open_table(crate::outbox::OUTBOX)?;
        transaction.open_table(crate::namespace::publication::PUBLICATIONS)?;
        transaction.commit()?;
        let s3_events = Arc::new(crate::s3_events::S3EventOutboxState::recover_from_store(
            &database.raw_store(),
        )?);
        Ok(Self {
            database,
            allocator: None,
            outbox_len: Arc::new(AtomicU64::new(0)),
            op_batches: Arc::new(ShardedCache::with_shards(
                OP_BATCH_CAPACITY,
                OP_BATCH_SHARDS,
            )),
            track_dataset_bytes: false,
            s3_events,
        })
    }

    pub fn open_database(database: Database) -> Result<Self> {
        let s3_events = Arc::new(crate::s3_events::S3EventOutboxState::recover_from_store(
            &database.raw_store(),
        )?);
        let store = Self {
            database,
            allocator: None,
            outbox_len: Arc::new(AtomicU64::new(0)),
            op_batches: Arc::new(ShardedCache::with_shards(
                OP_BATCH_CAPACITY,
                OP_BATCH_SHARDS,
            )),
            track_dataset_bytes: false,
            s3_events,
        };
        if store.schema_version()? != SCHEMA_VERSION {
            return Err(Error::corruption("unsupported metadata schema"));
        }
        let outbox_rows = {
            let transaction = store.database.begin_read()?;
            transaction.open_table(OP_COUNTERS)?;
            transaction.open_table(OPERATIONS)?;
            transaction.open_table(OBJECTS)?;
            let outbox_rows = crate::outbox::verify_schema(&transaction)?;
            crate::namespace::publication::verify_schema(&transaction)?;
            outbox_rows
        };
        store.outbox_len.store(outbox_rows, Ordering::Release);
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<u64> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(SYSTEM)?;
        let version = table
            .get("schema_version")?
            .ok_or_else(|| Error::corruption("missing metadata schema"))?;
        Ok(version.value())
    }

    pub fn with_operation_allocator(
        mut self,
        allocator: Arc<dyn contracts::OperationAllocator>,
    ) -> Self {
        self.allocator = Some(allocator);
        self
    }

    /// Enable atomic per-dataset logical byte counter updates (`QUOTA_DATASET_BYTES_PREFIX`)
    /// inside every user namespace mutation transaction.
    pub fn with_dataset_byte_accounting(mut self, enabled: bool) -> Self {
        self.track_dataset_bytes = enabled;
        self
    }

    pub(crate) fn stage_dataset_bytes_delta(
        &self,
        tx: &kv::WriteTransaction<'_>,
        dataset: DatasetId,
        delta: i64,
    ) -> Result<()> {
        if !self.track_dataset_bytes || dataset == DatasetId::SYSTEM || delta == 0 {
            return Ok(());
        }
        let key = contracts::ops::quota_dataset_bytes_key(dataset);
        tx.with_raw_kv(|raw| {
            kv::stage_guarded_u64_delta(raw, &key, contracts::ops::QUOTA_BASELINE_READY_KEY, delta)
                .map(drop)
        })
    }

    /// Evict cached per-dataset operation batch state during dataset retirement.
    pub fn evict_dataset(&self, dataset: DatasetId) {
        self.op_batches.remove(&dataset.0);
    }

    /// Return `true` if `OUTBOX` still contains at least one deferred decision for `dataset`.
    pub fn has_dataset_outbox_entries(&self, dataset: DatasetId) -> Result<bool> {
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_read()?;
        let outbox = tx.open_table(crate::outbox::OUTBOX)?;
        if let Some(row) = outbox
            .range::<&[u8]>((Bound::Included(prefix.as_slice()), Bound::Unbounded))?
            .next()
        {
            let (k, _) = row?;
            return Ok(k.value().starts_with(&prefix));
        }
        Ok(false)
    }

    /// Delete up to `batch_limit` deferred decision notifications in `OUTBOX` for `dataset`
    /// without disturbing `OPERATIONS`, `OBJECTS`, or blob state.
    ///
    /// Returns the number of outbox entries deleted in this step (`0` proves no deferred
    /// notifications remain for `dataset`).
    pub fn purge_dataset_outbox_batch(
        &self,
        dataset: DatasetId,
        batch_limit: usize,
    ) -> Result<usize> {
        if batch_limit == 0 {
            return Err(Error::InvalidArgument(
                "purge batch limit must be >= 1".into(),
            ));
        }
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_write_for(dataset.0)?;
        let deleted = {
            let mut outbox = tx.open_table(crate::outbox::OUTBOX)?;
            remove_prefix_keys(&mut outbox, &prefix, batch_limit)?
        };
        if deleted > 0 {
            tx.commit()?;
            let _ = self
                .outbox_len
                .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_sub(deleted as u64))
                });
        }
        Ok(deleted)
    }

    /// Delete up to `batch_limit` metadata keys belonging to `dataset` across `OUTBOX`,
    /// `PUBLICATIONS`, `OPERATIONS`, `OBJECTS`, and `OP_COUNTERS`.
    ///
    /// Returns the number of keys deleted in this step (`0` proves complete reclamation).
    pub fn purge_dataset_batch(&self, dataset: DatasetId, batch_limit: usize) -> Result<usize> {
        if batch_limit == 0 {
            return Err(Error::InvalidArgument(
                "purge batch limit must be >= 1".into(),
            ));
        }
        self.evict_dataset(dataset);
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_write_for(dataset.0)?;
        let mut remaining = batch_limit;
        let mut deleted = 0usize;
        let outbox_deleted = {
            let mut outbox = tx.open_table(crate::outbox::OUTBOX)?;
            let removed = remove_prefix_keys(&mut outbox, &prefix, remaining)?;
            deleted += removed;
            remaining = remaining.saturating_sub(removed);
            removed as u64
        };
        if remaining > 0 {
            let mut pubs = tx.open_table(crate::namespace::publication::PUBLICATIONS)?;
            let removed = remove_prefix_keys(&mut pubs, &prefix, remaining)?;
            deleted += removed;
            remaining = remaining.saturating_sub(removed);
        }
        if remaining > 0 {
            let mut ops = tx.open_table(OPERATIONS)?;
            let removed = remove_prefix_keys(&mut ops, &prefix, remaining)?;
            deleted += removed;
            remaining = remaining.saturating_sub(removed);
        }
        if remaining > 0 {
            let mut objs = tx.open_table(OBJECTS)?;
            let removed = remove_prefix_keys(&mut objs, &prefix, remaining)?;
            deleted += removed;
            remaining = remaining.saturating_sub(removed);
        }
        if remaining > 0 {
            let mut counters = tx.open_table(OP_COUNTERS)?;
            if counters.remove(dataset.0)?.is_some() {
                deleted += 1;
            }
        }
        tx.commit()?;
        if outbox_deleted > 0 {
            let _ = self
                .outbox_len
                .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_sub(outbox_deleted))
                });
        }
        Ok(deleted)
    }

    /// Count all metadata keys currently stored for `dataset` across all 5 metadata tables.
    pub fn dataset_key_count(&self, dataset: DatasetId) -> Result<usize> {
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_read()?;
        let mut total = 0usize;
        total += count_prefix_keys(&tx.open_table(crate::outbox::OUTBOX)?, &prefix)?;
        total += count_prefix_keys(
            &tx.open_table(crate::namespace::publication::PUBLICATIONS)?,
            &prefix,
        )?;
        total += count_prefix_keys(&tx.open_table(OPERATIONS)?, &prefix)?;
        total += count_prefix_keys(&tx.open_table(OBJECTS)?, &prefix)?;
        if tx.open_table(OP_COUNTERS)?.get(dataset.0)?.is_some() {
            total += 1;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::NamespacePort;

    #[test]
    fn op_batches_bounded_evict_and_purge_dataset_reaches_exact_zero() {
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("meta.img");
        let vol = Arc::new(
            volume::Store::new(
                volume::device::Group::create_image(&store_path, 16 << 20).unwrap(),
                volume::Limits::default(),
            )
            .unwrap(),
        );
        let db = Database::raw(vol, b"metadata").unwrap();
        let mut meta = MetadataStore::initialize(db).unwrap();
        meta.op_batches = Arc::new(ShardedCache::with_shards(32, OP_BATCH_SHARDS));

        // Allocate across 64 datasets -> bounded cache never exceeds 32 entries.
        let mut first_ops = Vec::new();
        for ds in 1u64..=64 {
            let op = meta.allocate_operation(DatasetId(ds)).unwrap();
            first_ops.push((ds, op));
        }
        assert!(meta.op_batches.len() <= 32);

        // Even after eviction, allocating again for dataset 1 stays strictly monotonic.
        meta.evict_dataset(DatasetId(1));
        let next_op = meta.allocate_operation(DatasetId(1)).unwrap();
        assert!(next_op.0 > first_ops[0].1.0);

        // Purge dataset 1 completely and verify 0 remaining keys while dataset 2 is untouched.
        assert!(meta.dataset_key_count(DatasetId(1)).unwrap() >= 1);
        while meta.purge_dataset_batch(DatasetId(1), 8).unwrap() > 0 {}
        assert_eq!(meta.dataset_key_count(DatasetId(1)).unwrap(), 0);
        assert!(meta.dataset_key_count(DatasetId(2)).unwrap() >= 1);
    }
}
