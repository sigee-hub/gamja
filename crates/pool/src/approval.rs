//! Logical conflict resources carried by the Pool's shared Store executor.
mod files;
mod objects;
mod owner;
mod runtime;
pub(crate) mod slot_window;
pub(crate) mod table_kv;
pub use bytes::Bytes;
pub use owner::Owner;
pub use runtime::{
    Block, BlockWrite, Completion, DrainedShared, FileWrite, Outcome, Put, RoutedShardEntry,
    Runtime, ShardProjectHook, ShardStampHook, ShardSupersedeHook, TableKvProjectObserver,
};
pub(crate) use table_kv::is_allowed_tkv1_kv_key;
pub use volume::journal::approval::PendingStatus;

use crate::{Files, Pool, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{
        Record, Shard,
        approval::{Access, ApprovalJournal, Checkpoint, Decision, Executor, Payload},
    },
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum Resource {
    Block(u32, [u8; 16]),
    FilesInode(u64),
    FilesData(u64, u64),
    Object(u64, ObjectKey),
    TableKv(u64),
}

/// The ingress request and its footprint share one charged exact key.
#[derive(Clone)]
pub struct ObjectKey(Arc<Key>);

struct Key {
    value: String,
    _memory: MemoryLease,
}

impl ObjectKey {
    pub(crate) fn new(store: &Store, value: String) -> Result<Self> {
        let memory = store.reserve_memory(value.capacity() + size_of::<Key>() + 64)?;
        Ok(Self(Arc::new(Key {
            value,
            _memory: memory,
        })))
    }

    pub fn as_str(&self) -> &str {
        &self.0.value
    }
}

impl PartialEq for ObjectKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ObjectKey {}
impl PartialOrd for ObjectKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ObjectKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.value.cmp(&other.0.value)
    }
}

pub enum Footprint {
    Single([Access<Resource>; 1]),
    InodeAndData([Access<Resource>; 2]),
    Two([Access<Resource>; 2]),
}

impl Footprint {
    /// Build a canonically ordered footprint for two resource accesses,
    /// collapsing identical or overlapping ranges on the same resource.
    pub fn two(a: Access<Resource>, b: Access<Resource>) -> Self {
        match a.resource.cmp(&b.resource) {
            Ordering::Less => Self::Two([a, b]),
            Ordering::Greater => Self::Two([b, a]),
            Ordering::Equal => {
                if a.end <= b.start {
                    Self::Two([a, b])
                } else if b.end <= a.start {
                    Self::Two([b, a])
                } else {
                    Self::Single([Access {
                        resource: a.resource,
                        start: a.start.min(b.start),
                        end: a.end.max(b.end),
                        write: a.write || b.write,
                    }])
                }
            }
        }
    }
}

impl AsRef<[Access<Resource>]> for Footprint {
    fn as_ref(&self) -> &[Access<Resource>] {
        match self {
            Self::Single(range) => range,
            Self::InodeAndData(ranges) | Self::Two(ranges) => ranges,
        }
    }
}

/// One projection and checkpoint owner for the protocols sharing this Store.
pub struct Shared<D, const SLOTS: usize> {
    pub block: block::approval::View,
    pub files: files_approval::View,
    pub objects: object_approval::View,
    pub executor: Executor<Footprint, D, SLOTS>,
    table_kv_observer: table_kv::ProjectObserverSlot,
}

impl<D, const SLOTS: usize> Shared<D, SLOTS> {
    pub(crate) fn recover(pool: &Pool, lanes: [Shard; 2]) -> Result<Self> {
        let block = block::approval::View::new(pool.store.clone())?;
        let files = files_approval::View::new(pool.store.clone())?;
        let objects = object_approval::View::new(pool.store.clone())?;
        let journal = ApprovalJournal::recover(lanes, |payload, record, decision| {
            project_decision(
                (&block, &files, &objects),
                &pool.store,
                payload,
                record,
                decision,
                ProjectionOptions {
                    router: None,
                    skip_routed_from: u64::MAX,
                    table_kv_observer: None,
                },
            )
        })?;
        if !journal.belongs_to(&pool.store) {
            return Err(Error::Conflict(
                "approval lanes belong to another Pool".into(),
            ));
        }
        Ok(Self {
            block,
            files,
            objects,
            executor: Executor::new(journal)?,
            table_kv_observer: parking_lot::RwLock::new(None),
        })
    }

    /// Project one committed decision, routing `GJS1` secondary-shard entries through `router`
    /// unless `decision.order >= skip_routed_from` (already projected locally on Primary).
    pub(crate) fn project_with_router(
        &self,
        store: &Store,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        router: Option<&ShardProjectHook>,
        skip_routed_from: u64,
    ) -> Result<()> {
        project_decision(
            (&self.block, &self.files, &self.objects),
            store,
            payload,
            record,
            decision,
            ProjectionOptions {
                router,
                skip_routed_from,
                table_kv_observer: Some(&self.table_kv_observer),
            },
        )
    }

    /// Resolve Files namespaces before COW. A blocked registry lookup must
    /// never hold the Store writer while a namespace creator waits for it.
    pub fn checkpoint(&self, pool: &Pool, maximum: usize) -> Result<Checkpoint> {
        self.executor.checkpoint_prepared(
            maximum,
            |through| {
                let datasets = self.files.checkpoint_datasets(through)?;
                let count = datasets.iter().flatten().count();
                let memory = pool
                    .store
                    .reserve_memory(count * size_of::<(DatasetId, Arc<Files>)>())?;
                let mut files = Vec::new();
                files.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(
                        "approval checkpoint namespace allocation failed".into(),
                    )
                })?;
                for dataset in datasets.into_iter().flatten() {
                    if files.last().is_none_or(|(prior, _)| *prior != dataset) {
                        files.push((dataset, pool.filesystem_for_checkpoint(dataset)?));
                    }
                }
                Ok((files, memory, std::cell::RefCell::new(Vec::new())))
            },
            |(files, _memory, event_guards), tx, payload, record, decision| {
                if !payload.belongs_to(&pool.store) {
                    return Err(Error::Conflict(
                        "approval checkpoint belongs to another Pool".into(),
                    ));
                }
                if block::approval::matches(&decision) {
                    block::approval::checkpoint(tx, payload, record, decision)
                } else if files_approval::matches(&decision) {
                    let dataset = files_approval::dataset(&decision)?;
                    let index = files
                        .binary_search_by_key(&dataset.0, |(dataset, _)| dataset.0)
                        .map_err(|_| {
                            Error::Corruption(
                                "Files decision is outside the prepared checkpoint".into(),
                            )
                        })?;
                    files_approval::checkpoint(tx, pool, &files[index].1, payload, record, decision)
                } else if object_approval::matches(&decision) {
                    object_approval::checkpoint(
                        tx,
                        pool,
                        payload,
                        record,
                        decision,
                        &mut event_guards.borrow_mut(),
                    )
                } else if table_kv::matches(&decision) {
                    table_kv::checkpoint(tx, &pool.store, payload, record, decision)
                } else if contracts::replication::is_shard_route(decision.mutation) {
                    // Secondary-shard GJS1 entries are persisted and checkpointed in their own
                    // shard's BlockContainer; Shard 0 retires them from the Raft ring WAL cleanly.
                    Ok((tx, true))
                } else {
                    Err(unknown_decision())
                }
            },
            |cut| {
                self.block.retire(cut)?;
                self.files.retire(cut)?;
                self.objects.retire(cut)
            },
        )
    }
}

struct ProjectionOptions<'a> {
    router: Option<&'a ShardProjectHook>,
    skip_routed_from: u64,
    table_kv_observer: Option<&'a table_kv::ProjectObserverSlot>,
}

/// The single dispatch of a committed approval decision to the view that owns its kind.
fn project_decision(
    (block, files, objects): (
        &block::approval::View,
        &files_approval::View,
        &object_approval::View,
    ),
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    options: ProjectionOptions<'_>,
) -> Result<()> {
    if let Some((shard_id, inner_mutation)) =
        contracts::replication::decode_shard_route(decision.mutation)
    {
        if decision.order >= options.skip_routed_from {
            return Ok(());
        }
        let Some(hook) = options.router else {
            return Err(Error::Conflict(
                format!(
                    "received routed Tier-1 entry for MicroStoreShard {shard_id} without an attached shard router"
                )
                .into(),
            ));
        };
        let (origin_incarnation, origin_sequence) = decision
            .origin
            .ok_or_else(|| Error::Corruption("routed shard decision missing origin".into()))?;
        let payload_len = usize::try_from(record.payload_bytes())
            .map_err(|_| Error::Corruption("routed shard payload exceeds usize".into()))?;
        if payload_len > store.limits().max_transfer_bytes {
            return Err(Error::Corruption(
                "routed shard payload length exceeds max_transfer_bytes".into(),
            ));
        }
        let _mem = store.reserve_memory(payload_len.saturating_add(256))?;
        let mut raw = vec![0u8; payload_len];
        if payload_len > 0 {
            payload.read(&mut raw)?;
        }
        return hook(
            shard_id,
            RoutedShardEntry {
                epoch: decision.epoch,
                term: decision.term,
                origin_incarnation,
                origin_sequence,
                mutation: inner_mutation,
                payload: &raw,
            },
        );
    }
    if block::approval::matches(&decision) {
        block.project(payload, record, decision)
    } else if files_approval::matches(&decision) {
        files.project(payload, record, decision)
    } else if object_approval::matches(&decision) {
        objects.project(payload, record, decision)
    } else if table_kv::matches(&decision) {
        table_kv::project(store, payload, record, decision, options.table_kv_observer)
    } else {
        Err(unknown_decision())
    }
}

fn unknown_decision() -> Error {
    Error::Corruption("unknown Pool approval decision".into())
}
