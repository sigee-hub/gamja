//! Embedded `RingLane::ApprovalLane0` / `ApprovalLane1` constructors for [`Shard`].
#![forbid(unsafe_code)]

use super::{
    BUFFER_CHARGE, LOG_LENGTH, LOG_MAGIC, SLOTS, Shard, ShardBarriers, ShardIo, ShardSync, State,
    ZERO_PAGE,
    format::{Cursor, Identity},
    page_at,
    segments::Segments,
};
use crate::{
    Error, Result, Store, Transaction,
    block_container::{BlockContainer, RingLane},
    device::{AlignedPool, direct_io, frame_io as frames},
};
use model::lock_order::OrderedMutex;
use std::cell::RefCell;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for journal shard writer serialization.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64},
};

thread_local! {
    static HELD_EMBEDDED_INIT_LOCKS: RefCell<Vec<(usize, u16)>> = const { RefCell::new(Vec::new()) };
}

struct EmbeddedInitGuard<'a> {
    _guard: parking_lot::MutexGuard<'a, ()>,
    key: (usize, u16),
}

impl Drop for EmbeddedInitGuard<'_> {
    fn drop(&mut self) {
        HELD_EMBEDDED_INIT_LOCKS.with(|held| {
            let mut held = held.borrow_mut();
            if let Some(pos) = held.iter().rposition(|k| *k == self.key) {
                held.swap_remove(pos);
            }
        });
    }
}

fn store_init_lock_key(store: &Store, shard: u16) -> (usize, u16) {
    (Arc::as_ptr(&store.inner) as usize, shard)
}

fn check_no_reentrant_init_lock(store: &Store, shard: u16) -> Result<()> {
    let key = store_init_lock_key(store, shard);
    let already_held = HELD_EMBEDDED_INIT_LOCKS.with(|held| held.borrow().contains(&key));
    if already_held {
        return Err(Error::Conflict(
            "reentrant embedded shard initialization or open on the same Store".into(),
        ));
    }
    Ok(())
}

fn lane_for_shard(shard: u16) -> Result<RingLane> {
    match shard {
        0 => Ok(RingLane::ApprovalLane0),
        1 => Ok(RingLane::ApprovalLane1),
        _ => Err(Error::InvalidArgument(
            "embedded journal only supports shards 0 and 1".into(),
        )),
    }
}

/// Acquire one embedded shard initialization lock, rejecting same-thread reentry
/// before waiting so callbacks invoked under initialization cannot self-deadlock.
///
/// Lock order: `init_locks[lo]` -> `init_locks[hi]` (strictly ascending `lo < hi`),
/// always acquired outside `Store::transaction` and `Store::Inner` ordered locks.
fn lock_embedded_shard(store: &Store, shard: u16) -> Result<EmbeddedInitGuard<'_>> {
    check_no_reentrant_init_lock(store, shard)?;
    let lock = &store.inner.journal.init_locks[usize::from(shard)];
    let guard = match lock.try_lock() {
        Some(guard) => guard,
        None => {
            #[cfg(test)]
            store.inner.journal.run_init_lock_contended(shard);
            lock.lock()
        }
    };
    let key = store_init_lock_key(store, shard);
    HELD_EMBEDDED_INIT_LOCKS.with(|held| held.borrow_mut().push(key));
    Ok(EmbeddedInitGuard { _guard: guard, key })
}

/// Acquire embedded shard initialization locks for a distinct shard pair in canonical
/// ascending shard order (`min(a, b)` then `max(a, b)`) so concurrent paired constructors
/// with opposite shard arguments can never deadlock.
fn lock_embedded_shard_pair(store: &Store, shards: [u16; 2]) -> Result<[EmbeddedInitGuard<'_>; 2]> {
    debug_assert_ne!(shards[0], shards[1]);
    let [first, second] = if shards[0] < shards[1] {
        [shards[0], shards[1]]
    } else {
        [shards[1], shards[0]]
    };
    check_no_reentrant_init_lock(store, first)?;
    check_no_reentrant_init_lock(store, second)?;
    let first_guard = lock_embedded_shard(store, first)?;
    let second_guard = lock_embedded_shard(store, second)?;
    Ok([first_guard, second_guard])
}

impl Shard {
    /// Prepare and bind one embedded approval lane inside a self-contained [`BlockContainer`].
    pub fn create_embedded(
        container: &Arc<BlockContainer>,
        store: Arc<Store>,
        shard: u16,
    ) -> Result<Self> {
        let _ = lane_for_shard(shard)?;
        store.verify_approved_container(container)?;
        let _init_guard = lock_embedded_shard(&store, shard)?;
        if store.inner.journal.segments[usize::from(shard)]
            .get()
            .is_some()
        {
            return Err(Error::Conflict(
                "Pool already has this shard address space".into(),
            ));
        }
        if Self::has_binding(&store, shard)? {
            return Err(Error::Conflict(
                "Pool already has this shard checkpoint".into(),
            ));
        }
        let prepared = Self::prepare_embedded_payload(container, Arc::clone(&store), shard)?;
        let [shard] = Self::bind_prepared([prepared], &store, |_| Ok(()))?;
        Ok(shard)
    }

    /// Prepare and bind two embedded approval lanes inside a self-contained [`BlockContainer`].
    pub fn create_embedded_pair_with_binding(
        container: &Arc<BlockContainer>,
        store: Arc<Store>,
        shards: [u16; 2],
        bind: impl FnOnce(&mut Transaction<'_>, u128) -> Result<()>,
    ) -> Result<[Self; 2]> {
        if shards[0] == shards[1]
            || !shards
                .into_iter()
                .all(|s| s < 2 && Segments::supports_shard(s))
        {
            return Err(Error::InvalidArgument(
                "invalid embedded journal shard pair".into(),
            ));
        }
        store.verify_approved_container(container)?;
        let _init_guards = lock_embedded_shard_pair(&store, shards)?;
        let snapshot = store.snapshot()?;
        for shard in shards {
            if store.inner.journal.segments[usize::from(shard)]
                .get()
                .is_some()
            {
                return Err(Error::Conflict(
                    "Pool already has this shard address space".into(),
                ));
            }
            if snapshot
                .get(&Identity::checkpoint_key_for(shard))?
                .is_some()
            {
                return Err(Error::Conflict(
                    "Pool already has this shard binding".into(),
                ));
            }
        }
        drop(snapshot);

        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
        let instance = u128::from_be_bytes(nonce);
        if instance == 0 {
            return Err(Error::ResourceExhausted(
                "empty journal instance identity".into(),
            ));
        }

        let s0 = Self::prepare_embedded_payload(container, Arc::clone(&store), shards[0])?;
        let s1 = Self::prepare_embedded_payload(container, Arc::clone(&store), shards[1])?;
        Self::bind_prepared([s0, s1], &store, |tx| bind(tx, instance))
    }

    fn prepare_embedded_payload(
        container: &Arc<BlockContainer>,
        store: Arc<Store>,
        shard: u16,
    ) -> Result<Self> {
        direct_io::verify_io_backend()?;
        let lane = lane_for_shard(shard)?;
        store.verify_approved_container(container)?;
        let bounds = container.layout().lane_bounds(lane);
        let mut incarnation = [0; 16];
        getrandom::fill(&mut incarnation)
            .map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let identity = Identity {
            pool: store.id(),
            incarnation,
            shard,
        };
        let log = container.file().with_window(bounds.offset, LOG_LENGTH)?;
        let header = identity.encode(LOG_MAGIC);
        frames::write(
            &log,
            0,
            std::iter::once(header.as_slice()).chain(std::iter::repeat_n(
                ZERO_PAGE.as_slice(),
                (2 * SLOTS) as usize,
            )),
        )?;
        log.sync_data()?;
        let segments = Arc::new(Segments::open_embedded(container.file(), bounds, identity)?);
        #[cfg(test)]
        store.inner.journal.run_init_after_prepare(shard);
        Ok(Self {
            identity,
            io: ShardIo {
                segments,
                log,
                aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            },
            sync: ShardSync {
                #[allow(clippy::disallowed_types)]
                // Deliberate fail-closed panic fence for journal shard writer.
                writer: Mutex::new(()),
                state: OrderedMutex::new(State {
                    committed: Cursor::EMPTY,
                    checkpointed: Cursor::EMPTY,
                }),
                fenced: AtomicBool::new(false),
            },
            barriers: ShardBarriers::new(),
            override_mask: AtomicU64::new(0),
            store,
        })
    }

    /// Reopen an embedded approval lane inside `container`, optionally repairing torn tails.
    pub fn open_embedded(
        container: &Arc<BlockContainer>,
        store: Arc<Store>,
        shard: u16,
        repair: bool,
    ) -> Result<Self> {
        direct_io::verify_io_backend()?;
        let lane = lane_for_shard(shard)?;
        store.verify_approved_container(container)?;
        let _init_guard = lock_embedded_shard(&store, shard)?;
        let bounds = container.layout().lane_bounds(lane);
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        let log = container.file().with_window(bounds.offset, LOG_LENGTH)?;
        let header = page_at(&log, 0)?;
        let identity = Identity::decode(&header, LOG_MAGIC)?;
        if identity.pool != store.id() || identity.shard != shard {
            return Err(Error::corruption(
                "embedded shard journal geometry or Pool mismatch",
            ));
        }
        let marker = store
            .get(&identity.checkpoint_key())?
            .ok_or_else(|| Error::corruption("Pool has no durable binding for this shard"))?;
        let checkpointed = identity.read_cursor(Some(&marker))?;
        let segments = Arc::new(Segments::open_embedded(container.file(), bounds, identity)?);
        let mut this = Self {
            identity,
            io: ShardIo {
                segments,
                log,
                aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            },
            sync: ShardSync {
                #[allow(clippy::disallowed_types)]
                // Deliberate fail-closed panic fence for journal shard writer.
                writer: Mutex::new(()),
                state: OrderedMutex::new(State {
                    committed: checkpointed,
                    checkpointed,
                }),
                fenced: AtomicBool::new(false),
            },
            barriers: ShardBarriers::new(),
            override_mask: AtomicU64::new(0),
            store: Arc::clone(&store),
        };
        if repair {
            let committed = this.recover(checkpointed)?;
            let Ok(state) = this.sync.state.get_mut() else {
                this.fence();
                return Err(Error::OutcomeUnknown(
                    "shard state lock poisoned; journal fenced".into(),
                ));
            };
            state.committed = committed;
        } else {
            this.verify_settled(checkpointed)?;
            this.io.segments.publish(checkpointed.tail);
        }
        this.store.bind_journal_segments(this.io.segments.clone())?;
        Ok(this)
    }
}
