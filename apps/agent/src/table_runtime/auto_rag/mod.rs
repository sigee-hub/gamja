#![forbid(unsafe_code)]
//! Bounded P2 (`io::Class::Background`) Auto-RAG runtime, object reader, and
//! `/v1/autorag/*` RPC dispatcher for `apps/agent`.

mod backfill;
mod bucket_adoption;
mod bucket_policy;
#[cfg(test)]
mod bucket_tests;
mod bucket_toggle;
mod catalog_port;
mod event_queue;
mod generation;
mod reader;
mod reconcile;
mod rpc_handler;
mod runtime;
#[cfg(test)]
mod tests;

pub use backfill::DEFAULT_BACKFILL_PAGE_LIMIT;
pub use bucket_policy::PolicyKeyFilter;
pub use catalog_port::AutoRagCatalogPort;
pub use generation::AutoRagBranchReader;
pub(crate) use generation::BranchGeneration;
pub use reader::{AutoRagListedObject, AutoRagObjectReader, CatalogAutoRagObjectReader};
pub use rpc_handler::AgentAutoRagRpc;
pub(super) use runtime::UpsertPrecondition;
pub use runtime::{AutoRagEmbedderFactory, AutoRagQueueStats, AutoRagRuntime};

use std::time::Duration;

/// Default bounded capacity for the P2 Auto-RAG event queue.
pub const DEFAULT_AUTO_RAG_QUEUE_CAPACITY: usize = 1024;

/// Default maximum queued events processed per P2 worker tick.
pub const DEFAULT_AUTO_RAG_BATCH_LIMIT: usize = 32;

/// Helper used in worker loop and tests.
pub(crate) fn auto_rag_worker_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        Duration::ZERO
    } else {
        configured.max(Duration::from_millis(5))
    }
}
