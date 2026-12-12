#![forbid(unsafe_code)]
//! Durable namespace and operation decisions over the native COW store.
mod database;
mod format;
mod namespace;
mod native;
pub use native::{NativeCommit, NativeObjectTarget};
mod operation;
mod outbox;
mod s3_events;
#[cfg(test)]
mod tests;
pub use database::MetadataStore;
pub use format::SCHEMA_VERSION;

pub use namespace::{visit_snapshot_datasets, visit_snapshot_receipts};

pub use outbox::visit_snapshot_outbox_receipts;
