//! Native S3 publication and bounded recovery projection.
pub mod approval;
pub(crate) mod entry;
pub mod migration;

use model::Result;

/// Binary magic tag identifying Native S3 publication records in the approval journal.
pub(crate) const OBJ2_MAGIC: &[u8] = model::binary::Magic::PoolObjectJournal.as_bytes();

pub(crate) fn validate_key(key: &str) -> Result<()> {
    contracts::validation::validate_object_key_len(key)
}
