//! Canonical S3 platform table specification (`_gamja.s3.notifications`).

use super::{
    super::schema::{AttributeType, EnsurePlatformTableSpec, PlatformService},
    spec,
};

/// Canonical S3 bucket notification configuration table (`_gamja.s3.notifications`).
pub const S3_NOTIFICATIONS_TABLE: &str = "_gamja.s3.notifications";

/// Canonical `_gamja.s3.notifications` platform table schema (PK: `pk` = bucket name).
pub fn s3_notifications_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::S3,
        S3_NOTIFICATIONS_TABLE,
        ("pk", AttributeType::String),
        None,
        Vec::new(),
        None,
    )
}
