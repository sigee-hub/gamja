//! Canonical lowercase HTTP header names shared across gateways, transport, auth, and CLI.

pub const LEADER: &str = "x-gamja-leader";
pub const BRANCH: &str = "x-gamja-branch";
pub const AS_OF: &str = "x-gamja-as-of";
pub const OWNER_EPOCH: &str = "x-gamja-owner-epoch";
pub const OBJECT_SCOPE: &str = "x-gamja-object-scope";
pub const DATASET: &str = "x-gamja-dataset";
pub const PRINCIPAL: &str = "x-gamja-principal";
pub const S3_PUBLICATION_OWNER: &str = "x-gamja-s3-publication-owner";
pub const S3_PUBLICATION_KIND: &str = "x-gamja-s3-publication-kind";
pub const SERVICE_PRINCIPAL: &str = "x-gamja-service-principal";
pub const SOURCE_ARN: &str = "x-gamja-source-arn";
pub const SOURCE_ACCOUNT: &str = "x-gamja-source-account";
pub const SERVICE_TIMESTAMP: &str = "x-gamja-service-timestamp";
pub const SERVICE_SIGNATURE: &str = "x-gamja-service-signature";
pub const TABLE_WIRE_VERSION: &str = "x-gamja-table-wire-version";
pub const REQUEST_ID: &str = "x-gamja-request-id";
pub const CLIENT_REQUEST_ID: &str = "x-gamja-client-request-id";
pub const AMZN_REQUEST_ID: &str = "x-amzn-requestid";
pub const RDB_RESULT_MAX_ROWS: &str = "x-gamja-result-max-rows";
pub const RDB_RESULT_MAX_BYTES: &str = "x-gamja-result-max-bytes";
pub const RDB_RESULT_TRUNCATED: &str = "x-gamja-result-truncated";

/// Cookie name shared by the Console session issuer, verifier, and Edge router.
pub const CONSOLE_SESSION_COOKIE: &str = "gamja_session";

/// Shared AWS SigV4 / S3 `x-amz-*` HTTP header names (canonical lowercase).
pub mod amz {
    pub const REQUEST_ID: &str = "x-amz-request-id";
    pub const DATE: &str = "x-amz-date";
    pub const SECURITY_TOKEN: &str = "x-amz-security-token";
    pub const CONTENT_SHA256: &str = "x-amz-content-sha256";
    pub const COPY_SOURCE: &str = "x-amz-copy-source";
    pub const TARGET: &str = "x-amz-target";
    pub const TRAILER: &str = "x-amz-trailer";
    pub const SDK_CHECKSUM_ALGORITHM: &str = "x-amz-sdk-checksum-algorithm";
    pub const CHECKSUM_ALGORITHM: &str = "x-amz-checksum-algorithm";
    pub const CHECKSUM_TYPE: &str = "x-amz-checksum-type";
    pub const CHECKSUM_MODE: &str = "x-amz-checksum-mode";
    pub const CHECKSUM_CRC32: &str = "x-amz-checksum-crc32";
    pub const CHECKSUM_CRC32C: &str = "x-amz-checksum-crc32c";
    pub const CHECKSUM_CRC64NVME: &str = "x-amz-checksum-crc64nvme";
    pub const CHECKSUM_MD5: &str = "x-amz-checksum-md5";
    pub const CHECKSUM_SHA256: &str = "x-amz-checksum-sha256";
}
