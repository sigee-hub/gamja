#![forbid(unsafe_code)]
//! S3 protocol adapter. Storage state is accessed only through ObjectService.

pub mod authentication;
pub mod auto_index;
pub mod bucket;
pub mod kms;
pub mod multipart;
pub mod notification;
pub mod object;
pub mod server;
#[cfg(test)]
pub(crate) mod test_support;

pub use authentication::authenticate_in_process;
pub use authentication::provider::{
    CredentialProvider, RequestAuthorization, RequestCredential, S3AuthContext, S3LazyTagLoader,
    SigningCredential,
};
pub use auto_index::{AUTO_INDEX_QUERY_KEY, BucketAutoIndexPort};
pub use kms::{GeneratedDataKey, SseKmsPort};
pub use server::{
    Config, Gateway, HttpMiddleware, MemoryReserve, MiddlewareDecision, MiddlewareError,
    PersistentState, RequestMeta, RequestScope, S3AdmissionConfig, S3LimitsConfig,
    S3MultipartConfig, S3SecurityConfig, current_request_scope, with_request_scope_async,
    with_request_scope_sync,
};
