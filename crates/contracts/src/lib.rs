#![forbid(unsafe_code)]
//! Synchronous local ports; adapters must run blocking implementations off async executors.
//! Implementations never share DB transactions or filesystem paths across these ports.

#[cfg(feature = "object")]
use std::{
    io::{Read, Write},
    sync::Arc,
};

#[cfg(any(feature = "control", feature = "async-admission"))]
pub mod admission;
#[cfg(feature = "control")]
pub mod agent;
pub mod audit;
pub mod authz;
#[cfg(feature = "table")]
pub mod auto_rag;
#[cfg(feature = "block")]
pub mod block;
#[cfg(feature = "object")]
pub mod branch;
#[cfg(all(feature = "object", feature = "block"))]
pub mod branch_rpc;
pub mod console;
pub mod containers;
#[cfg(feature = "control")]
pub mod controller;
#[cfg(feature = "object")]
pub mod delegate;
#[cfg(feature = "control")]
pub mod events;
#[cfg(feature = "files")]
pub mod files;
#[cfg(feature = "object")]
pub mod frames;
pub mod headers;
pub mod iam_actions;
#[cfg(feature = "object")]
mod local;
#[cfg(feature = "object")]
pub mod object_condition;
#[cfg(feature = "object")]
pub mod object_meta;
pub mod ops;
#[cfg(feature = "files")]
pub mod projection;
#[cfg(feature = "files")]
pub mod projection_rpc;
pub mod public_api;
#[cfg(feature = "object")]
pub mod puts;
#[cfg(feature = "control")]
pub mod quarantine;
#[cfg(feature = "rdb")]
pub mod rdb;
pub mod redact;
#[cfg(feature = "object")]
pub mod registry;
#[cfg(feature = "control")]
pub mod replication;
pub mod request_id;
#[cfg(any(feature = "block", feature = "control"))]
pub mod routing;
pub mod rpc_wire;
#[cfg(feature = "object")]
pub mod s3_events;
pub mod secret;
pub mod serde_defaults;
#[cfg(feature = "object")]
pub mod shard;
#[cfg(any(feature = "control", feature = "table"))]
mod shared_ids;
#[cfg(feature = "control")]
pub mod shield;
#[cfg(feature = "object")]
pub mod upload;
#[cfg(feature = "control")]
pub use shield::types as security_shield;
pub mod slab;
#[cfg(feature = "sqs")]
pub mod sqs;
pub mod ssrf;
pub mod storage;
#[cfg(feature = "table")]
pub mod table;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(feature = "files")]
pub mod unified_view;
#[cfg(feature = "object")]
pub mod uploads;
pub mod usage;
pub mod validation;
pub mod yaml;

#[cfg(feature = "table")]
pub use auto_rag::{
    AUTO_RAG_DLQ_PREFIX, AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy,
    AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq, DocChunkIndexRecord,
    EmbedEndpointConfig, MAX_AUTO_RAG_CHUNK_TOKENS, MAX_AUTO_RAG_OBJECT_BYTES,
    MIN_AUTO_RAG_CHUNK_TOKENS, validate_embed_url,
};
#[cfg(feature = "object")]
pub use branch::{
    AsOfPoint, BranchDiffEntry, BranchDiffKind, BranchId, BranchPort, BranchRef, BranchScope,
    BranchSelector, BranchStatus, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MAIN_BRANCH,
    MergeBranchReq, MergeConflict, MergeReport, MergeStrategy,
};
#[cfg(feature = "control")]
pub use quarantine::QuarantineSet;
pub use request_id::{RequestId, RequestIdError, ULID_STR_LEN, Ulid};
pub use secret::{REDACTED, SecretString};
#[cfg(feature = "control")]
pub use security_shield::{
    QUARANTINED_MSG, QuarantineTarget, QuarantinedPrincipal, RANSOMWARE_EVENT,
    RansomwareAlertPayload, ShieldPolicy, ShieldStatusReply, WORM_LOCK_PREFIX, WormLockRecord,
    WormLockTarget,
};
#[cfg(feature = "control")]
pub use shield::{
    ShieldDetector, is_precompressed_format, is_ransom_note_key, is_ransomware_extension,
};
#[cfg(feature = "files")]
pub use unified_view::{
    CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
    ProjectedFilesAdapter, ProjectedInode, ProjectedInodeKind, ProjectedSourceObject,
    ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope,
    ProjectionRef, ProjectionSource,
};

#[cfg(feature = "object")]
use model::{
    CommittedObject, DatasetId, ObjectCondition, ObjectInfo, ObjectPage, OperationCursor,
    OperationDecision, OperationId, PreparedReceipt, Result, UploadRequest,
};

#[cfg(feature = "object")]
pub const MAX_DECISION_BATCH: usize = 128;

#[cfg(feature = "object")]
pub const MAX_OBJECT_BATCH: usize = 128;
#[cfg(feature = "object")]
pub const MAX_BUFFERED_PUT_BYTES: usize = 1024 * 1024;

/// Shared embedded operation identity allocator; independent logical namespaces must not collide.
#[cfg(feature = "object")]
pub trait OperationAllocator: Send + Sync {
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId>;
}

/// Client-facing storage operations, independent of S3/NFS and concrete service implementations.
/// Input and output are streamed on bounded blocking workers by network adapters.
#[cfg(feature = "object")]
pub trait ObjectService: Send + Sync {
    fn open_read(&self, _dataset: DatasetId, _key: &str) -> Option<Result<shard::ReadReply>> {
        None
    }

    fn shard(&self) -> Option<&dyn shard::ShardService> {
        None
    }

    /// Optional owned verified-byte path. Absence is an upfront capability decision only.
    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn frames::VerifiedFrameSource> {
        None
    }
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        None
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        None
    }

    /// A backend may reserve preparation before any body bytes are consumed.
    fn prepare_put(
        self: Arc<Self>,
        _dataset: DatasetId,
        _key: &str,
        _bytes: usize,
    ) -> Result<Option<puts::PutPreparation>> {
        Ok(None)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo>;
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome>;
    /// Publish complete verified bytes already held under the caller's byte budget.
    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        mut input: &[u8],
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_object(dataset, key, &mut input, condition, application_metadata)
    }
    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_object_bytes(
            dataset,
            key,
            input.as_slice(),
            condition,
            application_metadata,
        )
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()>;
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()>;
    /// One ordered namespace page whose keys, generations, and application attributes are all
    /// decoded from the same snapshot; implementations must not read operation history per row.
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage>;
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()>;
}

/// Optional non-destructive reference publication within one storage domain.
/// The receiver rechecks the exact source version and target condition atomically.
/// Payload is not reread: callers requiring an external digest must verify actual
/// source bytes first. No database transaction crosses this service boundary.
#[cfg(feature = "object")]
pub trait ObjectCloning: Send + Sync {
    fn domain_id(&self) -> [u8; 16];
    fn max_bytes(&self) -> u64;
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo>;
    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let _ = (domain, sources, target, condition, application_metadata);
        Err(model::Error::InvalidArgument(
            "native multi-object compose is unavailable".into(),
        ))
    }
}

/// Optional durable publication receiver. Results survive namespace overwrite/delete; bodies are not pinned.
#[cfg(feature = "object")]
pub trait ObjectPublication: Send + Sync {
    fn lookup_publication(&self, request: &model::PublicationRequest)
    -> Result<Option<ObjectInfo>>;
    fn put_object_once(
        &self,
        request: &model::PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome>;
    fn put_composed_once(
        &self,
        request: &model::PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let _ = (request, domain, sources);
        Err(model::Error::InvalidArgument(
            "durable composed publication is unavailable".into(),
        ))
    }
}

/// Metadata-layer support for idempotent, durable object publication keyed by
/// [`model::PublicationRequest`].
///
/// Implementations reserve deterministic [`UploadRequest`] handles and commit them with
/// a verified [`PreparedReceipt`], allowing [`NamespacePort`] adapters to serve
/// [`ObjectPublication`] without pinning overwritten or deleted object bodies.
#[cfg(feature = "object")]
pub trait NamespacePublication: Send + Sync {
    fn lookup_publication(&self, request: &model::PublicationRequest)
    -> Result<Option<ObjectInfo>>;
    fn reserve_publication(&self, request: &model::PublicationRequest) -> Result<UploadRequest>;
    fn commit_publication(
        &self,
        request: &model::PublicationRequest,
        upload: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<model::ObjectCommit>;
}

/// Object-namespace metadata port extending [`MetadataPort`] with key-level operations.
///
/// Owns operation allocation, conditional commits with opaque application metadata,
/// object deletion, prefix-paginated listing, and atomic renames within a dataset.
/// Conditional mismatches must surface [`model::Error::Conflict`] and missing keys [`model::Error::NotFound`].
#[cfg(feature = "object")]
pub trait NamespacePort: MetadataPort {
    /// Latest namespace object and application attributes. Native backends may fuse the row read.
    fn describe_object(&self, dataset: DatasetId, key: &str) -> Result<(CommittedObject, Vec<u8>)> {
        let object = self.head(dataset, key)?;
        let metadata = self.object_metadata(dataset, object.receipt.operation_id)?;
        Ok((object, metadata))
    }
    fn publication_metadata(&self) -> &dyn NamespacePublication;

    fn commit_object(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::ObjectCommit>;
    fn object_metadata(&self, dataset: DatasetId, operation: OperationId) -> Result<Vec<u8>>;
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId>;
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()>;
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage>;
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()>;
}

#[cfg(feature = "object")]
pub const MAX_DECISION_OUTBOX: usize = 4096;

/// Durable bounded terminal-decision delivery queue, independent of retained operation history.
#[cfg(feature = "object")]
pub trait DecisionOutbox {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>>;
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()>;
}

/// Authoritative upload-decision and object-head metadata contract.
///
/// Coordinates two-phase upload lifecycles (`PENDING` -> `COMMITTED` or `ABORTED`) with
/// durable persistence and strictly ordered decision scans. Conflicting reuse of an
/// [`OperationId`] returns [`model::Error::Conflict`], and `COMMITTED` decisions are irreversible.
#[cfg(feature = "object")]
pub trait MetadataPort {
    fn decision_outbox(&self) -> &dyn DecisionOutbox;

    /// Persist PENDING; the same operation ID with a different request must conflict.
    fn begin_upload(&self, request: &UploadRequest) -> Result<()>;
    /// Atomically publish the object and COMMITTED decision with durable persistence.
    /// Reports [`model::ObjectMutation::Replayed`] when the operation was already committed.
    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<model::ObjectCommit>;
    /// COMMITTED is irreversible; return its existing decision rather than abort it.
    fn abort_upload(&self, dataset: DatasetId, operation: OperationId)
    -> Result<OperationDecision>;
    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision>;
    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject>;
}

/// In-memory result of durable Blob preparation; never part of a receipt or codec.
#[cfg(feature = "object")]
#[derive(Debug)]
pub struct PreparedBlob {
    pub receipt: PreparedReceipt,
    pub stored_bytes: u64,
}

/// Content-addressed streaming blob store contract backing prepared object payloads.
///
/// Implementations stream data without whole-object buffering, persist durable immutable
/// payloads before returning a [`PreparedReceipt`], validate byte ranges with checked
/// arithmetic, and apply coordinator [`OperationDecision`] records idempotently.
#[cfg(feature = "object")]
pub trait BlobPort {
    fn verified_frames(&self) -> Option<&dyn frames::VerifiedBlobSource> {
        None
    }
    /// Can combine adjacent file blocks into one streaming range without a remote request cap.
    fn supports_coalesced_reads(&self) -> bool {
        false
    }
    /// Stream without whole-object buffering. Returning a receipt means durable and readable.
    /// Same ID and different content must conflict, including after restarting the service.
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        self.prepare_with_size(dataset, operation, input)
            .map(|prepared| prepared.receipt)
    }
    /// Same durable preparation, carrying the writer's exact stored payload total.
    fn prepare_with_size(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedBlob>;
    /// Validate the range with checked arithmetic; never return truncated/corrupt success.
    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()>;
    /// Only authenticated coordinator decisions may reach this internal port.
    /// Repeated decisions are idempotent; PENDING never authorizes reclamation.
    fn apply_decision(&self, decision: &OperationDecision) -> Result<()>;
    /// Synchronously reclaim an unshared committed receipt's manifest blocks and release its
    /// referenced slab extents once all metadata roots pointing to `receipt` have been deleted.
    fn reclaim_receipt(&self, _receipt: &PreparedReceipt) -> Result<()> {
        Ok(())
    }
}

#[cfg(feature = "files")]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileProperty {
    pub namespace: String,
    pub name: String,
    pub value: Vec<u8>,
}
