//! Durable commit-time S3 object-event outbox contracts, keyspace encoding, sequencing,
//! and shared bucket notification matching/payload builders.
#![forbid(unsafe_code)]

pub mod codec;
pub mod notification;

pub use codec::{decode_s3_object_event, encode_s3_object_event};
pub use notification::{
    BucketNotificationConfig, BucketNotificationRule, EventRequestContext,
    FunctionNotificationRule, FunctionS3EventInput, build_function_s3_event_record_json,
    build_function_s3_event_record_json_from, build_s3_event_record_json, function_rule_matches,
    rule_matches,
};

use crate::branch::BRANCH_ENVELOPE_PREFIX;
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    sync::Arc,
};

pub use crate::storage::{S3_EVENT_CURSOR_PREFIX, S3_EVENT_KEY_PREFIX};

/// Peer mTLS endpoint for enqueuing a committed S3 event in Function.
pub const FUNCTION_S3_EVENT_INVOKE_PATH: &str = "/v1/internal/function/s3-event/invoke";

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionS3EventInvocation {
    pub function_arn: String,
    pub bucket: String,
    pub source_account: Option<String>,
    pub payload_json: String,
}

impl FunctionS3EventInvocation {
    pub fn source_bucket_arn(&self) -> String {
        crate::authz::Arn::s3_bucket(&self.bucket).to_gamja_arn()
    }
}

/// Canonical per-shard dispatcher subscriber ID for S3 -> Function (`gw-function`) triggers.
pub const S3_EVENT_SUBSCRIBER_FUNCTION: &str = "function-trigger";

/// Canonical per-shard dispatcher subscriber ID for S3 -> Auto-RAG ingestion.
pub const S3_EVENT_SUBSCRIBER_AUTO_RAG: &str = "auto-rag";

/// Subscriber for the Controller outbox used by webhook and SSE consumers.
pub const S3_EVENT_SUBSCRIBER_CONTROLLER: &str = "controller";

/// Canonical list of all per-shard S3 object-event dispatcher subscribers.
pub const S3_EVENT_SUBSCRIBERS: &[&str] = &[
    S3_EVENT_SUBSCRIBER_FUNCTION,
    S3_EVENT_SUBSCRIBER_AUTO_RAG,
    S3_EVENT_SUBSCRIBER_CONTROLLER,
];

/// Maximum number of outbox events scanned and dispatched per batch per shard.
pub const S3_EVENT_DISPATCH_BATCH_MAX: usize = 256;

/// Retention window (24 hours) after which unacknowledged outbox events expire and are pruned.
pub const S3_EVENT_RETENTION_MS: u64 = 24 * 60 * 60 * 1_000;

/// Default principal recorded when no authenticated caller principal is bound on the commit thread.
pub const DEFAULT_S3_EVENT_PRINCIPAL: &str = "gamja:s3";

/// Specific `ObjectCreated:*` mutation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectCreatedKind {
    Put,
    Copy,
    CompleteMultipartUpload,
}

impl ObjectCreatedKind {
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Copy => "copy",
            Self::CompleteMultipartUpload => "complete-multipart-upload",
        }
    }

    pub fn from_wire_name(value: &str) -> Result<Self> {
        match value {
            "put" => Ok(Self::Put),
            "copy" => Ok(Self::Copy),
            "complete-multipart-upload" => Ok(Self::CompleteMultipartUpload),
            _ => Err(Error::InvalidArgument("invalid S3 publication kind".into())),
        }
    }

    pub fn tag(self) -> u8 {
        codec::event_kind_to_tag(S3ObjectEventKind::ObjectCreated(self))
    }

    pub fn from_tag(tag: u8) -> Result<Self> {
        match codec::tag_to_event_kind(tag)? {
            S3ObjectEventKind::ObjectCreated(kind) => Ok(kind),
            S3ObjectEventKind::ObjectRemoved(_) => {
                Err(Error::corruption("expected S3 creation kind"))
            }
        }
    }
}

thread_local! {
    static PUBLICATION_OWNER: RefCell<S3EventOwner> = const { RefCell::new(S3EventOwner::Unverified) };
    static PUBLICATION_KIND: Cell<Option<ObjectCreatedKind>> = const { Cell::new(None) };
}

/// Capture the S3 operation at a trusted object publication boundary.
pub fn publication_kind() -> Option<ObjectCreatedKind> {
    PUBLICATION_KIND.get()
}

/// Carry the protocol's operation through synchronous object service delegation.
pub fn with_publication_kind<T>(kind: Option<ObjectCreatedKind>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<ObjectCreatedKind>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PUBLICATION_KIND.set(self.0);
        }
    }
    let _restore = Restore(PUBLICATION_KIND.replace(kind));
    f()
}

/// The bucket owner verified at publication, with the generation used by notification rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum S3EventOwner {
    #[default]
    Unverified,
    Verified {
        namespace: String,
        bucket_generation: String,
    },
}

pub fn publication_owner() -> S3EventOwner {
    PUBLICATION_OWNER.with(|owner| owner.borrow().clone())
}

pub fn with_publication_owner<T>(owner: S3EventOwner, f: impl FnOnce() -> T) -> T {
    struct Restore(S3EventOwner);
    impl Drop for Restore {
        fn drop(&mut self) {
            PUBLICATION_OWNER.replace(std::mem::take(&mut self.0));
        }
    }
    let _restore = Restore(PUBLICATION_OWNER.replace(owner));
    f()
}

/// Specific `ObjectRemoved:*` mutation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectRemovedKind {
    Delete,
    DeleteMarkerCreated,
}

/// Canonical S3 object lifecycle event classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum S3ObjectEventKind {
    ObjectCreated(ObjectCreatedKind),
    ObjectRemoved(ObjectRemovedKind),
}

impl S3ObjectEventKind {
    /// AWS S3 event name (`s3:ObjectCreated:Put`, `s3:ObjectRemoved:Delete`, ...).
    pub const fn as_s3_event_name(self) -> &'static str {
        match self {
            Self::ObjectCreated(ObjectCreatedKind::Put) => "s3:ObjectCreated:Put",
            Self::ObjectCreated(ObjectCreatedKind::Copy) => "s3:ObjectCreated:Copy",
            Self::ObjectCreated(ObjectCreatedKind::CompleteMultipartUpload) => {
                "s3:ObjectCreated:CompleteMultipartUpload"
            }
            Self::ObjectRemoved(ObjectRemovedKind::Delete) => "s3:ObjectRemoved:Delete",
            Self::ObjectRemoved(ObjectRemovedKind::DeleteMarkerCreated) => {
                "s3:ObjectRemoved:DeleteMarkerCreated"
            }
        }
    }

    pub const fn is_created(self) -> bool {
        matches!(self, Self::ObjectCreated(_))
    }

    pub const fn is_removed(self) -> bool {
        matches!(self, Self::ObjectRemoved(_))
    }
}

/// Authenticated S3 source captured before approval and retained in the journal descriptor.
#[derive(Debug)]
pub struct S3EventPublicationSource {
    pub kind: ObjectCreatedKind,
    pub bucket: String,
    pub principal: String,
    pub owner: S3EventOwner,
}

/// Durable S3 object mutation record written atomically with the object publication record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3ObjectEvent {
    pub seq: u64,
    pub dataset: DatasetId,
    pub bucket: String,
    pub key: String,
    pub version_id: Option<String>,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub size: u64,
    pub event: S3ObjectEventKind,
    pub principal: String,
    pub owner: S3EventOwner,
    pub at_ms: u64,
}

impl S3ObjectEvent {
    /// Convert this durable S3 outbox event into a canonical `CloudEvent` for Auto-RAG ingestion.
    #[cfg(feature = "control")]
    pub fn to_cloud_event(&self) -> Result<crate::events::CloudEvent> {
        use crate::events::{CloudEvent, EventSeverity, MAX_EVENT_FIELD_BYTES, data_plane_events};
        use model::text::truncate_utf8_owned;

        let event_id = format!(
            "s3-evt-{}-{:013}-{:06}",
            self.dataset.0, self.at_ms, self.seq
        );
        let subject = truncate_utf8_owned(
            &format!("{}/{}", self.bucket, self.key),
            MAX_EVENT_FIELD_BYTES,
        );
        let (event_type, data) = match self.event {
            S3ObjectEventKind::ObjectCreated(_) => (
                data_plane_events::OBJECT_CREATED,
                serde_json::json!({
                    "bucket": self.bucket,
                    "key": self.key,
                    "dataset_id": self.dataset.0,
                    "size": self.size,
                    "etag": self.etag,
                    "content_type": self.content_type,
                    "version_id": self.version_id,
                    "principal": self.principal,
                }),
            ),
            S3ObjectEventKind::ObjectRemoved(_) => (
                data_plane_events::OBJECT_DELETED,
                serde_json::json!({
                    "bucket": self.bucket,
                    "key": self.key,
                    "dataset_id": self.dataset.0,
                    "version_id": self.version_id,
                    "principal": self.principal,
                }),
            ),
        };
        let cloud_event = CloudEvent::new(
            event_id,
            "gamja/gw-s3",
            event_type,
            self.at_ms,
            subject,
            EventSeverity::Info,
            data,
        );
        cloud_event.validate()?;
        Ok(cloud_event)
    }
}

/// Returns `true` when `key` is a user-visible S3 object key eligible for outbox emission.
pub fn should_emit_s3_event_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with(BRANCH_ENVELOPE_PREFIX) {
        return false;
    }
    if key.is_ascii() {
        return key.as_bytes().iter().all(|&b| b >= 0x20 && b != 0x7f);
    }
    !key.chars().any(char::is_control)
}

/// Encode the durable outbox KV key `\x82s3evt/<seq:020>`.
pub fn encode_s3_event_key(seq: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(S3_EVENT_KEY_PREFIX.len() + 20);
    out.extend_from_slice(S3_EVENT_KEY_PREFIX);
    out.extend_from_slice(format!("{seq:020}").as_bytes());
    out
}

/// Decode a durable outbox KV key `\x82s3evt/<seq:020>` back to its sequence number.
pub fn decode_s3_event_key(raw: &[u8]) -> Option<u64> {
    let suffix = raw.strip_prefix(S3_EVENT_KEY_PREFIX)?;
    if suffix.len() != 20 || !suffix.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(suffix).ok()?.parse::<u64>().ok()
}

/// Encode a durable per-shard subscriber cursor key `\x82s3evt_cursor/<subscriber>`.
pub fn encode_s3_event_cursor_key(subscriber: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(S3_EVENT_CURSOR_PREFIX.len() + subscriber.len());
    out.extend_from_slice(S3_EVENT_CURSOR_PREFIX);
    out.extend_from_slice(subscriber.as_bytes());
    out
}

/// Decode a durable per-shard subscriber cursor key `\x82s3evt_cursor/<subscriber>`.
pub fn decode_s3_event_cursor_key(raw: &[u8]) -> Option<&str> {
    let suffix = raw.strip_prefix(S3_EVENT_CURSOR_PREFIX)?;
    let name = std::str::from_utf8(suffix).ok()?;
    (!name.is_empty()).then_some(name)
}

/// Encode a durable subscriber cursor value (`seq` as 8-byte big-endian `u64`).
pub const fn encode_s3_event_cursor_value(seq: u64) -> [u8; 8] {
    seq.to_be_bytes()
}

/// Decode a durable subscriber cursor value.
pub fn decode_s3_event_cursor_value(raw: &[u8]) -> Result<u64> {
    if raw.len() != 8 {
        return Err(Error::corruption("invalid S3 event cursor value length"));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(raw);
    Ok(u64::from_be_bytes(buf))
}

/// Lock-free commit-time lookup used by `MetadataStore` to decide whether a bucket's dataset
/// currently has at least one active subscriber (Function notification or Auto-RAG policy).
///
/// Buckets returning `None` write zero `\x82s3evt/` keys on object mutations.
pub trait S3EventSubscriberLookup: Send + Sync {
    /// Return the bucket name when `dataset` has at least one active S3 event subscriber.
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>>;

    /// Return the authenticated caller principal bound on the current thread, if any.
    fn current_principal(&self) -> Option<String> {
        None
    }

    /// Refresh the backing subscriber snapshot on role transition (e.g. Follower -> Primary).
    fn refresh(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
struct SequencerState {
    next: u64,
    in_flight: BTreeSet<u64>,
}

/// Per-shard monotonic sequence allocator tracking in-flight uncommitted outbox writes.
///
/// A dispatcher that reads [`Self::safe_upper_bound`] **before** taking a `volume::Snapshot`
/// is guaranteed to see every committed `\x82s3evt/<seq:020>` entry with `seq < upper`,
/// preventing out-of-order concurrent commits from ever being skipped past a subscriber cursor.
#[derive(Debug)]
pub struct S3EventSequencer {
    state: Mutex<SequencerState>,
}

impl S3EventSequencer {
    /// Create a new sequencer starting at `initial_next.max(1)`.
    pub fn new(initial_next: u64) -> Self {
        Self {
            state: Mutex::new(SequencerState {
                next: initial_next.max(1),
                in_flight: BTreeSet::new(),
            }),
        }
    }

    /// Ensure the next allocated sequence is at least `min_next`.
    pub fn advance_at_least(&self, min_next: u64) {
        let mut g = self.state.lock();
        if min_next > g.next {
            g.next = min_next;
        }
    }

    /// Allocate the next monotonic sequence number and hold it in-flight until the returned
    /// [`S3EventSeqGuard`] is dropped (strictly after the KV transaction commits or aborts).
    pub fn allocate(self: &Arc<Self>) -> Result<S3EventSeqGuard> {
        let mut g = self.state.lock();
        let seq = g.next;
        g.next = seq
            .checked_add(1)
            .ok_or_else(|| Error::conflict("S3 outbox sequence exhausted"))?;
        g.in_flight.insert(seq);
        Ok(S3EventSeqGuard {
            sequencer: Arc::clone(self),
            seq,
        })
    }

    /// Exclusive upper bound (`seq < upper`) guaranteed to contain no uncommitted in-flight writes.
    pub fn safe_upper_bound(&self) -> u64 {
        let g = self.state.lock();
        g.in_flight.first().copied().unwrap_or(g.next)
    }
}

/// RAII guard holding an allocated S3 event sequence in-flight until commit/abort completes.
#[derive(Debug)]
pub struct S3EventSeqGuard {
    sequencer: Arc<S3EventSequencer>,
    seq: u64,
}

impl S3EventSeqGuard {
    pub const fn seq(&self) -> u64 {
        self.seq
    }
}

impl Drop for S3EventSeqGuard {
    fn drop(&mut self) {
        self.sequencer.state.lock().in_flight.remove(&self.seq);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_key_and_cursor_key_round_trip_and_order() {
        let k1 = encode_s3_event_key(1);
        let k2 = encode_s3_event_key(42);
        let k3 = encode_s3_event_key(u64::MAX);
        assert!(k1 < k2 && k2 < k3);
        assert_eq!(decode_s3_event_key(&k1), Some(1));
        assert_eq!(decode_s3_event_key(&k2), Some(42));
        assert_eq!(decode_s3_event_key(&k3), Some(u64::MAX));
        assert_eq!(decode_s3_event_key(b"\x82s3evt/short"), None);

        let ck = encode_s3_event_cursor_key(S3_EVENT_SUBSCRIBER_FUNCTION);
        assert_eq!(
            decode_s3_event_cursor_key(&ck),
            Some(S3_EVENT_SUBSCRIBER_FUNCTION)
        );
        let cv = encode_s3_event_cursor_value(99);
        assert_eq!(decode_s3_event_cursor_value(&cv).unwrap(), 99);
        assert!(decode_s3_event_cursor_value(&[1, 2, 3]).is_err());
    }

    #[test]
    fn sequencer_blocks_safe_upper_bound_while_lower_seq_is_in_flight() {
        let seq = Arc::new(S3EventSequencer::new(1));
        assert_eq!(seq.safe_upper_bound(), 1);
        let g1 = seq.allocate().unwrap();
        let g2 = seq.allocate().unwrap();
        assert_eq!(g1.seq(), 1);
        assert_eq!(g2.seq(), 2);
        // Even if g2 commits before g1, safe_upper_bound stays at 1 until g1 drops.
        drop(g2);
        assert_eq!(seq.safe_upper_bound(), 1);
        drop(g1);
        assert_eq!(seq.safe_upper_bound(), 3);
    }
}
