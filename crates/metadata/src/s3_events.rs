//! Durable commit-time S3 object-event outbox hook for [`MetadataStore`].
//!
//! Stages `\x82s3evt/<seq:020>` entries inside the exact same `kv::WriteTransaction` as object
//! publication, native clone/compose, approval checkpoint, or delete — zero extra transaction,
//! zero second commit, zero extra fsync. Buckets without active subscribers write zero keys.

use crate::MetadataStore;
use contracts::{
    object_meta,
    s3_events::{
        DEFAULT_S3_EVENT_PRINCIPAL, ObjectCreatedKind, ObjectRemovedKind, S3_EVENT_CURSOR_PREFIX,
        S3_EVENT_KEY_PREFIX, S3EventPublicationSource, S3EventSeqGuard, S3EventSequencer,
        S3EventSubscriberLookup, S3ObjectEvent, S3ObjectEventKind, decode_s3_event_cursor_value,
        decode_s3_event_key, encode_s3_event_key, encode_s3_object_event, should_emit_s3_event_key,
    },
};
use model::{CommittedObject, DatasetId, Error, Result, time::now_ms};
use std::sync::{Arc, OnceLock};

/// Per-`MetadataStore` durable S3 object-event outbox state.
pub(crate) struct S3EventOutboxState {
    subscribers: OnceLock<Arc<dyn S3EventSubscriberLookup>>,
    sequencer: Arc<S3EventSequencer>,
}

impl S3EventOutboxState {
    pub(crate) fn new(initial_next_seq: u64) -> Self {
        Self {
            subscribers: OnceLock::new(),
            sequencer: Arc::new(S3EventSequencer::new(initial_next_seq)),
        }
    }

    pub(crate) fn recover_from_store(store: &volume::Store) -> Result<Self> {
        Ok(Self::new(recover_next_sequence(store)?))
    }

    pub(crate) fn attach_subscribers(&self, lookup: Arc<dyn S3EventSubscriberLookup>) {
        let _ = self.subscribers.set(lookup);
    }

    pub(crate) fn sequencer(&self) -> Arc<S3EventSequencer> {
        Arc::clone(&self.sequencer)
    }

    pub(crate) fn subscribed_bucket(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        match self.subscribers.get() {
            Some(lookup) => lookup.subscribed_bucket_name(dataset),
            None => Ok(None),
        }
    }

    pub(crate) fn current_principal(&self) -> String {
        self.subscribers
            .get()
            .and_then(|s| s.current_principal())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_S3_EVENT_PRINCIPAL.to_owned())
    }
}

fn recover_next_sequence(store: &volume::Store) -> Result<u64> {
    let snapshot = store.snapshot()?;
    // Sequence keys have a fixed-width decimal suffix, so a reverse seek reads the maximum.
    let newest = snapshot.scan_prefix_bounded(
        S3_EVENT_KEY_PREFIX,
        None,
        std::ops::Bound::Unbounded,
        true,
        1,
    )?;
    let mut max_seq = match newest.entries.first() {
        Some((key, _)) => decode_s3_event_key(key)
            .ok_or_else(|| Error::corruption("invalid S3 object-event outbox key"))?,
        None => 0,
    };
    for entry in snapshot.scan_prefix_iter(S3_EVENT_CURSOR_PREFIX, 64) {
        let (_, val) = entry?;
        max_seq = max_seq.max(decode_s3_event_cursor_value(val.as_slice())?);
    }
    max_seq
        .checked_add(1)
        .ok_or_else(|| Error::conflict("S3 outbox sequence exhausted"))
}

fn object_event_metadata(
    application_metadata: &[u8],
    content_hash: &[u8; 32],
) -> (Option<String>, Option<String>) {
    let metadata = object_meta::decode(application_metadata).ok().flatten();
    let (etag, content_type) = metadata
        .map(|meta| {
            let content_type = model::text::truncate_utf8_owned(
                &meta.content_type,
                contracts::s3_events::codec::MAX_CONTENT_TYPE_BYTES,
            );
            (Some(meta.etag), Some(content_type))
        })
        .unwrap_or_default();
    let etag = etag
        .filter(|etag| !etag.is_empty())
        .or_else(|| Some(model::hex::encode(content_hash)));
    (etag, content_type)
}

impl MetadataStore {
    /// Attach the per-node subscriber lookup so subscribed user buckets emit durable `\x82s3evt/`
    /// records atomically with every object publication, clone/compose, checkpoint, or delete.
    pub fn attach_s3_event_subscribers(&self, lookup: Arc<dyn S3EventSubscriberLookup>) {
        self.s3_events.attach_subscribers(lookup);
    }

    /// Return this shard's monotonic [`S3EventSequencer`] for safe dispatcher upper-bound snapshots.
    pub fn s3_event_sequencer(&self) -> Arc<S3EventSequencer> {
        self.s3_events.sequencer()
    }

    /// Incorporate the durable outbox frontier before the runtime grants Primary authority.
    pub fn reconcile_s3_event_sequence(&self) -> Result<()> {
        let next = recover_next_sequence(&self.database.raw_store())?;
        self.s3_events.sequencer.advance_at_least(next);
        Ok(())
    }

    /// Capture the source before submitting an object approval.
    pub fn s3_event_publication_source(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Result<Option<S3EventPublicationSource>> {
        self.capture_s3_created_source(
            dataset,
            key,
            contracts::s3_events::publication_kind().unwrap_or(ObjectCreatedKind::Put),
        )
    }

    fn capture_s3_created_source(
        &self,
        dataset: DatasetId,
        key: &str,
        kind: ObjectCreatedKind,
    ) -> Result<Option<S3EventPublicationSource>> {
        if !should_emit_s3_event_key(key) {
            return Ok(None);
        }
        Ok(self
            .s3_events
            .subscribed_bucket(dataset)?
            .map(|bucket| S3EventPublicationSource {
                kind,
                bucket: bucket.to_string(),
                owner: contracts::s3_events::publication_owner(),
                principal: self.s3_events.current_principal(),
            }))
    }

    /// Stage a durable event when the object's dataset has an active subscriber.
    pub(crate) fn stage_s3_created_event_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        object: &CommittedObject,
        application_metadata: &[u8],
        kind: ObjectCreatedKind,
    ) -> Result<Option<S3EventSeqGuard>> {
        let Some(source) = self.capture_s3_created_source(object.dataset_id, &object.key, kind)?
        else {
            return Ok(None);
        };
        self.stage_s3_creation(
            tx,
            &object.receipt,
            &object.key,
            application_metadata,
            &source,
        )
        .map(Some)
    }

    /// Use the same event representation for synchronous publications and approval replay.
    /// The caller retains the sequence guard until its transaction settles.
    pub(crate) fn stage_s3_creation(
        &self,
        tx: &kv::WriteTransaction<'_>,
        receipt: &model::PreparedReceipt,
        key: &str,
        application_metadata: &[u8],
        source: &S3EventPublicationSource,
    ) -> Result<S3EventSeqGuard> {
        let guard = self.s3_events.sequencer.allocate()?;
        let (etag, content_type) =
            object_event_metadata(application_metadata, &receipt.content_hash.0);
        stage_event(
            tx,
            S3ObjectEvent {
                seq: guard.seq(),
                dataset: receipt.dataset_id,
                bucket: source.bucket.clone(),
                key: key.to_owned(),
                version_id: None,
                etag,
                content_type,
                size: receipt.logical_bytes,
                event: S3ObjectEventKind::ObjectCreated(source.kind),
                owner: source.owner.clone(),
                principal: source.principal.clone(),
                at_ms: now_ms(),
            },
        )?;
        Ok(guard)
    }

    /// Stage a durable `ObjectRemoved` event in `tx` when `dataset` has an active subscriber.
    ///
    /// Returns an [`S3EventSeqGuard`] that the caller MUST keep alive until `tx.commit_checked()`
    /// has returned.
    pub(crate) fn stage_s3_removed_event_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        dataset: DatasetId,
        key: &str,
        kind: ObjectRemovedKind,
    ) -> Result<Option<S3EventSeqGuard>> {
        if !should_emit_s3_event_key(key) {
            return Ok(None);
        }
        let Some(bucket) = self.s3_events.subscribed_bucket(dataset)? else {
            return Ok(None);
        };
        let guard = self.s3_events.sequencer.allocate()?;
        stage_event(
            tx,
            S3ObjectEvent {
                seq: guard.seq(),
                dataset,
                bucket: bucket.as_ref().to_owned(),
                key: key.to_owned(),
                version_id: None,
                etag: None,
                content_type: None,
                size: 0,
                event: S3ObjectEventKind::ObjectRemoved(kind),
                owner: contracts::s3_events::publication_owner(),
                principal: self.s3_events.current_principal(),
                at_ms: now_ms(),
            },
        )?;
        Ok(Some(guard))
    }
}

fn stage_event(tx: &kv::WriteTransaction<'_>, event: S3ObjectEvent) -> Result<()> {
    let key = encode_s3_event_key(event.seq);
    let value = encode_s3_object_event(&event)?;
    tx.with_raw_kv(|raw| raw.put(&key, &value))
}
