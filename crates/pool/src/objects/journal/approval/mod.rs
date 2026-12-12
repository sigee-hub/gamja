//! Bounded S3 PUT preparation, publication and typed checkpoint staging.
mod view;
pub use view::View;

use super::{
    entry::{self, DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash},
    validate_key,
};
use crate::{
    Pool,
    approval::{Footprint, ObjectKey, Resource},
    blob::{MAX_SMALL_BYTES, MaterializedGuard, journal},
    storage::check_condition,
};
use bytes::Bytes;
use contracts::s3_events::{S3EventPublicationSource, S3EventSeqGuard};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCommit, ObjectCondition, ObjectInfo,
    ObjectReference, OperationId, PreparedReceipt, Result,
    cdc::{FastCdcParams, Sketch, slice_with_super_features},
    validate_meta,
};
use std::sync::Arc;
use volume::{
    Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, BatchPublication, Decision, Payload},
    },
};

/// The ingress path can register the exact key before it has the body.
pub struct Request {
    dataset: DatasetId,
    key: ObjectKey,
    condition: ObjectCondition,
    metadata: Vec<u8>,
    source: Option<S3EventPublicationSource>,
    store: [u8; 16],
    _memory: MemoryLease,
}

impl Request {
    pub fn new(
        pool: &Pool,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
    ) -> Result<Self> {
        validate_key(&key)?;
        validate_meta(&metadata)?;
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
        let source = pool.metadata.s3_event_publication_source(dataset, &key)?;
        let source_bytes = source
            .as_ref()
            .map_or(0, |s| s.bucket.capacity() + s.principal.capacity());
        let memory = pool
            .store
            .reserve_memory(metadata.capacity() + source_bytes)?;
        Ok(Self {
            dataset,
            key: ObjectKey::new(&pool.store, key)?,
            condition,
            metadata,
            source,
            store: pool.store.id(),
            _memory: memory,
        })
    }

    pub fn footprint(&self) -> Footprint {
        Footprint::Single([Access {
            resource: Resource::Object(self.dataset.0, self.key.clone()),
            start: 0,
            end: 1,
            write: true,
        }])
    }

    /// Slice and write object chunks directly into `SlabFabric` before acquiring a proof lane.
    pub fn prepare(self, pool: &Pool, body: &Bytes) -> Result<Mutation> {
        if self.store != pool.store.id() {
            return Err(Error::Conflict(
                "object request belongs to another Store".into(),
            ));
        }
        let body_bytes = body.as_ref();
        if body_bytes.len() > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
        }
        let _active = pool.blob.enter()?;
        let mut slices: Vec<(&[u8], Sketch)> = Vec::new();
        slice_with_super_features(body_bytes, FastCdcParams::DEFAULT, |raw, sketch| {
            slices.push((raw, sketch));
            Ok(())
        })?;
        let content_hash = match slices.as_slice() {
            [(single, _)] if single.len() == body_bytes.len() => ChunkId::from_bytes(single),
            _ => ChunkId::from_bytes(body_bytes),
        };
        let logical_bytes = body_bytes.len() as u64;
        let ptrs = if slices.is_empty() {
            Vec::new()
        } else {
            pool.blob.slab().put_batch(&slices)?
        };
        let staging = MaterializedGuard::new(Arc::clone(pool.blob.slab()), ptrs);
        Ok(Mutation {
            target: self,
            content_hash,
            logical_bytes,
            staging,
        })
    }
}

pub struct Mutation {
    target: Request,
    content_hash: ChunkId,
    logical_bytes: u64,
    staging: MaterializedGuard,
}

/// Validated S3 PUT split into staging buffers and projection context for group commit.
pub struct PreparedStage {
    descriptor: Vec<u8>,
    encoded: [u8; Decision::HEADER_BYTES + MUTATION_BYTES],
    epoch: u64,
    _memory: MemoryLease,
}

pub struct PreparedContext {
    object: Option<model::PutOutcome>,
    staging: MaterializedGuard,
}

impl PreparedStage {
    pub fn batch_parts(
        &mut self,
    ) -> (
        u64,
        &mut [u8],
        &[u8],
        impl Iterator<Item = &[u8]> + Clone + '_,
    ) {
        (
            self.epoch,
            &mut self.encoded,
            &self.descriptor,
            std::iter::empty::<&[u8]>(),
        )
    }
}

impl PreparedContext {
    pub fn project(&self, view: &View, payload: Payload<'_>, record: &Record) -> Result<()> {
        view.project(payload, record, Decision::decode(record)?)?;
        self.staging.disarm();
        Ok(())
    }

    pub fn take_object(&mut self) -> Result<model::PutOutcome> {
        self.object
            .take()
            .ok_or_else(|| Error::Conflict("S3 approval result already consumed".into()))
    }
}

impl Mutation {
    /// Phase 1: check object condition and `validate_epoch` BEFORE deriving `operation_id`
    /// at `survivor_offset` so rejected items never skew sibling sequence identities.
    pub fn prepare_batch(
        self,
        pool: &Pool,
        view: &View,
        publication: &BatchPublication<'_>,
        survivor_offset: usize,
        validate_epoch: impl FnOnce() -> Result<u64>,
    ) -> Result<(PreparedStage, PreparedContext)> {
        let target = &self.target;
        if !publication.belongs_to(&pool.store)
            || !view.belongs_to(pool)
            || target.store != pool.store.id()
        {
            return Err(Error::Conflict(
                "S3 request requires this Store's shared approval view".into(),
            ));
        }
        let key = target.key.as_str();
        let current = match view.head(pool, target.dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        check_condition(target.condition, current.as_ref())?;
        let prev_size = current.as_ref().map_or(0, |object| object.size);
        let generation = current
            .as_ref()
            .map_or(0, |object| object.generation)
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("namespace generation exhausted".into()))?;
        drop(current);
        let delta = contracts::ops::signed_usage_delta(self.logical_bytes, prev_size);
        kv::check_guarded_u64_delta_preflight(
            &pool.store,
            &contracts::ops::quota_dataset_bytes_key(target.dataset),
            contracts::ops::QUOTA_BASELINE_READY_KEY,
            delta,
        )?;
        let epoch = validate_epoch()?;
        let receipt = PreparedReceipt {
            dataset_id: target.dataset,
            operation_id: OperationId(publication.operation_id(survivor_offset, 0)?),
            content_hash: self.content_hash,
            logical_bytes: self.logical_bytes,
        };
        let memory = pool.store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let object = ObjectInfo::committed(
            ObjectCommit::applied(CommittedObject {
                dataset_id: target.dataset,
                key: key.to_owned(),
                generation,
                receipt: receipt.clone(),
            }),
            target.metadata.clone(),
        )?;
        let descriptor = encode_descriptor(&object, self.staging.ptrs(), target.source.as_ref())?;
        let cost = checkpoint_cost(
            pool,
            &object,
            &receipt,
            self.staging.ptrs().len(),
            target.source.as_ref(),
        )?;
        if !cost.fits(pool.store.limits().write_limit()) {
            return Err(volume::journal::approval::ApprovalJournal::request_unfit(
                "S3",
            ));
        }

        let mut encoded = [0; Decision::HEADER_BYTES + MUTATION_BYTES];
        encoded[Decision::HEADER_BYTES..].copy_from_slice(&Entry::mutation(
            key_hash(target.dataset, key),
            &descriptor,
        )?);
        Ok((
            PreparedStage {
                descriptor,
                encoded,
                epoch,
                _memory: memory,
            },
            PreparedContext {
                object: Some(model::PutOutcome::Committed {
                    info: object,
                    stored_bytes: crate::blob::stored_bytes(self.staging.ptrs()),
                }),
                staging: self.staging,
            },
        ))
    }
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(super::OBJ2_MAGIC)
}

fn checkpoint_cost(
    pool: &Pool,
    object: &ObjectInfo,
    receipt: &PreparedReceipt,
    ptr_count: usize,
    source: Option<&S3EventPublicationSource>,
) -> Result<WriteCost> {
    let (registry, object_cost) = pool.metadata.checkpoint_object_cost(object, source)?;
    Ok(registry
        + object_cost
        + journal::checkpoint_cost(receipt, ptr_count)
        + journal::checkpoint_counter_cost(object.dataset_id)
        + WriteCost {
            operations: 4,
            bytes: 320,
        })
}

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    event_guards: &mut Vec<S3EventSeqGuard>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(&pool.store) {
        return Err(Error::corruption(
            "S3 checkpoint received proof from another Store",
        ));
    }
    let (_, description) = describe(&pool.store, &payload, record, &decision)?;
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(Error::corruption("S3 approval has no Blob receipt"));
    };
    let cost = checkpoint_cost(
        pool,
        &description.object,
        receipt,
        description.ptrs.len(),
        description.source.as_ref(),
    )?;
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    pool.metadata
        .stage_native_object(
            tx,
            &description.object,
            description.source.as_ref(),
            event_guards,
            |raw| {
                pool.blob
                    .checkpoint_extents_in(raw, receipt, &description.ptrs)
            },
        )
        .map(|tx| (tx, true))
}

fn describe(
    store: &volume::Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<(Entry, entry::Descriptor)> {
    let entry = Entry::decode_shared(record, decision.mutation)?;
    let description = entry.describe_with(store, |out| payload.read_part(0, out))?;
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(Error::corruption("S3 approval has no Blob identity"));
    };
    if receipt.operation_id != OperationId(payload.operation_id_for(decision, 0)) {
        return Err(Error::corruption(
            "S3 approval operation differs from its lane",
        ));
    }
    Ok((entry, description))
}

#[cfg(test)]
mod tests;
