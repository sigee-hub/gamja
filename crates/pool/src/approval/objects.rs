//! User `ObjectService` / `ObjectPublication` / `ObjectCloning` over shared `Runtime`.
use super::Runtime;
use bytes::Bytes;
use contracts::{
    NamespacePort, ObjectCloning, ObjectPublication, ObjectService,
    frames::{FrameSink, VerifiedFrameSource},
    puts::{BufferedPut, PutPreparation, VerifiedBufferedPut},
    s3_events::{ObjectCreatedKind, publication_kind},
    shard::ReadReply,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Cursor, Read, Write},
    sync::Arc,
};

impl Runtime {
    /// Ordinary user PUTs up to 1 MiB route through the shared approval journal.
    pub fn user_objects(self: &Arc<Self>) -> Arc<dyn ObjectService> {
        let service: Arc<dyn ObjectService> = Arc::new(SharedObjects {
            runtime: self.clone(),
        });
        Arc::new(crate::protocol::UserObjects(service))
    }
}

struct SharedObjects {
    runtime: Arc<Runtime>,
}

impl SharedObjects {
    fn native_objects(&self) -> crate::objects::SmallObjects {
        let pool = &self.runtime.bound.pool;
        crate::objects::SmallObjects::new(
            pool.objects.clone(),
            pool.metadata.clone(),
            pool.blob.clone(),
            crate::blob::MAX_SMALL_BYTES,
        )
    }

    fn check_put(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<()> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        crate::objects::journal::validate_key(key)?;
        if condition == ObjectCondition::Any {
            return Ok(());
        }
        let current = match self.runtime.head_object(dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        crate::storage::check_condition(condition, current.as_ref())
    }

    fn put_small(
        &self,
        dataset: DatasetId,
        key: &str,
        body: Bytes,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        if publication_kind() == Some(ObjectCreatedKind::Copy) {
            // A streamed Copy must publish its namespace entry and outbox record before it
            // returns, just like a native clone. The PUT journal publishes at checkpoint.
            self.runtime.require_writable()?;
            let footprint = self.runtime.object_footprint(dataset, key)?;
            let _barrier = self.runtime.enter_barrier(footprint)?;
            self.runtime.settle_pending(|| {
                self.runtime
                    .bound
                    .shared
                    .objects
                    .has_pending_key(dataset, key)
            })?;
            return self
                .native_objects()
                .put_object_bytes(dataset, key, &body, condition, metadata);
        }

        for attempt in 0..3 {
            let completion = self
                .runtime
                .admit_put_internal(
                    dataset,
                    key.to_owned(),
                    condition,
                    metadata.to_vec(),
                    None,
                    0,
                )?
                .submit(&body, || Ok(1))?;
            match completion.blocking_wait_object() {
                Ok(object) => return Ok(object),
                Err(ref error) if attempt < 2 && crate::blob::gc::is_chunk_retired(error) => {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(crate::blob::gc::ChunkRetired::RetryExhausted.into())
    }

    fn put_streaming(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.runtime.require_writable()?;
        contracts::object_meta::validate_application_metadata(metadata)?;
        crate::objects::journal::validate_key(key)?;
        let current = match self.runtime.head_object(dataset, key) {
            Ok(object) => Some(object),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        self.runtime.bound.pool.objects.put_object_committing(
            crate::storage::ObjectCommitParams {
                dataset,
                key,
                condition,
                metadata,
                current: current.as_ref(),
            },
            input,
            |namespace, request, receipt| {
                let footprint = self.runtime.object_footprint(dataset, key)?;
                let _barrier = self.runtime.enter_barrier(footprint)?;
                self.runtime.settle_pending(|| {
                    self.runtime
                        .bound
                        .shared
                        .objects
                        .has_pending_key(dataset, key)
                })?;
                namespace.commit_object(request, receipt, condition, metadata)
            },
        )
    }
}

impl ObjectService for SharedObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some((|| {
            self.runtime.require_healthy()?;
            self.runtime
                .bound
                .shared
                .objects
                .open_read(&self.runtime.bound.pool, dataset, key)
        })())
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.runtime.require_healthy().ok()?;
        if self
            .runtime
            .bound
            .shared
            .objects
            .is_pending_reference(object)
            .unwrap_or(true)
        {
            return None;
        }
        self.runtime
            .bound
            .pool
            .objects
            .verified_frames(object)
            .map(|_| self as &dyn VerifiedFrameSource)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.runtime
            .bound
            .pool
            .objects
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.runtime.head_object(dataset, key)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.runtime.require_healthy()?;
        if bytes == 0 || bytes > crate::blob::MAX_SMALL_BYTES {
            return Ok(None);
        }
        let memory = match self.runtime.bound.pool.store.reserve_memory(bytes) {
            Ok(memory) => memory,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(PutPreparation::Buffered(BufferedPut::new(
            self,
            dataset,
            key.to_owned(),
            bytes,
            Box::new(memory),
        ))))
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        self.check_put(dataset, key, condition, metadata)?;
        let (prefix, _memory) = crate::objects::read_bounded_prefix(
            input,
            crate::blob::MAX_SMALL_BYTES,
            &self.runtime.bound.pool.store,
        )?;
        if prefix.len() <= crate::blob::MAX_SMALL_BYTES {
            self.put_small(dataset, key, Bytes::from(prefix), condition, metadata)
        } else {
            self.put_streaming(
                dataset,
                key,
                &mut Cursor::new(prefix).chain(input),
                condition,
                metadata,
            )
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        mut bytes: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        self.check_put(dataset, key, condition, metadata)?;
        if bytes.len() > crate::blob::MAX_SMALL_BYTES {
            return self.put_streaming(dataset, key, &mut bytes, condition, metadata);
        }
        let _memory = self.runtime.bound.pool.store.reserve_memory(bytes.len())?;
        let body = Bytes::copy_from_slice(bytes);
        self.put_small(dataset, key, body, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        let source = input.as_slice();
        let owned = source.len() <= crate::blob::MAX_SMALL_BYTES
            && input
                .reservation::<volume::budget::MemoryLease>()
                .is_some_and(|lease| {
                    lease.bytes() >= source.len()
                        && self.runtime.bound.pool.store.owns_memory_lease(lease)
                });
        if !owned {
            return self.put_object_bytes(dataset, key, source, condition, metadata);
        }
        self.check_put(dataset, key, condition, metadata)?;
        let bytes = input.into_bytes();
        self.put_small(dataset, key, bytes, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.runtime.bound.shared.objects.get_range(
            &self.runtime.bound.pool,
            object,
            offset,
            length,
            output,
        )
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.runtime.require_writable()?;
        let footprint = self.runtime.object_footprint(dataset, key)?;
        let _barrier = self.runtime.enter_barrier(footprint)?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .objects
                .has_pending_key(dataset, key)
        })?;
        self.runtime
            .bound
            .pool
            .objects
            .delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.runtime.require_healthy()?;
        self.runtime.bound.shared.objects.list_objects(
            &self.runtime.bound.pool,
            dataset,
            prefix,
            after,
            limit,
        )
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, target: &str) -> Result<()> {
        self.runtime.require_writable()?;
        let footprint = self
            .runtime
            .object_pair_footprint(dataset, source, target)?;
        let _barrier = self.runtime.enter_barrier(footprint)?;
        self.runtime.settle_pending(|| {
            let objects = &self.runtime.bound.shared.objects;
            Ok(objects.has_pending_key(dataset, source)?
                || objects.has_pending_key(dataset, target)?)
        })?;
        self.runtime
            .bound
            .pool
            .objects
            .rename_object(dataset, source, target)
    }
}

impl ObjectPublication for SharedObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.runtime.require_healthy()?;
        self.runtime.bound.pool.objects.lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        self.runtime.require_healthy()?;
        self.runtime.bound.pool.objects.put_object_once_committing(
            request,
            input,
            |publication| {
                let footprint = self
                    .runtime
                    .object_footprint(request.dataset_id, &request.key)?;
                let _barrier = self.runtime.enter_barrier(footprint)?;
                self.runtime.settle_pending(|| {
                    self.runtime
                        .bound
                        .shared
                        .objects
                        .has_pending_key(request.dataset_id, &request.key)
                })?;
                publication.reserve_publication(request)
            },
            |publication, upload, receipt| {
                let footprint = self
                    .runtime
                    .object_footprint(request.dataset_id, &request.key)?;
                let _barrier = self.runtime.enter_barrier(footprint)?;
                self.runtime.settle_pending(|| {
                    self.runtime
                        .bound
                        .shared
                        .objects
                        .has_pending_key(request.dataset_id, &request.key)
                })?;
                publication.commit_publication(request, upload, receipt)
            },
        )
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        self.runtime.require_healthy()?;
        let footprint = self
            .runtime
            .object_footprint(request.dataset_id, &request.key)?;
        let _barrier = self.runtime.enter_barrier(footprint)?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .objects
                .has_pending_key(request.dataset_id, &request.key)
        })?;
        self.native_objects()
            .put_composed_once(request, domain, sources)
    }
}

impl ObjectCloning for SharedObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.runtime.bound.pool.store.id()
    }

    fn max_bytes(&self) -> u64 {
        u64::MAX
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.runtime.require_healthy()?;
        let footprint =
            self.runtime
                .object_pair_footprint(source.dataset_id, &source.key, target)?;
        let _barrier = self.runtime.enter_barrier(footprint)?;
        self.runtime.settle_pending(|| {
            let objects = &self.runtime.bound.shared.objects;
            Ok(objects.has_pending_key(source.dataset_id, &source.key)?
                || objects.has_pending_key(source.dataset_id, target)?
                || objects.is_pending_reference(source)?)
        })?;
        self.native_objects()
            .clone_object(domain, source, target, condition, metadata)
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        self.runtime.require_healthy()?;
        let footprint = self.runtime.object_footprint(first.dataset_id, target)?;
        let _barrier = self.runtime.enter_barrier(footprint)?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .objects
                .has_pending_key(first.dataset_id, target)
        })?;
        self.native_objects()
            .compose_objects(domain, sources, target, condition, metadata)
    }
}

impl VerifiedFrameSource for SharedObjects {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        if self
            .runtime
            .bound
            .shared
            .objects
            .is_pending_reference(object)?
        {
            return Err(Error::InvalidArgument(
                "verified frames unavailable for uncheckpointed object".into(),
            ));
        }
        self.runtime
            .bound
            .pool
            .objects
            .get_range_frames(object, offset, length, sink)
    }
}
