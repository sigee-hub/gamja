use std::{collections::BTreeMap, sync::Arc};

use s3s::{S3Request, S3Response, S3Result, dto::*};
use sha2::Digest;

use super::common::{
    CompositeEtag, RequestChecksums, checksum_selection, complete_output, completion_signature,
    extract_completed_parts,
};
use super::{reader::PartsReader, records::*, *};
use crate::{
    Gateway,
    authentication::authorize,
    object::{
        ObjectCondition, encode_meta, full_checksums_for, now, read_meta,
        reject_unsupported_headers,
    },
};

struct NativeCompleteContext {
    dataset: model::DatasetId,
    id: String,
    bucket: String,
    key: String,
    principal: String,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    request_checksums: RequestChecksums,
    mpu_object_size: Option<i64>,
    condition: ObjectCondition,
}

pub(crate) async fn complete(
    gateway: &Gateway,
    mut req: S3Request<CompleteMultipartUploadInput>,
) -> S3Result<S3Response<CompleteMultipartUploadOutput>> {
    let web_memory = req.extensions.get::<super::web::Memory>().cloned();
    let request_lease = crate::authentication::lease(&req);
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let parts = Arc::new(extract_completed_parts(req.input.multipart_upload.take())?);
    let request_checksums = RequestChecksums::take_from_complete(&mut req.input);
    let signature = completion_signature(&parts, &request_checksums)?;
    let id = req.input.upload_id;
    crate::server::safe_id(&id)?;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone());
    let condition = ObjectCondition::from_etags(req.input.if_match, req.input.if_none_match);
    let ctx = NativeCompleteContext {
        dataset,
        id,
        bucket,
        key,
        principal,
        parts,
        signature,
        request_checksums,
        mpu_object_size: req.input.mpu_object_size,
        condition,
    };
    let (etag, checksums) = gateway
        .blocking(move || {
            let _lock = lock;
            let _web_memory = web_memory;
            let _request_lease = request_lease;
            contracts::s3_events::with_publication_kind(
                Some(contracts::s3_events::ObjectCreatedKind::CompleteMultipartUpload),
                || complete_blocking(&state, ctx),
            )
        })
        .await?;
    Ok(complete_output(response.0, response.1, etag, &checksums))
}

fn complete_blocking(
    state: &Arc<crate::server::State>,
    ctx: NativeCompleteContext,
) -> S3Result<(String, BTreeMap<String, String>)> {
    let mut upload = load_upload(state, &ctx.id, &ctx.bucket, &ctx.key, &ctx.principal)?;
    let branch_scope = upload
        .value
        .session
        .branch
        .as_ref()
        .map(|branch| Arc::new(branch.clone()) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(branch_scope, move || {
        if matches!(upload.value.phase, Phase::Aborting) {
            return Err(s3s::s3_error!(NoSuchUpload));
        }
        if let Some(completed) = &upload.value.session.completed {
            if completed.signature != ctx.signature {
                return Err(s3s::s3_error!(InvalidPart));
            }
            return Ok((
                completed.etag.clone(),
                upload.value.session.metadata.checksums,
            ));
        }
        if let Phase::Completing {
            signature: previous,
            condition,
            publication_signature,
        } = &upload.value.phase
        {
            if previous != &ctx.signature {
                return Err(s3s::s3_error!(InvalidPart));
            }
            let condition = condition.clone();
            let publication_signature = *publication_signature;
            return resume_completing(
                state,
                &mut upload,
                &ctx.id,
                ctx.parts,
                ctx.signature,
                &condition,
                publication_signature,
            );
        }
        if upload.value.inflight.is_some() {
            quota::recover_inflight(state, &upload)?;
            upload = load_upload(
                state,
                &ctx.id,
                &ctx.bucket,
                &ctx.key,
                &upload.value.session.owner,
            )?;
        }
        let (etag, publication_signature) = validate_parts_and_hash(
            state,
            &upload.value,
            &ctx.parts,
            &ctx.signature,
            ctx.mpu_object_size,
        )?;
        verify_full_checksums(
            state,
            &mut upload.value,
            &ctx.id,
            &ctx.parts,
            &ctx.request_checksums,
        )?;
        let condition =
            resolve_condition(state, &upload.value, ctx.dataset, &ctx.key, &ctx.condition)?;
        commit_and_publish(
            state,
            &mut upload,
            ctx,
            etag,
            publication_signature,
            condition,
        )
    })
}

fn resume_completing(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    id: &str,
    parts: Arc<Vec<CompletedPart>>,
    signature: String,
    condition: &Frozen,
    publication_signature: [u8; 32],
) -> S3Result<(String, BTreeMap<String, String>)> {
    let request = publication_request(&upload.value, publication_signature, condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "Durable publication receiver required"))?;
    // Query before constructing/reading parts: acknowledged results outlive part cleanup and current namespace contents.
    let object = match receiver.lookup_publication(&request).map_err(error)? {
        Some(object) => object,
        None => match try_compose_parts(state, &upload.value, id, &parts, &request, receiver) {
            Some(result) => result?,
            None => receiver
                .put_object_once(
                    &request,
                    &mut PartsReader::new(
                        state.clone(),
                        id.to_owned(),
                        upload.value.dataset,
                        parts,
                    ),
                )
                .map_err(error)?
                .into_info(),
        },
    };
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn validate_parts_and_hash(
    state: &crate::server::State,
    upload: &Upload,
    parts: &[CompletedPart],
    signature: &str,
    mpu_object_size: Option<i64>,
) -> S3Result<(String, [u8; 32])> {
    let mut composite = CompositeEtag::new(state.config.limits.max_object_bytes);
    let mut publication_hash = sha2::Sha256::new();
    publication_hash.update(b"gamja/s3/multipart/immutable-input/v1\0");
    publication_hash.update(signature.as_bytes());
    for (index, selected) in parts.iter().enumerate() {
        let number = selected
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let record =
            load_part(state, upload, number)?.ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        let part = record.value.part;
        let data_len = model::binary::checked_u32_len(part.data.len(), "multipart part data key")
            .map_err(error)?;
        publication_hash.update(number.to_be_bytes());
        publication_hash.update(data_len.to_be_bytes());
        publication_hash.update(part.data.as_bytes());
        publication_hash.update(part.bytes.to_be_bytes());
        composite.validate_and_push(selected, &part, number, index + 1 == parts.len())?;
    }
    let etag = composite.finish(mpu_object_size)?;
    Ok((etag, publication_hash.finalize().into()))
}

fn verify_full_checksums(
    state: &Arc<crate::server::State>,
    upload: &mut Upload,
    id: &str,
    parts: &Arc<Vec<CompletedPart>>,
    request_checksums: &RequestChecksums,
) -> S3Result<()> {
    let selection = checksum_selection(
        upload.session.checksum_algorithm.as_deref(),
        request_checksums,
    );
    if selection.is_empty() {
        return Ok(());
    }
    upload.session.metadata.checksums = full_checksums_for(
        &mut PartsReader::new(state.clone(), id.to_owned(), upload.dataset, parts.clone()),
        selection,
    )?;
    request_checksums.verify_full(&upload.session.metadata.checksums)
}

fn resolve_condition(
    state: &crate::server::State,
    upload: &Upload,
    dataset: model::DatasetId,
    key: &str,
    condition: &ObjectCondition,
) -> S3Result<Frozen> {
    if let Some(web) = &upload.web {
        return Ok(match web.expected {
            Some(version) => Frozen::Version(version),
            None => Frozen::Missing,
        });
    }
    freeze(state, dataset, key, condition)
}

fn commit_and_publish(
    state: &Arc<crate::server::State>,
    upload: &mut Loaded<Upload>,
    ctx: NativeCompleteContext,
    etag: String,
    publication_signature: [u8; 32],
    condition: Frozen,
) -> S3Result<(String, BTreeMap<String, String>)> {
    if state.storage.publication().is_none() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Durable publication receiver required"
        ));
    }
    let old_ttl = ttl_sk(&upload.value);
    upload.value.session.metadata.etag = etag;
    upload.value.session.metadata.modified = now();
    upload.value.phase = Phase::Completing {
        signature: ctx.signature.clone(),
        condition: condition.clone(),
        publication_signature,
    };
    upload.value.session.touched = now();
    save_upload(state, upload, &old_ttl, Vec::new())?;
    let request = publication_request(&upload.value, publication_signature, &condition)?;
    let receiver = state
        .storage
        .publication()
        .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
    let object = match try_compose_parts(
        state,
        &upload.value,
        &ctx.id,
        &ctx.parts,
        &request,
        receiver,
    ) {
        Some(result) => result?,
        None => receiver
            .put_object_once(
                &request,
                &mut PartsReader::new(state.clone(), ctx.id, upload.value.dataset, ctx.parts),
            )
            .map_err(error)?
            .into_info(),
    };
    upload.value.session.metadata = read_meta(&object)?;
    finish(state, upload, ctx.signature, object.generation)?;
    Ok((
        upload.value.session.metadata.etag.clone(),
        std::mem::take(&mut upload.value.session.metadata.checksums),
    ))
}

fn try_compose_parts(
    state: &crate::server::State,
    upload: &Upload,
    id: &str,
    parts: &[CompletedPart],
    request: &model::PublicationRequest,
    receiver: &dyn contracts::ObjectPublication,
) -> Option<S3Result<model::ObjectInfo>> {
    if upload.session.checksum_algorithm.is_some() || !upload.session.metadata.checksums.is_empty()
    {
        return None;
    }
    let parts_svc = state.config.multipart.persistent_state.parts.as_ref();
    let (Some(storage_clone), Some(parts_clone)) = (state.storage.cloning(), parts_svc.cloning())
    else {
        return None;
    };
    let domain = storage_clone.domain_id();
    if domain == [0; 16] || domain != parts_clone.domain_id() {
        return None;
    }
    let mut sources = Vec::with_capacity(parts.len());
    let mut total_bytes = 0u64;
    for selected in parts {
        let Some(number) = selected.part_number else {
            return Some(Err(s3s::s3_error!(InvalidPart)));
        };
        let record = match load_part(state, upload, number) {
            Ok(Some(r)) => r.value,
            Ok(None) => return Some(Err(s3s::s3_error!(InvalidPart))),
            Err(e) => return Some(Err(e)),
        };
        if record.dataset != upload.dataset
            || record.part.number != number
            || record.part.version != 1
            || record.part.bytes > state.config.limits.max_object_bytes
            || selected.e_tag.as_ref().and_then(ETag::as_strong) != Some(record.part.etag.as_str())
        {
            return Some(Err(s3s::s3_error!(InvalidPart)));
        }
        if let Err(e) = crate::server::safe_id(&record.part.data) {
            return Some(Err(e));
        }
        let object = match parts_svc.head_object(
            model::DatasetId(record.dataset),
            &data_key(id, &record.part.data),
        ) {
            Ok(o) => o,
            Err(e) => return Some(Err(error(e))),
        };
        if object.size != record.part.bytes
            || !matches!(object.reference, model::ObjectReference::Blob(_))
        {
            return None;
        }
        total_bytes = total_bytes.saturating_add(object.size);
        sources.push(object);
    }
    if sources.is_empty() || total_bytes > storage_clone.max_bytes() {
        return None;
    }
    Some(
        receiver
            .put_composed_once(request, domain, &sources)
            .map_err(error),
    )
}

fn finish(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    signature: String,
    generation: u64,
) -> S3Result<()> {
    let old_ttl = ttl_sk(&upload.value);
    upload.value.session.completed = Some(Completion {
        signature,
        etag: upload.value.session.metadata.etag.clone(),
        generation,
    });
    upload.value.phase = Phase::Done;
    upload.value.session.touched = now();
    let (gc_item, _) =
        build_multipart_item(MP_PK_GC, &upload.value.id, upload.value.id.as_bytes(), None)?;
    let work = contracts::table::TransactWriteAction::Put {
        table_id: state.s3_tables.multipart,
        item: gc_item,
        condition: None,
    };
    save_upload(state, upload, &old_ttl, vec![work])?;
    let _ = quota::reap_upload(state, &upload.value.id, &mut 32);
    Ok(())
}

fn freeze(
    state: &crate::server::State,
    dataset: model::DatasetId,
    key: &str,
    condition: &ObjectCondition,
) -> S3Result<Frozen> {
    let resolved = match state.storage.head_object(dataset, key) {
        Ok(object) => {
            let meta = read_meta(&object)?;
            if condition.is_empty() {
                return Ok(Frozen::Version(object.version.0));
            }
            condition.resolve_write(Some((&object, &meta)))?
        }
        Err(model::Error::NotFound) => {
            if condition.is_empty() {
                return Ok(Frozen::Missing);
            }
            condition.resolve_write(None)?
        }
        Err(failure) => return Err(error(failure)),
    };
    match resolved {
        model::ObjectCondition::Version(version) => Ok(Frozen::Version(version.0)),
        model::ObjectCondition::Missing | model::ObjectCondition::Any => Ok(Frozen::Missing),
    }
}

fn publication_request(
    upload: &Upload,
    signature: [u8; 32],
    condition: &Frozen,
) -> S3Result<model::PublicationRequest> {
    let mut hash = sha2::Sha256::new();
    hash.update(b"gamja/s3/multipart/publication-id/v1\0");
    hash.update(upload.dataset.to_be_bytes());
    let upload_id_len =
        model::binary::checked_u32_len(upload.id.len(), "multipart upload id").map_err(error)?;
    hash.update(upload_id_len.to_be_bytes());
    hash.update(upload.id.as_bytes());
    Ok(model::PublicationRequest {
        dataset_id: model::DatasetId(upload.dataset),
        key: upload.session.key.clone(),
        request_id: model::ChunkId(hash.finalize().into()),
        signature: model::ChunkId(signature),
        condition: condition.condition(),
        application_metadata: encode_meta(&upload.session.metadata)?,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        sync::{
            Arc,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
    };

    use base64::Engine;
    use bytes::Bytes;
    use contracts::{ObjectCloning, ObjectPublication, ObjectService};
    use md5::{Digest as _, Md5};
    use model::{
        ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
        OperationId, PreparedReceipt, PublicationRequest, Result,
    };
    use parking_lot::Mutex;
    use s3s::{S3ErrorCode, S3Request, auth::Credentials, dto::*};
    use sha2::Sha256;

    use crate::{
        Config, Gateway, PersistentState, multipart,
        object::read_meta,
        test_support::{AllowAllTestProvider, mem_tables},
    };

    type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;
    type PublicationMap = BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>;

    #[derive(Default)]
    struct CountingObjectStore {
        objects: Arc<Mutex<ObjectMap>>,
        publications: Mutex<PublicationMap>,
        compose_parts: Mutex<Option<Arc<Mutex<ObjectMap>>>>,
        next_op: AtomicU64,
        get_range_calls: AtomicUsize,
        get_range_bytes: AtomicU64,
        compose_calls: AtomicUsize,
    }

    impl CountingObjectStore {
        fn reset_read_counts(&self) {
            self.get_range_calls.store(0, Ordering::SeqCst);
            self.get_range_bytes.store(0, Ordering::SeqCst);
        }

        fn enable_compose_from(&self, parts: &Self) {
            *self.compose_parts.lock() = Some(Arc::clone(&parts.objects));
        }

        fn insert_object(
            &self,
            dataset: DatasetId,
            key: &str,
            reader: &mut dyn Read,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo> {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes)?;
            let mut map = self.objects.lock();
            let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
            let allowed = match condition {
                ObjectCondition::Any => true,
                ObjectCondition::Missing => prev.is_none(),
                ObjectCondition::Version(version) => {
                    prev.is_some_and(|info| info.version == version)
                }
            };
            if !allowed {
                return Err(Error::Conflict("version".into()));
            }
            let generation = prev.map_or(0, |info| info.generation) + 1;
            let op = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128 + 1);
            let receipt = PreparedReceipt {
                dataset_id: dataset,
                operation_id: op,
                content_hash: ChunkId::from_bytes(&bytes),
                logical_bytes: bytes.len() as u64,
            };
            let info = ObjectInfo::from_blob(
                CommittedObject {
                    dataset_id: dataset,
                    key: key.to_owned(),
                    generation,
                    receipt,
                },
                metadata.to_vec(),
            )?;
            map.insert((dataset.0, key.to_owned()), (info.clone(), bytes));
            Ok(info)
        }
    }

    impl ObjectCloning for CountingObjectStore {
        fn domain_id(&self) -> [u8; 16] {
            [7; 16]
        }

        fn max_bytes(&self) -> u64 {
            u64::MAX
        }

        fn clone_object(
            &self,
            _domain: [u8; 16],
            _source: &ObjectInfo,
            _target: &str,
            _condition: ObjectCondition,
            _metadata: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::InvalidArgument("clone_object unused in test".into()))
        }

        fn compose_objects(
            &self,
            _domain: [u8; 16],
            sources: &[ObjectInfo],
            target: &str,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo> {
            self.compose_calls.fetch_add(1, Ordering::SeqCst);
            let guard = self.compose_parts.lock();
            let parts_map = guard.as_ref().expect("compose source map").lock();
            let mut combined = Vec::new();
            for src in sources {
                let (_, bytes) = parts_map
                    .get(&(src.dataset_id.0, src.key.clone()))
                    .ok_or(Error::NotFound)?;
                combined.extend_from_slice(bytes);
            }
            let dataset = sources[0].dataset_id;
            let mut cursor = std::io::Cursor::new(combined);
            self.insert_object(dataset, target, &mut cursor, condition, metadata)
        }
    }

    impl ObjectService for CountingObjectStore {
        fn cloning(&self) -> Option<&dyn ObjectCloning> {
            self.compose_parts.lock().is_some().then_some(self)
        }

        fn publication(&self) -> Option<&dyn ObjectPublication> {
            Some(self)
        }

        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            self.objects
                .lock()
                .get(&(dataset.0, key.to_owned()))
                .map(|(info, _)| info.clone())
                .ok_or(Error::NotFound)
        }

        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            reader: &mut dyn Read,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<model::PutOutcome> {
            self.insert_object(dataset, key, reader, condition, metadata)
                .map(|info| model::PutOutcome::Committed {
                    stored_bytes: info.size,
                    info,
                })
        }

        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            self.get_range_calls.fetch_add(1, Ordering::SeqCst);
            self.get_range_bytes.fetch_add(length, Ordering::SeqCst);
            let map = self.objects.lock();
            let (_, bytes) = map
                .get(&(object.dataset_id.0, object.key.clone()))
                .ok_or(Error::NotFound)?;
            let end = offset
                .checked_add(length)
                .ok_or(Error::InvalidArgument("range".into()))?;
            let slice = bytes
                .get(offset as usize..end as usize)
                .ok_or(Error::InvalidArgument("range".into()))?;
            output.write_all(slice)?;
            Ok(())
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            condition: ObjectCondition,
        ) -> Result<()> {
            let mut map = self.objects.lock();
            let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
            let allowed = match condition {
                ObjectCondition::Any => true,
                ObjectCondition::Missing => prev.is_none(),
                ObjectCondition::Version(version) => {
                    prev.is_some_and(|info| info.version == version)
                }
            };
            if !allowed {
                return Err(Error::Conflict("version".into()));
            }
            map.remove(&(dataset.0, key.to_owned()));
            Ok(())
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<ObjectPage> {
            let map = self.objects.lock();
            let mut objects: Vec<ObjectInfo> = map
                .iter()
                .filter(|((ds, key), _)| {
                    *ds == dataset.0
                        && key.starts_with(prefix)
                        && after.is_none_or(|cursor| key.as_str() > cursor)
                })
                .take(limit + 1)
                .map(|(_, (info, _))| info.clone())
                .collect();
            let has_more = objects.len() > limit;
            objects.truncate(limit);
            let next_cursor = has_more
                .then(|| objects.last().map(|info| info.key.clone()))
                .flatten();
            Ok(ObjectPage {
                objects,
                next_cursor,
            })
        }

        fn rename_object(&self, dataset: DatasetId, src: &str, dst: &str) -> Result<()> {
            let mut map = self.objects.lock();
            let (mut info, bytes) = map
                .remove(&(dataset.0, src.to_owned()))
                .ok_or(Error::NotFound)?;
            info.key = dst.to_owned();
            map.insert((dataset.0, dst.to_owned()), (info, bytes));
            Ok(())
        }
    }

    impl ObjectPublication for CountingObjectStore {
        fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
            let map = self.publications.lock();
            let Some((signature, info)) = map.get(&(request.dataset_id.0, request.request_id.0))
            else {
                return Ok(None);
            };
            if *signature != request.signature {
                return Err(Error::Conflict("publication signature mismatch".into()));
            }
            Ok(Some(info.clone()))
        }

        fn put_object_once(
            &self,
            request: &PublicationRequest,
            input: &mut dyn Read,
        ) -> Result<model::PutOutcome> {
            if let Some(existing) = self.lookup_publication(request)? {
                return Ok(model::PutOutcome::Replayed { info: existing });
            }
            let info = self.insert_object(
                request.dataset_id,
                &request.key,
                input,
                request.condition,
                &request.application_metadata,
            )?;
            self.publications.lock().insert(
                (request.dataset_id.0, request.request_id.0),
                (request.signature, info.clone()),
            );
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }

        fn put_composed_once(
            &self,
            request: &PublicationRequest,
            domain: [u8; 16],
            sources: &[ObjectInfo],
        ) -> Result<ObjectInfo> {
            if let Some(existing) = self.lookup_publication(request)? {
                return Ok(existing);
            }
            let info = <Self as ObjectCloning>::compose_objects(
                self,
                domain,
                sources,
                &request.key,
                request.condition,
                &request.application_metadata,
            )?;
            self.publications.lock().insert(
                (request.dataset_id.0, request.request_id.0),
                (request.signature, info.clone()),
            );
            Ok(info)
        }
    }

    fn build_test_gateway(
        _dir: &std::path::Path,
        storage: Arc<CountingObjectStore>,
        parts: Arc<CountingObjectStore>,
    ) -> Gateway {
        let persistent = PersistentState {
            tables: mem_tables(),
            parts,
        };
        let mut cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::new([("bucket", DatasetId(1))]),
        );
        cfg.security.credential_provider = Some(AllowAllTestProvider::arc("key", "secret"));
        Gateway::build(storage, cfg, false).unwrap()
    }

    fn s3_req<T>(input: T, headers: http::HeaderMap) -> S3Request<T> {
        let mut req = S3Request {
            input,
            method: http::Method::POST,
            uri: http::Uri::from_static("/bucket/obj"),
            headers,
            extensions: http::Extensions::new(),
            credentials: Some(Credentials {
                access_key: "key".into(),
                secret_key: "secret".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        crate::authentication::insert_test_identity(&mut req, "key", "user:key");
        req
    }

    fn expected_checksum(algorithm: &str, data: &[u8]) -> String {
        use s3s::crypto::Checksum as _;
        match algorithm {
            "CRC32" => base64::engine::general_purpose::STANDARD
                .encode(crc32fast::hash(data).to_be_bytes()),
            "CRC32C" => {
                let mut h = s3s::checksum::ChecksumHasher {
                    crc32c: Some(s3s::crypto::Crc32c::new()),
                    ..Default::default()
                };
                h.update(data);
                h.finalize().checksum_crc32c.unwrap()
            }
            "CRC64NVME" => {
                let mut h = s3s::checksum::ChecksumHasher {
                    crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
                    ..Default::default()
                };
                h.update(data);
                h.finalize().checksum_crc64nvme.unwrap()
            }
            "MD5" => base64::engine::general_purpose::STANDARD.encode(Md5::digest(data)),
            "SHA256" => base64::engine::general_purpose::STANDARD.encode(Sha256::digest(data)),
            other => panic!("unexpected algorithm: {other}"),
        }
    }

    fn apply_request_checksum(
        input: &mut CompleteMultipartUploadInput,
        algorithm: &str,
        val: String,
    ) {
        match algorithm {
            "CRC32" => input.checksum_crc32 = Some(val),
            "CRC32C" => input.checksum_crc32c = Some(val),
            "CRC64NVME" => input.checksum_crc64nvme = Some(val),
            "MD5" => input.checksum_md5 = Some(val),
            "SHA256" => input.checksum_sha256 = Some(val),
            other => panic!("unexpected algorithm: {other}"),
        }
    }

    fn output_checksums(out: &CompleteMultipartUploadOutput) -> [(&'static str, Option<&str>); 5] {
        [
            ("crc32", out.checksum_crc32.as_deref()),
            ("crc32c", out.checksum_crc32c.as_deref()),
            ("crc64nvme", out.checksum_crc64nvme.as_deref()),
            ("md5", out.checksum_md5.as_deref()),
            ("sha256", out.checksum_sha256.as_deref()),
        ]
    }

    async fn upload_single_part_session(
        gateway: &Gateway,
        key: &str,
        payload: &[u8],
        session_algorithm: Option<&str>,
    ) -> (String, CompletedPart) {
        let mut headers = http::HeaderMap::new();
        if let Some(algo) = session_algorithm {
            headers.insert(
                contracts::headers::amz::CHECKSUM_ALGORITHM,
                algo.parse().unwrap(),
            );
        }
        let created = multipart::create(
            gateway,
            s3_req(
                CreateMultipartUploadInput {
                    bucket: "bucket".into(),
                    key: key.into(),
                    checksum_algorithm: session_algorithm
                        .map(|a| ChecksumAlgorithm::from(a.to_owned())),
                    ..Default::default()
                },
                headers,
            ),
        )
        .await
        .unwrap();
        let upload_id = created.output.upload_id.unwrap();

        let uploaded = multipart::upload(
            gateway,
            s3_req(
                UploadPartInput {
                    bucket: "bucket".into(),
                    key: key.into(),
                    upload_id: upload_id.clone(),
                    part_number: 1,
                    content_length: Some(payload.len() as i64),
                    body: Some(StreamingBlob::from_bytes(Bytes::copy_from_slice(payload))),
                    ..Default::default()
                },
                http::HeaderMap::new(),
            ),
        )
        .await
        .unwrap();

        let completed_part = CompletedPart {
            part_number: Some(1),
            e_tag: uploaded.output.e_tag,
            ..Default::default()
        };
        (upload_id, completed_part)
    }

    #[tokio::test]
    async fn complete_without_checksums_skips_full_object_re_read() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(CountingObjectStore::default());
        let parts = Arc::new(CountingObjectStore::default());
        let gateway = build_test_gateway(dir.path(), storage.clone(), parts.clone());

        let payload = vec![0x3c; 96 * 1024];
        let (upload_id, part) =
            upload_single_part_session(&gateway, "no-cksum", &payload, None).await;
        parts.reset_read_counts();

        let resp = multipart::complete(
            &gateway,
            s3_req(
                CompleteMultipartUploadInput {
                    bucket: "bucket".into(),
                    key: "no-cksum".into(),
                    upload_id,
                    multipart_upload: Some(CompletedMultipartUpload {
                        parts: Some(vec![part]),
                    }),
                    ..Default::default()
                },
                http::HeaderMap::new(),
            ),
        )
        .await
        .unwrap();

        // Only the single publication pass reads from `parts`; verification reads 0 bytes.
        assert_eq!(parts.get_range_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            parts.get_range_bytes.load(Ordering::SeqCst),
            payload.len() as u64
        );
        assert!(resp.output.checksum_type.is_none());
        assert!(
            output_checksums(&resp.output)
                .iter()
                .all(|(_, v)| v.is_none())
        );

        let info = storage.head_object(DatasetId(1), "no-cksum").unwrap();
        let meta = read_meta(&info).unwrap();
        assert!(meta.checksums.is_empty());
    }

    #[tokio::test]
    async fn complete_single_algorithm_returns_only_requested_checksum_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(CountingObjectStore::default());
        let parts = Arc::new(CountingObjectStore::default());
        let gateway = build_test_gateway(dir.path(), storage.clone(), parts.clone());

        let payload = b"multipart-selective-checksum-payload-0123456789abcdef".repeat(128);
        let cases = [
            ("CRC32", "crc32"),
            ("CRC32C", "crc32c"),
            ("CRC64NVME", "crc64nvme"),
            ("SHA256", "sha256"),
            ("MD5", "md5"),
        ];

        for (algo, meta_key) in cases {
            let expected = expected_checksum(algo, &payload);

            // 1. Session checksum_algorithm without request checksum computes and persists ONLY `algo`.
            let session_key = format!("session-{meta_key}");
            let (upload_id, part) =
                upload_single_part_session(&gateway, &session_key, &payload, Some(algo)).await;
            parts.reset_read_counts();

            let resp = multipart::complete(
                &gateway,
                s3_req(
                    CompleteMultipartUploadInput {
                        bucket: "bucket".into(),
                        key: session_key.clone(),
                        upload_id,
                        multipart_upload: Some(CompletedMultipartUpload {
                            parts: Some(vec![part]),
                        }),
                        ..Default::default()
                    },
                    http::HeaderMap::new(),
                ),
            )
            .await
            .unwrap();

            assert_eq!(parts.get_range_calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                resp.output.checksum_type.as_ref().map(|t| t.as_str()),
                Some("FULL_OBJECT")
            );
            for (field_key, value) in output_checksums(&resp.output) {
                if field_key == meta_key {
                    assert_eq!(value, Some(expected.as_str()), "missing {algo}");
                } else {
                    assert_eq!(
                        value, None,
                        "unexpected {field_key} when only {algo} requested"
                    );
                }
            }
            let meta =
                read_meta(&storage.head_object(DatasetId(1), &session_key).unwrap()).unwrap();
            assert_eq!(meta.checksums.len(), 1);
            assert_eq!(meta.checksums.get(meta_key), Some(&expected));

            // 2. Request checksum without session algorithm computes ONLY `algo` and verifies match.
            let req_key = format!("request-{meta_key}");
            let (upload_id, part) =
                upload_single_part_session(&gateway, &req_key, &payload, None).await;
            let mut input = CompleteMultipartUploadInput {
                bucket: "bucket".into(),
                key: req_key.clone(),
                upload_id: upload_id.clone(),
                multipart_upload: Some(CompletedMultipartUpload {
                    parts: Some(vec![part.clone()]),
                }),
                ..Default::default()
            };
            apply_request_checksum(&mut input, algo, expected.clone());
            let resp = multipart::complete(&gateway, s3_req(input, http::HeaderMap::new()))
                .await
                .unwrap();
            for (field_key, value) in output_checksums(&resp.output) {
                if field_key == meta_key {
                    assert_eq!(value, Some(expected.as_str()));
                } else {
                    assert_eq!(value, None);
                }
            }

            // 3. Mismatched checksum fails closed with BadDigest and publishes nothing.
            let bad_key = format!("bad-{meta_key}");
            let (bad_id, bad_part) =
                upload_single_part_session(&gateway, &bad_key, &payload, Some(algo)).await;
            let mut bad_input = CompleteMultipartUploadInput {
                bucket: "bucket".into(),
                key: bad_key.clone(),
                upload_id: bad_id,
                multipart_upload: Some(CompletedMultipartUpload {
                    parts: Some(vec![bad_part]),
                }),
                ..Default::default()
            };
            apply_request_checksum(
                &mut bad_input,
                algo,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            );
            let err = multipart::complete(&gateway, s3_req(bad_input, http::HeaderMap::new()))
                .await
                .unwrap_err();
            assert_eq!(err.code(), &S3ErrorCode::BadDigest);
            assert!(matches!(
                storage.head_object(DatasetId(1), &bad_key),
                Err(Error::NotFound)
            ));
        }
    }

    #[tokio::test]
    async fn complete_multi_part_compose_reads_zero_part_bytes_and_concatenates_object() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(CountingObjectStore::default());
        let parts = Arc::new(CountingObjectStore::default());
        storage.enable_compose_from(&parts);
        parts.enable_compose_from(&parts);
        let gateway = build_test_gateway(dir.path(), storage.clone(), parts.clone());

        let created = multipart::create(
            &gateway,
            s3_req(
                CreateMultipartUploadInput {
                    bucket: "bucket".into(),
                    key: "composed-multi".into(),
                    ..Default::default()
                },
                http::HeaderMap::new(),
            ),
        )
        .await
        .unwrap();
        let upload_id = created.output.upload_id.unwrap();

        let part1 = vec![0x1au8; 5 * 1024 * 1024];
        let part2 = vec![0x2bu8; 32 * 1024 + 123];
        let mut completed_parts = Vec::with_capacity(2);
        for (idx, body) in [&part1, &part2].into_iter().enumerate() {
            let number = (idx + 1) as i32;
            let uploaded = multipart::upload(
                &gateway,
                s3_req(
                    UploadPartInput {
                        bucket: "bucket".into(),
                        key: "composed-multi".into(),
                        upload_id: upload_id.clone(),
                        part_number: number,
                        content_length: Some(body.len() as i64),
                        body: Some(StreamingBlob::from_bytes(Bytes::copy_from_slice(body))),
                        ..Default::default()
                    },
                    http::HeaderMap::new(),
                ),
            )
            .await
            .unwrap();
            completed_parts.push(CompletedPart {
                part_number: Some(number),
                e_tag: uploaded.output.e_tag,
                ..Default::default()
            });
        }
        parts.reset_read_counts();

        let resp = multipart::complete(
            &gateway,
            s3_req(
                CompleteMultipartUploadInput {
                    bucket: "bucket".into(),
                    key: "composed-multi".into(),
                    upload_id,
                    multipart_upload: Some(CompletedMultipartUpload {
                        parts: Some(completed_parts),
                    }),
                    ..Default::default()
                },
                http::HeaderMap::new(),
            ),
        )
        .await
        .unwrap();

        assert_eq!(parts.get_range_calls.load(Ordering::SeqCst), 0);
        assert_eq!(parts.get_range_bytes.load(Ordering::SeqCst), 0);
        assert_eq!(storage.compose_calls.load(Ordering::SeqCst), 1);
        assert!(resp.output.e_tag.is_some());

        let info = storage.head_object(DatasetId(1), "composed-multi").unwrap();
        let mut got = Vec::new();
        storage.get_range(&info, 0, info.size, &mut got).unwrap();
        let mut expected = part1;
        expected.extend_from_slice(&part2);
        assert_eq!(got, expected);
    }
}
