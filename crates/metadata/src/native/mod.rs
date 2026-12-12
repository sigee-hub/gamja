//! Trusted embedded-owner publication. No cross-service transaction or durability shortcut.
use crate::{MetadataStore, format::*};
use contracts::s3_events::{S3EventPublicationSource, S3EventSeqGuard};
use model::*;

pub enum NativeCommit {
    Published(CommittedObject),
    /// Nothing was published; the caller may durably reserve/skip this identity and retry.
    OperationCollision(OperationId),
}
pub struct NativeObjectTarget<'a> {
    pub dataset: DatasetId,
    pub key: &'a str,
    pub condition: ObjectCondition,
    pub metadata: &'a [u8],
}

impl MetadataStore {
    /// Registry cost once per checkpoint, plus the namespace and receipt row cost.
    pub fn checkpoint_object_cost(
        &self,
        object: &ObjectInfo,
        source: Option<&S3EventPublicationSource>,
    ) -> Result<(volume::budget::WriteCost, volume::budget::WriteCost)> {
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::corruption(
                "checkpoint object must refer to a native Blob",
            ));
        };
        let ns_len = kv::Database::native_namespace_prefix(b"metadata")?.len();
        let value =
            OperationRecord::committed_len(object.key.len(), object.application_metadata.len());
        let reg_val = 48usize;
        let obj_reg_key = ns_len + 1 + OBJECTS.name().len();
        let op_reg_key = ns_len + 1 + OPERATIONS.name().len();
        let obj_key_len = obj_reg_key + object_key(object.dataset_id, &object.key)?.len();
        let op_key_len = op_reg_key + operation_key(object.dataset_id, receipt.operation_id).len();
        let reg_cost = volume::budget::WriteCost {
            operations: 6,
            bytes: 3 * (obj_reg_key + op_reg_key) + 4 * reg_val,
        };
        let extra_s3_evt = if let Some(source) = source {
            volume::budget::WriteCost {
                operations: 1,
                bytes: 128
                    + object.key.len()
                    + source.bucket.len()
                    + source.principal.len()
                    + 256
                    + contracts::s3_events::codec::MAX_CONTENT_TYPE_BYTES,
            }
        } else {
            volume::budget::WriteCost::default()
        };
        let row_cost = volume::budget::WriteCost {
            operations: 6,
            bytes: 3 * (obj_key_len + op_key_len) + 2 * value,
        } + extra_s3_evt;
        Ok((reg_cost, row_cost))
    }

    fn begin_native_or_overlay(&self, dataset: DatasetId) -> Result<kv::WriteTransaction<'_>> {
        let snapshot = self.database.raw_store().snapshot()?;
        let has_branch_pins = snapshot.may_contain_prefix(b"\x82branch_pin/")
            && !snapshot
                .scan_prefix(b"\x82branch_pin/", None, 1)?
                .entries
                .is_empty();
        drop(snapshot);
        if has_branch_pins {
            self.database.begin_native_write()
        } else {
            self.database.begin_write_for(dataset.0)
        }
    }

    /// Atomically publish an ordinary object with a locally prepared COMMITTED Blob stage.
    /// `prepare` is trusted embedded code: it must stage matching payload/index/manifest and an
    /// irreversible COMMITTED Blob identity in this exact uncommitted native transaction.
    /// It must never commit, acquire another writer, perform client I/O, or encode/compress.
    pub fn commit_native_object(
        &self,
        owner: [u8; 16],
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        self.commit_native_checked(
            owner,
            NativeObjectTarget {
                dataset,
                key,
                condition,
                metadata,
            },
            None,
            prepare,
        )
    }

    /// Trusted native clone participant; source identity is checked under this writer.
    pub fn commit_native_clone(
        &self,
        owner: [u8; 16],
        source: &ObjectInfo,
        key: &str,
        condition: ObjectCondition,
        metadata: &[u8],
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        if source.key == key {
            return Err(Error::InvalidArgument(
                "clone source and target are equal".into(),
            ));
        }
        self.commit_native_checked(
            owner,
            NativeObjectTarget {
                dataset: source.dataset_id,
                key,
                condition,
                metadata,
            },
            Some(source),
            prepare,
        )
    }

    /// Atomically commit an idempotent native publication (such as zero-copy multipart compose)
    /// inside one WAL-backed transaction when no active COW branch pin requires a root bump.
    pub fn commit_native_publication(
        &self,
        owner: [u8; 16],
        request: &PublicationRequest,
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        let target = NativeObjectTarget {
            dataset: request.dataset_id,
            key: &request.key,
            condition: request.condition,
            metadata: &request.application_metadata,
        };
        let encoded = target.encoded_key()?;
        let fingerprint = request.fingerprint()?;
        self.check_native_owner(owner)?;
        let tx = self.begin_native_or_overlay(request.dataset_id)?;
        let reserved = if let Some(existing) =
            crate::namespace::publication::pending_in(&tx, request, fingerprint)?
        {
            crate::namespace::publication::validate_record(&existing, request)?;
            match existing.outcome {
                Outcome::Committed { .. } => {
                    return Ok(NativeCommit::Published(existing.committed_object()?));
                }
                Outcome::Aborted => {
                    return Err(Error::conflict("publication operation was aborted"));
                }
                Outcome::Pending => Some(existing),
            }
        } else {
            None
        };
        let (previous, _) = target.previous_state(&tx, &encoded)?;
        if let Some(existing) = &reserved
            && existing.request.expected_generation != previous
        {
            return Err(Error::conflict("namespace generation changed"));
        }
        let receipt = prepare(&tx)?;
        let op_id = receipt.operation_id;
        // Re-validate the publication mapping and target generation atomically inside the
        // write transaction after `prepare` so a re-entrant or concurrent mutation can never
        // overwrite an existing request-ID mapping or double-publish.
        let post_existing = crate::namespace::publication::pending_in(&tx, request, fingerprint)?;
        let (post_previous, post_prev_size) = target.previous_state(&tx, &encoded)?;
        let (reserved_for_publish, insert_mapping) = match (reserved, post_existing) {
            (None, None) => (None, true),
            (Some(_), None) => {
                return Err(Error::conflict(
                    "publication reservation disappeared during prepare",
                ));
            }
            (pre, Some(existing)) => {
                crate::namespace::publication::validate_record(&existing, request)?;
                match existing.outcome {
                    Outcome::Committed { .. } => {
                        return Err(Error::conflict("publication was already committed"));
                    }
                    Outcome::Aborted => {
                        return Err(Error::conflict("publication operation was aborted"));
                    }
                    Outcome::Pending => {
                        if let Some(pre_record) = &pre
                            && pre_record.request.operation_id != existing.request.operation_id
                        {
                            return Err(Error::conflict(
                                "publication reservation changed during prepare",
                            ));
                        }
                        if op_id != existing.request.operation_id {
                            return Err(if pre.is_some() {
                                Error::InvalidArgument(
                                    "prepared receipt operation ID does not match reserved publication"
                                        .into(),
                                )
                            } else {
                                Error::conflict("publication mapping changed during prepare")
                            });
                        }
                        if existing.request.expected_generation != post_previous {
                            return Err(Error::conflict("namespace generation changed"));
                        }
                        (Some(existing), false)
                    }
                }
            }
        };
        let result =
            target.publish_in(&tx, &encoded, post_previous, receipt, reserved_for_publish)?;
        if let NativeCommit::Published(ref object) = result {
            if insert_mapping {
                let pub_key = crate::namespace::publication::key(request);
                let mut publications =
                    tx.open_table(crate::namespace::publication::PUBLICATIONS)?;
                if publications.get(pub_key.as_slice())?.is_some() {
                    return Err(Error::conflict("publication mapping already exists"));
                }
                let mapping = crate::namespace::publication::encode_mapping(fingerprint, op_id);
                publications.insert(pub_key.as_slice(), mapping.as_slice())?;
            }
            let delta =
                contracts::ops::signed_usage_delta(object.receipt.logical_bytes, post_prev_size);
            self.stage_dataset_bytes_delta(&tx, request.dataset_id, delta)?;
            let _s3_event_guard = self.stage_s3_created_event_in(
                &tx,
                object,
                &request.application_metadata,
                contracts::s3_events::ObjectCreatedKind::CompleteMultipartUpload,
            )?;
            tx.commit()?;
        }
        Ok(result)
    }

    fn commit_native_checked(
        &self,
        owner: [u8; 16],
        target: NativeObjectTarget<'_>,
        source: Option<&ObjectInfo>,
        prepare: impl FnOnce(&kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
    ) -> Result<NativeCommit> {
        let encoded = target.encoded_key()?;
        self.check_native_owner(owner)?;
        let tx = self.begin_native_or_overlay(target.dataset)?;
        if let Some(source) = source {
            let dataset = target.dataset;
            let source_key = object_key(dataset, &source.key)?;
            let objects = tx.open_table(OBJECTS)?;
            let value = objects
                .get(source_key.as_slice())?
                .ok_or_else(|| Error::conflict("clone source disappeared"))?;
            decode_object(value.value(), dataset, &source.key)?;
            let record = OperationRecord::decode(value.value())?;
            let actual =
                ObjectInfo::from_blob(record.committed_object()?, record.application_metadata)?;
            if &actual != source {
                return Err(Error::conflict("clone source version or receipt changed"));
            }
        }
        let (previous, prev_size) = target.previous_state(&tx, &encoded)?;
        let receipt = prepare(&tx)?;
        let dataset = target.dataset;
        let metadata_bytes = target.metadata;
        let result = target.publish_in(&tx, &encoded, previous, receipt, None)?;
        if let NativeCommit::Published(ref object) = result {
            let delta = contracts::ops::signed_usage_delta(object.receipt.logical_bytes, prev_size);
            self.stage_dataset_bytes_delta(&tx, dataset, delta)?;
            let kind = if source.is_some() {
                contracts::s3_events::ObjectCreatedKind::Copy
            } else {
                contracts::s3_events::publication_kind()
                    .unwrap_or(contracts::s3_events::ObjectCreatedKind::Put)
            };
            let _s3_event_guard =
                self.stage_s3_created_event_in(&tx, object, metadata_bytes, kind)?;
            tx.commit()?;
        }
        Ok(result)
    }

    /// Materialize one approved object in the shared checkpoint writer.
    pub fn stage_native_object<'store>(
        &self,
        raw: volume::Transaction<'store>,
        object: &ObjectInfo,
        source: Option<&S3EventPublicationSource>,
        event_guards: &mut Vec<S3EventSeqGuard>,
        prepare: impl FnOnce(&mut volume::Transaction<'_>) -> Result<Vec<PreparedReceipt>>,
    ) -> Result<volume::Transaction<'store>> {
        let tx = self.database.adopt_native_write(raw)?;
        let receipts = tx.with_native(prepare)?;
        let [receipt] = receipts.as_slice() else {
            return Err(Error::corruption("checkpoint receipt count differs"));
        };
        if object.reference != ObjectReference::Blob(receipt.clone()) {
            return Err(Error::corruption(
                "checkpoint changed an acknowledged receipt",
            ));
        }
        let target = NativeObjectTarget {
            dataset: object.dataset_id,
            key: &object.key,
            condition: ObjectCondition::Any,
            metadata: &object.application_metadata,
        };
        let encoded = target.encoded_key()?;
        let (previous, prev_size) = target.previous_state(&tx, &encoded)?;
        if previous.checked_add(1) != Some(object.generation) {
            return Err(Error::corruption(
                "checkpoint changed an acknowledged generation",
            ));
        }
        if !matches!(
            target.publish_in(&tx, &encoded, previous, receipt.clone(), None)?,
            NativeCommit::Published(_)
        ) {
            return Err(Error::corruption(
                "checkpoint has an occupied operation identity",
            ));
        }
        if let Some(source) = source {
            event_guards.push(self.stage_s3_creation(
                &tx,
                receipt,
                &object.key,
                &object.application_metadata,
                source,
            )?);
        }
        let delta = contracts::ops::signed_usage_delta(object.size, prev_size);
        if delta != 0 {
            self.stage_dataset_bytes_delta(&tx, object.dataset_id, delta)?;
        }
        tx.into_staged_native()
    }

    fn check_native_owner(&self, owner: [u8; 16]) -> Result<()> {
        let store = self.database.raw_store();
        if store.id() != owner {
            return Err(Error::InvalidArgument(
                "atomic participants belong to different native pools".into(),
            ));
        }
        Ok(())
    }
}

impl NativeObjectTarget<'_> {
    fn encoded_key(&self) -> Result<Vec<u8>> {
        validate_meta(self.metadata)?;
        if self.key.is_empty() {
            return Err(Error::InvalidArgument("object key is empty".into()));
        }
        object_key(self.dataset, self.key)
    }

    fn previous_state(&self, tx: &kv::WriteTransaction<'_>, encoded: &[u8]) -> Result<(u64, u64)> {
        let current = {
            let objects = tx.open_table(OBJECTS)?;
            objects
                .get(encoded)?
                .map(|v| decode_object(v.value(), self.dataset, self.key))
                .transpose()?
        };
        match self.condition {
            ObjectCondition::Any => {}
            ObjectCondition::Missing if current.is_some() => {
                return Err(Error::conflict("object exists"));
            }
            ObjectCondition::Missing => {}
            ObjectCondition::Version(expected) => {
                let current = current
                    .as_ref()
                    .ok_or_else(|| Error::conflict("object no longer exists"))?;
                if ObjectInfo::from_blob(current.clone(), Vec::new())?.version != expected {
                    return Err(Error::conflict("object version changed"));
                }
            }
        }
        let prev_size = current
            .as_ref()
            .map_or(0, |object| object.receipt.logical_bytes);
        let previous = current.map_or(0, |object| object.generation);
        if previous == u64::MAX {
            return Err(Error::conflict("namespace generation exhausted"));
        }
        Ok((previous, prev_size))
    }

    fn publish_in(
        self,
        tx: &kv::WriteTransaction<'_>,
        encoded: &[u8],
        previous: u64,
        receipt: PreparedReceipt,
        reserved: Option<OperationRecord>,
    ) -> Result<NativeCommit> {
        let Self {
            dataset,
            key,
            metadata,
            ..
        } = self;
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| Error::conflict("namespace generation exhausted"))?;
        if receipt.dataset_id != dataset {
            return Err(Error::Corruption(
                "atomic Blob returned another dataset".into(),
            ));
        }
        let operation = operation_key(dataset, receipt.operation_id);
        let record = if let Some(mut existing) = reserved {
            if !matches!(existing.outcome, Outcome::Pending) {
                return Err(Error::conflict("reserved publication is no longer pending"));
            }
            if existing.request.dataset_id != dataset
                || existing.request.operation_id != receipt.operation_id
                || existing.request.key != key
            {
                return Err(Error::InvalidArgument(
                    "prepared receipt does not match reserved publication".into(),
                ));
            }
            if existing.request.expected_generation != previous {
                return Err(Error::conflict("namespace generation changed"));
            }
            {
                let operations = tx.open_table(OPERATIONS)?;
                let value = operations
                    .get(operation.as_slice())?
                    .ok_or_else(|| Error::corruption("reserved publication operation missing"))?;
                let stored = decode_operation(value.value(), dataset, receipt.operation_id)?;
                stored.check_request(&existing.request)?;
                if !matches!(stored.outcome, Outcome::Pending) {
                    return Err(Error::conflict("reserved publication is no longer pending"));
                }
            }
            existing.outcome = Outcome::Committed {
                generation,
                receipt,
            };
            existing.application_metadata = metadata.to_vec();
            existing
        } else {
            {
                let operations = tx.open_table(OPERATIONS)?;
                if let Some(value) = operations.get(operation.as_slice())? {
                    decode_operation(value.value(), dataset, receipt.operation_id)?;
                    return Ok(NativeCommit::OperationCollision(receipt.operation_id));
                }
            }
            let request = UploadRequest {
                dataset_id: dataset,
                operation_id: receipt.operation_id,
                key: key.to_owned(),
                expected_generation: previous,
            };
            request.validate()?;
            OperationRecord {
                request,
                outcome: Outcome::Committed {
                    generation,
                    receipt,
                },
                application_metadata: metadata.to_vec(),
            }
        };
        let object = record.committed_object()?;
        let bytes = record.encode()?;
        tx.open_table(OPERATIONS)?
            .insert(operation.as_slice(), bytes.as_slice())?;
        tx.open_table(OBJECTS)?.insert(encoded, bytes.as_slice())?;
        // No outbox message: Blob's terminal decision is already in the very same atomic root.
        Ok(NativeCommit::Published(object))
    }
}
