use crate::MetadataStore;
use crate::format::*;
use contracts::MetadataPort;
use model::*;
impl MetadataPort for MetadataStore {
    fn decision_outbox(&self) -> &dyn contracts::DecisionOutbox {
        self
    }

    fn begin_upload(&self, request: &UploadRequest) -> Result<()> {
        request.validate()?;
        let key = operation_key(request.dataset_id, request.operation_id);
        let transaction = self.database.begin_write()?;
        {
            let mut table = transaction.open_table(OPERATIONS)?;
            let existing = table
                .get(key.as_slice())?
                .map(|value| {
                    decode_operation(value.value(), request.dataset_id, request.operation_id)
                })
                .transpose()?;
            if let Some(record) = existing {
                record.check_request(request)?;
                if matches!(record.outcome, Outcome::Aborted) {
                    return Err(Error::conflict("operation was already aborted"));
                }
                crate::outbox::admit_upload(&self.outbox_len, &transaction, request)?;
                return Ok(());
            }
            crate::outbox::admit_upload(&self.outbox_len, &transaction, request)?;
            let bytes = OperationRecord::pending(request.clone()).encode()?;
            table.insert(key.as_slice(), bytes.as_slice())?;
        }
        transaction.commit()
    }

    fn commit_upload(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<ObjectCommit> {
        self.commit_object_record(request, receipt, ObjectCondition::Any, &[])
    }

    fn abort_upload(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationDecision> {
        let key = operation_key(dataset, operation);
        let transaction = self.database.begin_write()?;
        let decision;
        {
            let mut table = transaction.open_table(OPERATIONS)?;
            let mut record = {
                let value = table.get(key.as_slice())?.ok_or(Error::NotFound)?;
                decode_operation(value.value(), dataset, operation)?
            };
            if !matches!(record.outcome, Outcome::Pending) {
                let decision = record.decision()?;
                crate::outbox::enqueue(&self.outbox_len, &transaction, &record)?;
                drop(table);
                transaction.commit()?;
                return Ok(decision);
            }
            record.outcome = Outcome::Aborted;
            crate::outbox::enqueue(&self.outbox_len, &transaction, &record)?;
            let bytes = record.encode()?;
            table.insert(key.as_slice(), bytes.as_slice())?;
            decision = record.decision()?;
        }
        transaction.commit()?;
        Ok(decision)
    }

    fn decision(&self, dataset: DatasetId, operation: OperationId) -> Result<OperationDecision> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(OPERATIONS)?;
        let key = operation_key(dataset, operation);
        table
            .get_with(key.as_slice(), |raw| {
                decode_operation(raw, dataset, operation)?.decision()
            })?
            .ok_or(Error::NotFound)
    }

    fn head(&self, dataset: DatasetId, key: &str) -> Result<CommittedObject> {
        let namespace_key = object_key(dataset, key)?;
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(OBJECTS)?;
        table
            .get_with(namespace_key.as_slice(), |raw| {
                decode_object(raw, dataset, key)
            })?
            .ok_or(Error::NotFound)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreconditionRejectionPolicy {
    /// Leave the operation `Pending` on namespace precondition/generation conflict.
    KeepPending,
    /// Atomically transition the `Pending` operation to `Aborted` and enqueue the
    /// terminal decision in the outbox before returning the rejection error.
    AbortPending,
}

pub(crate) enum CommitRecordOutcome {
    Committed(ObjectCommit),
    Rejected(Error),
}

fn check_namespace_precondition(
    current: Option<&CommittedObject>,
    condition: ObjectCondition,
    expected_generation: u64,
) -> Result<u64> {
    match condition {
        ObjectCondition::Any => {}
        ObjectCondition::Missing => {
            if current.is_some() {
                return Err(Error::conflict("object exists"));
            }
        }
        ObjectCondition::Version(expected) => {
            let current = current.ok_or_else(|| Error::conflict("object no longer exists"))?;
            if ObjectInfo::from_blob(current.clone(), Vec::new())?.version != expected {
                return Err(Error::conflict("object version changed"));
            }
        }
    }
    let current_generation = current.map_or(0, |object| object.generation);
    if current_generation != expected_generation {
        return Err(Error::conflict("namespace generation changed"));
    }
    current_generation
        .checked_add(1)
        .ok_or_else(|| Error::conflict("namespace generation exhausted"))
}

impl MetadataStore {
    pub(crate) fn commit_object_record(
        &self,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectCommit> {
        for _ in 0..crate::database::COUNTER_CAS_RETRIES {
            let transaction = self.database.begin_write_for(request.dataset_id.0)?;
            let CommitRecordOutcome::Committed(committed) = self.commit_object_record_in(
                &transaction,
                request,
                receipt,
                condition,
                metadata,
                PreconditionRejectionPolicy::KeepPending,
            )?
            else {
                unreachable!("KeepPending returns precondition rejections directly as Err");
            };
            let _s3_event_guard = if committed.mutation != ObjectMutation::Replayed {
                self.stage_s3_created_event_in(
                    &transaction,
                    &committed.object,
                    metadata,
                    contracts::s3_events::publication_kind()
                        .unwrap_or(contracts::s3_events::ObjectCreatedKind::Put),
                )?
            } else {
                None
            };
            if transaction.commit_checked()? {
                return Ok(committed);
            }
        }
        Err(Error::conflict(
            "dataset quota counter contention exhausted retries",
        ))
    }

    /// Commit `request` inside `transaction`, reporting this call's own outcome: an operation
    /// that an earlier or concurrent call already committed is [`ObjectMutation::Replayed`].
    ///
    /// When `policy` is [`PreconditionRejectionPolicy::AbortPending`], a definitive namespace
    /// precondition or generation conflict transitions the `Pending` operation to `Aborted`
    /// and enqueues the terminal decision inside `transaction`, returning
    /// [`CommitRecordOutcome::Rejected`] so the caller commits that terminal transition before
    /// surfacing the conflict.
    pub(crate) fn commit_object_record_in(
        &self,
        transaction: &kv::WriteTransaction<'_>,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
        condition: ObjectCondition,
        metadata: &[u8],
        policy: PreconditionRejectionPolicy,
    ) -> Result<CommitRecordOutcome> {
        request.validate()?;
        validate_meta(metadata)?;
        if receipt.dataset_id != request.dataset_id || receipt.operation_id != request.operation_id
        {
            return Err(Error::InvalidArgument(
                "receipt does not belong to this operation".into(),
            ));
        }
        let key = operation_key(request.dataset_id, request.operation_id);
        let namespace_key = object_key(request.dataset_id, &request.key)?;
        let mut operations = transaction.open_table(OPERATIONS)?;
        let mut record = {
            let value = operations.get(key.as_slice())?.ok_or(Error::NotFound)?;
            decode_operation(value.value(), request.dataset_id, request.operation_id)?
        };
        record.check_request(request)?;
        match &record.outcome {
            Outcome::Committed {
                receipt: existing, ..
            } => {
                if existing != receipt || record.application_metadata != metadata {
                    return Err(Error::conflict(
                        "operation was committed with different content",
                    ));
                }
                let object = record.committed_object()?;
                crate::outbox::enqueue(&self.outbox_len, transaction, &record)?;
                return Ok(CommitRecordOutcome::Committed(ObjectCommit::replayed(
                    object,
                )));
            }
            Outcome::Aborted => return Err(Error::conflict("operation was already aborted")),
            Outcome::Pending => {}
        }
        let mut objects = transaction.open_table(OBJECTS)?;
        let current = objects
            .get(namespace_key.as_slice())?
            .map(|value| decode_object(value.value(), request.dataset_id, &request.key))
            .transpose()?;
        let generation = match check_namespace_precondition(
            current.as_ref(),
            condition,
            request.expected_generation,
        ) {
            Ok(generation) => generation,
            Err(rejection @ Error::Conflict(_))
                if policy == PreconditionRejectionPolicy::AbortPending =>
            {
                record.outcome = Outcome::Aborted;
                crate::outbox::enqueue(&self.outbox_len, transaction, &record)?;
                let bytes = record.encode()?;
                operations.insert(key.as_slice(), bytes.as_slice())?;
                return Ok(CommitRecordOutcome::Rejected(rejection));
            }
            Err(error) => return Err(error),
        };
        let prev_size = current.as_ref().map_or(0, |o| o.receipt.logical_bytes);
        record.outcome = Outcome::Committed {
            generation,
            receipt: receipt.clone(),
        };
        record.application_metadata = metadata.to_vec();
        crate::outbox::enqueue(&self.outbox_len, transaction, &record)?;
        let bytes = record.encode()?;
        objects.insert(namespace_key.as_slice(), bytes.as_slice())?;
        operations.insert(key.as_slice(), bytes.as_slice())?;
        drop((objects, operations));
        let delta = contracts::ops::signed_usage_delta(receipt.logical_bytes, prev_size);
        self.stage_dataset_bytes_delta(transaction, request.dataset_id, delta)?;
        record
            .committed_object()
            .map(ObjectCommit::applied)
            .map(CommitRecordOutcome::Committed)
    }
}
