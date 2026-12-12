//! AWS S3 `DeleteObjects` (`POST /{bucket}?delete`) batch deletion handler.
//!
//! Enforces bucket write access, AWS batch bounds (`1..=1000` keys), per-entry
//! validation and `s3:DeleteObject` IAM authorization, and bounded parallel
//! deletion via [`model::exec::global_fanout_pool`] with partial-success
//! partitioning and idempotent `NotFound` handling.

use super::super::storage_error;
use crate::{
    Gateway,
    authentication::{authorize, evaluate_batch_permissions},
    server::{
        State, capture_request_principal, capture_request_scope, with_request_principal_sync,
        with_request_scope_sync,
    },
};
use model::{
    DatasetId, Error, ObjectCondition,
    exec::global_fanout_pool,
    io::{Class, with_class},
};
use s3s::{
    S3ErrorCode, S3Request, S3Response, S3Result,
    dto::{
        DeleteObjectsInput, DeleteObjectsOutput, DeletedObject, Error as BatchError,
        ObjectIdentifier,
    },
};
use std::sync::Arc;

const MAX_DELETE_OBJECTS: usize = 1000;
const MAX_KEY_BYTES: usize = 4096;

struct DeleteTarget {
    key: String,
    version_id: Option<String>,
}

enum EntryOutcome {
    Deleted(DeletedObject),
    Error(BatchError),
}

pub(crate) async fn delete_objects_with_outcomes(
    gateway: &Gateway,
    req: S3Request<DeleteObjectsInput>,
) -> S3Result<(S3Response<DeleteObjectsOutput>, Vec<String>)> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    let objects = &req.input.delete.objects;
    if objects.is_empty() || objects.len() > MAX_DELETE_OBJECTS {
        return Err(s3s::s3_error!(
            MalformedXML,
            "Delete request must contain between 1 and 1000 objects"
        ));
    }

    let quiet = req.input.delete.quiet == Some(true);
    let mut outcomes: Vec<Option<EntryOutcome>> = Vec::with_capacity(objects.len());
    outcomes.resize_with(objects.len(), || None);
    let mut candidates: Vec<(usize, DeleteTarget)> = Vec::with_capacity(objects.len());

    for (idx, obj) in objects.iter().enumerate() {
        if let Err(err) = validate_entry(obj) {
            outcomes[idx] = Some(EntryOutcome::Error(err));
            continue;
        }
        candidates.push((
            idx,
            DeleteTarget {
                key: obj.key.clone(),
                version_id: obj.version_id.clone(),
            },
        ));
    }

    let mut targets: Vec<(usize, DeleteTarget)> = Vec::with_capacity(candidates.len());
    if !candidates.is_empty() {
        let keys: Vec<&str> = candidates.iter().map(|(_, t)| t.key.as_str()).collect();
        let permitted = evaluate_batch_permissions(
            &gateway.state,
            &req,
            "s3:DeleteObject",
            &req.input.bucket,
            &keys,
        )
        .await?;
        for ((idx, target), ok) in candidates.into_iter().zip(permitted) {
            if !ok {
                outcomes[idx] = Some(EntryOutcome::Error(entry_error(
                    target.key,
                    target.version_id,
                    S3ErrorCode::AccessDenied,
                    "Access Denied",
                )));
            } else {
                targets.push((idx, target));
            }
        }
    }

    if !targets.is_empty() {
        let state = gateway.state.clone();
        let executed = gateway
            .blocking(move || execute_targets(state, dataset, targets))
            .await?;
        for (idx, outcome) in executed {
            outcomes[idx] = Some(outcome);
        }
    }

    let (output, deleted_keys) = partition_outcomes(outcomes, quiet);
    Ok((S3Response::new(output), deleted_keys))
}

fn validate_entry(obj: &ObjectIdentifier) -> Result<(), BatchError> {
    if obj.key.is_empty() {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::InvalidArgument,
            "Object key must not be empty",
        ));
    }
    if obj.key.len() > MAX_KEY_BYTES {
        let msg = S3ErrorCode::KeyTooLongError
            .default_message()
            .unwrap_or("Your key is too long.");
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::KeyTooLongError,
            msg,
        ));
    }
    if obj.version_id.as_deref().is_some_and(|v| v != "null") {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::NotImplemented,
            "Object versioning is not implemented",
        ));
    }
    if obj.e_tag.is_some() || obj.last_modified_time.is_some() || obj.size.is_some() {
        return Err(entry_error(
            obj.key.clone(),
            obj.version_id.clone(),
            S3ErrorCode::NotImplemented,
            "Conditional DeleteObjects entry is not implemented",
        ));
    }
    Ok(())
}

fn entry_error(
    key: String,
    version_id: Option<String>,
    code: S3ErrorCode,
    message: impl Into<String>,
) -> BatchError {
    BatchError {
        key: Some(key),
        version_id,
        code: Some(code.as_str().to_owned()),
        message: Some(message.into()),
    }
}

fn storage_entry_error(target: DeleteTarget, error: Error) -> BatchError {
    let s3_err = storage_error(error);
    let code = s3_err.code().as_str().to_owned();
    let message = s3_err
        .message()
        .map(str::to_owned)
        .unwrap_or_else(|| code.clone());
    BatchError {
        key: Some(target.key),
        version_id: target.version_id,
        code: Some(code),
        message: Some(message),
    }
}

fn delete_single_key(state: &State, dataset: DatasetId, target: DeleteTarget) -> EntryOutcome {
    match state
        .storage
        .delete_object(dataset, &target.key, ObjectCondition::Any)
    {
        Ok(()) | Err(Error::NotFound) => EntryOutcome::Deleted(DeletedObject {
            key: Some(target.key),
            version_id: target.version_id,
            delete_marker: None,
            delete_marker_version_id: None,
        }),
        Err(error) => EntryOutcome::Error(storage_entry_error(target, error)),
    }
}

fn execute_targets(
    state: Arc<State>,
    dataset: DatasetId,
    targets: Vec<(usize, DeleteTarget)>,
) -> S3Result<Vec<(usize, EntryOutcome)>> {
    if targets.len() <= 1 {
        return Ok(targets
            .into_iter()
            .map(|(idx, target)| (idx, delete_single_key(&state, dataset, target)))
            .collect());
    }
    let scope = capture_request_scope();
    let principal = capture_request_principal();
    let owner = contracts::s3_events::publication_owner();
    global_fanout_pool()
        .map(targets, move |(idx, target)| {
            let outcome = with_request_scope_sync(scope.clone(), || {
                with_request_principal_sync(principal.as_deref(), || {
                    contracts::s3_events::with_publication_owner(owner.clone(), || {
                        with_class(Class::S3, || delete_single_key(&state, dataset, target))
                    })
                })
            });
            (idx, outcome)
        })
        .map_err(storage_error)
}

fn partition_outcomes(
    outcomes: Vec<Option<EntryOutcome>>,
    quiet: bool,
) -> (DeleteObjectsOutput, Vec<String>) {
    let mut deleted = Vec::new();
    let mut deleted_keys = Vec::new();
    let mut errors = Vec::new();
    for outcome in outcomes.into_iter().flatten() {
        match outcome {
            EntryOutcome::Deleted(entry) => {
                if let Some(ref key) = entry.key {
                    deleted_keys.push(key.clone());
                }
                if !quiet {
                    deleted.push(entry);
                }
            }
            EntryOutcome::Error(err) => errors.push(err),
        }
    }
    (
        DeleteObjectsOutput {
            deleted: (!quiet && !deleted.is_empty()).then_some(deleted),
            errors: (!errors.is_empty()).then_some(errors),
            request_charged: None,
        },
        deleted_keys,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, current_request_scope, with_request_scope_async};
    use contracts::ObjectService;
    use model::{ObjectInfo, ObjectPage, Result as ModelResult};
    use parking_lot::Mutex;
    use s3s::{
        S3,
        dto::{Delete, ETag},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::{Read, Write},
        sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[derive(Default)]
    struct BatchTestStore {
        keys: Mutex<BTreeSet<(u64, String)>>,
        failures: Mutex<BTreeMap<String, fn() -> Error>>,
        delete_calls: Mutex<Vec<String>>,
        barrier: Mutex<Option<Arc<Barrier>>>,
        observed_scopes: Mutex<Vec<Option<u64>>>,
        not_found_count: AtomicUsize,
    }

    impl BatchTestStore {
        fn seed(&self, dataset: DatasetId, key: &str) {
            self.keys.lock().insert((dataset.0, key.to_owned()));
        }

        fn contains(&self, dataset: DatasetId, key: &str) -> bool {
            self.keys.lock().contains(&(dataset.0, key.to_owned()))
        }

        fn fail_key(&self, key: &str, make_err: fn() -> Error) {
            self.failures.lock().insert(key.to_owned(), make_err);
        }
    }

    impl ObjectService for BatchTestStore {
        fn head_object(&self, _: DatasetId, _: &str) -> ModelResult<ObjectInfo> {
            Err(Error::NotFound)
        }

        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> ModelResult<model::PutOutcome> {
            Err(Error::NotFound)
        }

        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> ModelResult<()> {
            Err(Error::NotFound)
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            _: ObjectCondition,
        ) -> ModelResult<()> {
            self.delete_calls.lock().push(key.to_owned());
            self.observed_scopes
                .lock()
                .push(current_request_scope::<u64>().map(|v| *v));
            let barrier = self.barrier.lock().clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
            let failure = self.failures.lock().get(key).copied();
            if let Some(make_err) = failure {
                return Err(make_err());
            }
            if !self.keys.lock().remove(&(dataset.0, key.to_owned())) {
                self.not_found_count.fetch_add(1, Ordering::Relaxed);
                return Err(Error::NotFound);
            }
            Ok(())
        }

        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> ModelResult<ObjectPage> {
            Ok(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }

        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> ModelResult<()> {
            Err(Error::NotFound)
        }
    }

    fn build_gateway(
        store: Arc<BatchTestStore>,
        dir: &std::path::Path,
        policy_json: Option<&str>,
    ) -> Gateway {
        build_gateway_with_authz_counter(store, dir, policy_json).0
    }

    fn build_gateway_with_authz_counter(
        store: Arc<BatchTestStore>,
        _dir: &std::path::Path,
        policy_json: Option<&str>,
    ) -> (Gateway, Arc<AtomicUsize>) {
        let mut cfg = Config::new(
            crate::test_support::in_memory_persistent_state(),
            crate::test_support::StaticBucketDirectory::new([("bucket-a", DatasetId(1))]),
        );
        cfg.security.credential_provider =
            Some(crate::test_support::AllowAllTestProvider::arc("ak", "sk"));
        let authorize_context_calls = Arc::new(AtomicUsize::new(0));
        if let Some(json) = policy_json {
            let authz_tables = crate::test_support::mem_tables();
            let authz_store =
                Arc::new(auth::authz::AuthzStore::new(authz_tables, Default::default()).unwrap());
            authz_store
                .put_resource_policy(
                    &auth::authz::ActorAuthority::root(),
                    auth::authz::UpsertResourcePolicyInput {
                        bucket: "bucket-a".into(),
                        authoring_namespace: "root".into(),
                        policy_json: json.to_owned(),
                    },
                )
                .unwrap();
            let authorizer = Arc::new(auth::authz::Authorizer::new(
                authz_store,
                Arc::new(contracts::QuarantineSet::default()),
                Arc::new(auth::authz::DenialEmitter::new(
                    std::time::Duration::from_secs(60),
                    None,
                )),
                120_000,
                4096,
            ));
            let principal = contracts::authz::Principal::authenticated(
                contracts::authz::AuthenticatedPrincipalSpec {
                    kind: contracts::authz::PrincipalKind::RoleSession,
                    arn: "arn:aws:sts::000000000000:assumed-role/batch-role/s".into(),
                    namespace: "root".into(),
                    userid: "u1".into(),
                    role_name: Some("batch-role".into()),
                    role_session_name: Some("s".into()),
                    source_identity: None,
                    issuer: None,
                    sub: None,
                    aud: Vec::new(),
                    tags: BTreeMap::new(),
                    transitive_tag_keys: Vec::new(),
                    claims: BTreeMap::new(),
                    auth_method: contracts::authz::AuthMethod::SigV4,
                    expires_at: None,
                    revocation_epoch: None,
                    scim_active: true,
                    access_key_id: Some("ak".into()),
                    service_account_id: None,
                    peer_node_id: None,
                },
            )
            .unwrap();
            struct BatchAuthzProvider {
                authorizer: Arc<auth::authz::Authorizer>,
                principal: contracts::authz::Principal,
                authorize_context_calls: Arc<AtomicUsize>,
            }
            #[async_trait::async_trait]
            impl crate::CredentialProvider for BatchAuthzProvider {
                async fn lookup(
                    &self,
                    access_key: &str,
                ) -> ModelResult<Option<crate::SigningCredential>> {
                    Ok((access_key == "ak").then(|| crate::SigningCredential {
                        secret_key: "sk".into(),
                        session_token: None,
                        expires_at: None,
                        principal: "user:ak".into(),
                    }))
                }
                async fn authorize(
                    &self,
                    access_key: &str,
                    session_token: Option<&str>,
                    action: &str,
                    resource: &str,
                ) -> ModelResult<bool> {
                    let ctx = crate::S3AuthContext::new(action, resource);
                    self.authorize_context(access_key, session_token, &ctx)
                        .await
                }
                async fn authorize_context(
                    &self,
                    access_key: &str,
                    _session_token: Option<&str>,
                    ctx: &crate::S3AuthContext<'_>,
                ) -> ModelResult<bool> {
                    self.authorize_context_calls.fetch_add(1, Ordering::Relaxed);
                    if access_key != "ak" {
                        return Ok(false);
                    }
                    ctx.with_authz_request(None, |req| {
                        self.authorizer.authorize(&self.principal, &req)
                    })
                    .map(|d| d.is_allow())
                }
                async fn resolve_principal(
                    &self,
                    access_key: &str,
                    _session_token: Option<&str>,
                ) -> ModelResult<Option<contracts::authz::Principal>> {
                    Ok((access_key == "ak").then(|| self.principal.clone()))
                }
            }
            cfg.security.authorizer = Some(Arc::clone(&authorizer));
            cfg.security.credential_provider = Some(Arc::new(BatchAuthzProvider {
                authorizer,
                principal,
                authorize_context_calls: Arc::clone(&authorize_context_calls),
            }));
        }
        (Gateway::new(store, cfg).unwrap(), authorize_context_calls)
    }

    fn obj_id(key: impl Into<String>) -> ObjectIdentifier {
        ObjectIdentifier {
            e_tag: None,
            key: key.into(),
            last_modified_time: None,
            size: None,
            version_id: None,
        }
    }

    fn delete_req(
        objects: Vec<ObjectIdentifier>,
        quiet: Option<bool>,
    ) -> S3Request<DeleteObjectsInput> {
        let mut req = S3Request {
            input: DeleteObjectsInput {
                bucket: "bucket-a".into(),
                bypass_governance_retention: None,
                checksum_algorithm: None,
                delete: Delete { objects, quiet },
                expected_bucket_owner: None,
                mfa: None,
                request_payer: None,
            },
            method: http::Method::POST,
            uri: http::Uri::from_static("/bucket-a?delete"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(s3s::auth::Credentials {
                access_key: "ak".into(),
                secret_key: "sk".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        crate::authentication::insert_test_identity(&mut req, "ak", "user:ak");
        req
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_delete_50_keys_with_missing_is_idempotent_parallel_and_propagates_scope() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        for i in 0..35usize {
            store.seed(DatasetId(1), &format!("item-{i:02}"));
        }
        let gw = build_gateway(store.clone(), dir.path(), None);

        let objects: Vec<_> = (0..50usize)
            .map(|i| obj_id(format!("item-{i:02}")))
            .collect();
        let resp = gw.delete_objects(delete_req(objects, None)).await.unwrap();
        let deleted = resp.output.deleted.expect("deleted entries expected");
        assert!(resp.output.errors.is_none());
        assert_eq!(deleted.len(), 50);
        for (i, entry) in deleted.iter().enumerate() {
            assert_eq!(entry.key.as_deref(), Some(format!("item-{i:02}").as_str()));
            assert!(!store.contains(DatasetId(1), &format!("item-{i:02}")));
        }
        assert_eq!(store.not_found_count.load(Ordering::Relaxed), 15);

        // Single-key inline path
        store.seed(DatasetId(1), "solo");
        let solo = gw
            .delete_objects(delete_req(vec![obj_id("solo")], Some(false)))
            .await
            .unwrap();
        assert_eq!(solo.output.deleted.unwrap().len(), 1);
        assert!(solo.output.errors.is_none());
        assert!(!store.contains(DatasetId(1), "solo"));

        // Prove concurrent execution on global_fanout_pool + RequestScope propagation
        store.observed_scopes.lock().clear();
        let concurrency = (global_fanout_pool().active_workers() + 1).clamp(1, 4);
        assert!(
            concurrency >= 2,
            "global fanout pool should have >= 1 worker"
        );
        *store.barrier.lock() = Some(Arc::new(Barrier::new(concurrency)));
        let parallel_objs = (0..concurrency)
            .map(|i| obj_id(format!("par-{i}")))
            .collect::<Vec<_>>();
        let resp = with_request_scope_async(Some(Arc::new(99u64)), async {
            gw.delete_objects(delete_req(parallel_objs, None)).await
        })
        .await
        .unwrap();
        *store.barrier.lock() = None;
        assert_eq!(resp.output.deleted.unwrap().len(), concurrency);
        assert_eq!(*store.observed_scopes.lock(), vec![Some(99); concurrency]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quiet_mode_omits_deleted_while_returning_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        store.seed(DatasetId(1), "ok-1");
        store.seed(DatasetId(1), "ok-2");
        let gw = build_gateway(store.clone(), dir.path(), None);

        // All succeed in quiet mode -> deleted and errors both omitted.
        let resp = gw
            .delete_objects(delete_req(vec![obj_id("ok-1"), obj_id("ok-2")], Some(true)))
            .await
            .unwrap();
        assert!(resp.output.deleted.is_none());
        assert!(resp.output.errors.is_none());
        assert!(!store.contains(DatasetId(1), "ok-1"));
        assert!(!store.contains(DatasetId(1), "ok-2"));

        // Mixed success + failure in quiet mode -> deleted omitted, only errors returned.
        store.seed(DatasetId(1), "ok-3");
        store.seed(DatasetId(1), "locked");
        store.fail_key("locked", || Error::Conflict("worm locked".into()));
        let resp = gw
            .delete_objects(delete_req(
                vec![obj_id("ok-3"), obj_id("locked")],
                Some(true),
            ))
            .await
            .unwrap();
        assert!(resp.output.deleted.is_none());
        let errors = resp.output.errors.expect("error expected");
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].key.as_deref(), Some("locked"));
        assert_eq!(errors[0].code.as_deref(), Some("PreconditionFailed"));
        assert!(!store.contains(DatasetId(1), "ok-3"));
        assert!(store.contains(DatasetId(1), "locked"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn per_key_iam_deny_returns_access_denied_only_for_denied_keys() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        store.seed(DatasetId(1), "public/a");
        store.seed(DatasetId(1), "private/secret");
        store.seed(DatasetId(1), "public/b");
        let (gw, authz_ctx_calls) = build_gateway_with_authz_counter(
            store.clone(),
            dir.path(),
            Some(
                r#"{
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Deny", "Principal": "*", "Action": "s3:DeleteObject", "Resource": "arn:aws:s3:::bucket-a/private/*"},
                        {"Effect": "Allow", "Principal": "*", "Action": ["s3:DeleteObjects", "s3:DeleteObject"], "Resource": ["arn:aws:s3:::bucket-a", "arn:aws:s3:::bucket-a/*"]}
                    ]
                }"#,
            ),
        );

        let resp = gw
            .delete_objects(delete_req(
                vec![
                    obj_id("public/a"),
                    obj_id("private/secret"),
                    obj_id("public/b"),
                ],
                None,
            ))
            .await
            .unwrap();
        assert_eq!(authz_ctx_calls.load(Ordering::Relaxed), 0);
        let deleted = resp.output.deleted.expect("authorized keys deleted");
        let errors = resp.output.errors.expect("denied key error expected");
        assert_eq!(
            deleted
                .iter()
                .map(|d| d.key.as_deref().unwrap())
                .collect::<Vec<_>>(),
            vec!["public/a", "public/b"]
        );
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].key.as_deref(), Some("private/secret"));
        assert_eq!(errors[0].code.as_deref(), Some("AccessDenied"));
        assert_eq!(errors[0].message.as_deref(), Some("Access Denied"));
        assert!(!store.contains(DatasetId(1), "public/a"));
        assert!(!store.contains(DatasetId(1), "public/b"));
        assert!(store.contains(DatasetId(1), "private/secret"));
        assert!(
            !store
                .delete_calls
                .lock()
                .iter()
                .any(|k| k == "private/secret")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn validation_rejects_empty_and_over_1000_keys_and_isolates_bad_entries() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        let gw = build_gateway(store.clone(), dir.path(), None);

        let empty_err = gw
            .delete_objects(delete_req(Vec::new(), None))
            .await
            .unwrap_err();
        assert_eq!(empty_err.code(), &S3ErrorCode::MalformedXML);

        let too_many: Vec<_> = (0..1001usize).map(|i| obj_id(format!("k-{i}"))).collect();
        let over_err = gw
            .delete_objects(delete_req(too_many, None))
            .await
            .unwrap_err();
        assert_eq!(over_err.code(), &S3ErrorCode::MalformedXML);

        // Mixed per-entry validation failures must not abort valid keys.
        store.seed(DatasetId(1), "good-1");
        store.seed(DatasetId(1), "good-null-ver");
        let mut versioned = obj_id("versioned-key");
        versioned.version_id = Some("v123".into());
        let mut conditional = obj_id("cond-key");
        conditional.e_tag = Some(ETag::Strong("abc".into()));
        let mut null_ver = obj_id("good-null-ver");
        null_ver.version_id = Some("null".into());
        let oversized = obj_id("x".repeat(MAX_KEY_BYTES + 1));

        let resp = gw
            .delete_objects(delete_req(
                vec![
                    obj_id("good-1"),
                    obj_id(""),
                    oversized.clone(),
                    versioned,
                    conditional,
                    null_ver,
                ],
                None,
            ))
            .await
            .unwrap();
        let deleted = resp.output.deleted.expect("valid keys deleted");
        assert_eq!(deleted.len(), 2);
        assert_eq!(deleted[0].key.as_deref(), Some("good-1"));
        assert_eq!(deleted[0].version_id, None);
        assert_eq!(deleted[1].key.as_deref(), Some("good-null-ver"));
        assert_eq!(deleted[1].version_id.as_deref(), Some("null"));

        let errors = resp.output.errors.expect("invalid entry errors expected");
        assert_eq!(errors.len(), 4);
        assert_eq!(errors[0].key.as_deref(), Some(""));
        assert_eq!(errors[0].code.as_deref(), Some("InvalidArgument"));
        assert_eq!(errors[1].key.as_deref(), Some(oversized.key.as_str()));
        assert_eq!(errors[1].code.as_deref(), Some("KeyTooLongError"));
        assert_eq!(errors[2].key.as_deref(), Some("versioned-key"));
        assert_eq!(errors[2].version_id.as_deref(), Some("v123"));
        assert_eq!(errors[2].code.as_deref(), Some("NotImplemented"));
        assert_eq!(errors[3].key.as_deref(), Some("cond-key"));
        assert_eq!(errors[3].code.as_deref(), Some("NotImplemented"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn storage_failure_on_subset_returns_partial_deleted_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        for k in ["a", "worm-locked", "b", "io-fail", "c"] {
            store.seed(DatasetId(1), k);
        }
        store.fail_key("worm-locked", || Error::Conflict("retention active".into()));
        store.fail_key("io-fail", || {
            Error::Io(std::io::Error::other("internal disk path /dev/nvme0"))
        });
        let gw = build_gateway(store.clone(), dir.path(), None);

        let resp = gw
            .delete_objects(delete_req(
                ["a", "worm-locked", "b", "io-fail", "c"]
                    .into_iter()
                    .map(obj_id)
                    .collect(),
                None,
            ))
            .await
            .unwrap();
        let deleted = resp.output.deleted.expect("partial deleted expected");
        assert_eq!(
            deleted
                .iter()
                .map(|d| d.key.as_deref().unwrap())
                .collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );
        let errors = resp.output.errors.expect("partial errors expected");
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0].key.as_deref(), Some("worm-locked"));
        assert_eq!(errors[0].code.as_deref(), Some("PreconditionFailed"));
        assert_eq!(errors[1].key.as_deref(), Some("io-fail"));
        assert_eq!(errors[1].code.as_deref(), Some("InternalError"));
        assert!(
            !errors[1]
                .message
                .as_deref()
                .unwrap_or_default()
                .contains("/dev/nvme0")
        );
        assert!(!store.contains(DatasetId(1), "a"));
        assert!(!store.contains(DatasetId(1), "b"));
        assert!(!store.contains(DatasetId(1), "c"));
        assert!(store.contains(DatasetId(1), "worm-locked"));
        assert!(store.contains(DatasetId(1), "io-fail"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn batch_delete_1000_keys_evaluates_single_snapshot_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(BatchTestStore::default());
        let mut keys = Vec::with_capacity(1000);
        for i in 0..1000usize {
            let key = format!("bulk/k-{i:04}");
            store.seed(DatasetId(1), &key);
            keys.push(obj_id(key));
        }
        let (gw, authz_ctx_calls) = build_gateway_with_authz_counter(
            store.clone(),
            dir.path(),
            Some(
                r#"{
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Principal": "*", "Action": ["s3:DeleteObjects", "s3:DeleteObject"], "Resource": ["arn:aws:s3:::bucket-a", "arn:aws:s3:::bucket-a/bulk/*"]}
                    ]
                }"#,
            ),
        );

        let resp = gw.delete_objects(delete_req(keys, None)).await.unwrap();
        assert_eq!(authz_ctx_calls.load(Ordering::Relaxed), 0);
        assert!(resp.output.errors.is_none());
        let deleted = resp.output.deleted.expect("all 1000 keys deleted");
        assert_eq!(deleted.len(), 1000);
        assert!(!store.contains(DatasetId(1), "bulk/k-0000"));
        assert!(!store.contains(DatasetId(1), "bulk/k-0999"));
    }
}
