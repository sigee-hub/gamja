//! SigV4 signing lookup and current per-request authorization. No credential fallback in provider mode.
mod context;
pub mod provider;
mod token;

use crate::{
    authentication::provider::{S3AuthContext, S3LazyTagLoader},
    server::{ClientTransportMeta, State},
};
use auth::authz::ActorAuthority;
use context::{
    action, check_anonymous_authorizer, evaluate_authorizer_batch, extract_list_params,
    load_object_tags_lazy, resource, run_blocking_sync,
};
use contracts::{authz::ContextNeeds, s3_events::S3EventOwner};
use model::DatasetId;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
};
use std::sync::Arc;

#[derive(Clone)]
struct Identity {
    _lease: Option<Arc<dyn Send + Sync>>,
    bucket: Option<String>,
    dataset: Option<DatasetId>,
    access_key: String,
    principal: String,
    session_token: Option<String>,
    is_anonymous: bool,
}

pub(crate) struct Access(pub Arc<State>);

#[async_trait::async_trait]
impl S3Access for Access {
    async fn check(&self, context: &mut S3AccessContext<'_>) -> S3Result<()> {
        let transport = context
            .extensions_mut()
            .get::<ClientTransportMeta>()
            .copied()
            .unwrap_or_default();
        let req_id = context
            .extensions_mut()
            .get::<contracts::RequestId>()
            .copied();
        let bucket = context.s3_path().get_bucket_name();
        let key = context.s3_path().as_object().map(|(_, key)| key);
        let op = context.s3_op().name();
        let action = action(op);
        let resource = resource(bucket, key);
        let (s3_prefix, s3_delimiter, s3_max_keys) = extract_list_params(op, context.uri().query());

        let loader_state = self.0.clone();
        let loader_bucket = bucket.map(str::to_owned);
        let loader_key = key.map(str::to_owned);
        let loader =
            move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
                load_object_tags_lazy(
                    &loader_state,
                    loader_bucket.as_deref(),
                    loader_key.as_deref(),
                    needs,
                )
            };
        let auth_ctx = S3AuthContext {
            action: &action,
            resource: &resource,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            s3_prefix: s3_prefix.as_deref(),
            s3_delimiter: s3_delimiter.as_deref(),
            s3_max_keys,
            tag_loader: Some(&loader as S3LazyTagLoader<'_>),
            request_id: req_id,
        };

        let (mut identity, event_owner) = match context.credentials() {
            Some(credentials) => {
                let access_key = credentials.access_key.clone();
                let session_token = token::extract(context.headers(), context.uri())?;
                let Some(provider) = &self.0.config.security.credential_provider else {
                    return Err(s3s::s3_error!(AccessDenied));
                };
                let (credential, policy) = match provider::take_request_credential(&access_key) {
                    Some(session) => (session.credential, Some(session.policy)),
                    None => (
                        provider::lookup(provider.as_ref(), &access_key).await?,
                        None,
                    ),
                };
                if credential
                    .expires_at
                    .is_some_and(|expiry| expiry <= crate::object::now())
                {
                    return Err(s3s::s3_error!(ExpiredToken));
                }
                match (
                    credential.session_token.as_deref(),
                    session_token.as_deref(),
                ) {
                    (Some(expected), Some(supplied))
                        if model::crypto::ct_eq(expected.as_bytes(), supplied.as_bytes()) => {}
                    (None, None) => {}
                    _ => return Err(s3s::s3_error!(InvalidToken)),
                }
                let authorization = if let Some(policy) = policy {
                    run_blocking_sync(|| policy(&auth_ctx))
                } else {
                    provider
                        .authorize_context_with_owner(
                            &access_key,
                            session_token.as_deref(),
                            &auth_ctx,
                        )
                        .await
                }
                .map_err(provider_error)?;
                if !authorization.allowed {
                    return Err(s3s::s3_error!(AccessDenied));
                }
                (
                    Identity {
                        _lease: None,
                        bucket: None,
                        dataset: None,
                        access_key,
                        principal: credential.principal,
                        session_token,
                        is_anonymous: false,
                    },
                    authorization.owner,
                )
            }
            None => {
                let authorizer = self
                    .0
                    .config
                    .security
                    .authorizer
                    .as_ref()
                    .filter(|_| bucket.is_some())
                    .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
                if !check_anonymous_authorizer(authorizer, &auth_ctx).map_err(provider_error)? {
                    return Err(s3s::s3_error!(AccessDenied));
                }
                (
                    Identity {
                        _lease: None,
                        bucket: None,
                        dataset: None,
                        access_key: String::new(),
                        principal: "anonymous".to_owned(),
                        session_token: None,
                        is_anonymous: true,
                    },
                    S3EventOwner::Unverified,
                )
            }
        };
        if let Some(bucket) = bucket {
            let (dataset, lease) = resolve_and_enter_bucket(&self.0, bucket, op).await?;
            identity._lease = lease;
            identity.bucket = dataset.map(|_| bucket.to_owned());
            identity.dataset = dataset;
        }
        crate::server::bind_request_identity(
            &identity.principal,
            bind_publication_owner(identity.dataset, event_owner),
        );
        context.extensions_mut().insert(identity);
        Ok(())
    }
}

async fn resolve_and_enter_bucket(
    state: &State,
    bucket: &str,
    op: &str,
) -> S3Result<(Option<DatasetId>, Option<Arc<dyn Send + Sync>>)> {
    let is_lifecycle = op == "CreateBucket" || op == "DeleteBucket";
    if !is_lifecycle {
        let directory = Arc::clone(&state.config.security.bucket_directory);
        let bucket_name = bucket.to_owned();
        let (dataset, lease) = tokio::task::spawn_blocking(move || {
            enter_bucket_directory(directory.as_ref(), &bucket_name)
        })
        .await
        .map_err(|_| s3s::s3_error!(ServiceUnavailable))??;
        return Ok((Some(dataset), Some(lease)));
    }
    Ok((None, None))
}

fn enter_bucket_directory(
    directory: &dyn contracts::containers::Directory,
    bucket: &str,
) -> S3Result<(DatasetId, Arc<dyn Send + Sync>)> {
    let dataset = directory
        .bucket(bucket)
        .map_err(crate::object::storage_error)?;
    let lease = directory
        .enter(dataset)
        .map_err(crate::object::storage_error)?;
    if directory
        .bucket(bucket)
        .map_err(crate::object::storage_error)?
        != dataset
    {
        return Err(s3s::s3_error!(OperationAborted));
    }
    Ok((dataset, Arc::from(lease)))
}

pub(crate) fn authorize<T>(
    state: &State,
    request: &S3Request<T>,
    bucket: &str,
    _write: bool,
) -> S3Result<DatasetId> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        if web.target.namespace != bucket {
            return Err(s3s::s3_error!(AccessDenied));
        }
        return Ok(DatasetId(web.target.dataset));
    }
    if let Some(identity) = request.extensions.get::<Identity>()
        && identity.is_anonymous
    {
        if identity.bucket.as_deref() == Some(bucket)
            && let Some(dataset) = identity.dataset
        {
            return Ok(dataset);
        }
        return resolve_bucket(state, bucket);
    }
    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if state.config.security.credential_provider.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let identity = validated_identity(request)?;
    if identity.bucket.as_deref() == Some(bucket)
        && let Some(dataset) = identity.dataset
    {
        return Ok(dataset);
    }
    resolve_bucket(state, bucket)
}

fn bind_publication_owner(dataset: Option<DatasetId>, owner: S3EventOwner) -> S3EventOwner {
    let S3EventOwner::Verified {
        bucket_generation, ..
    } = &owner
    else {
        return S3EventOwner::Unverified;
    };
    let bound_dataset = bucket_generation
        .split(':')
        .next()
        .and_then(|part| part.parse::<u64>().ok())
        .map(DatasetId);
    if dataset.is_some() && dataset == bound_dataset {
        owner
    } else {
        S3EventOwner::Unverified
    }
}

fn validated_identity<T>(request: &S3Request<T>) -> S3Result<&Identity> {
    let identity = request
        .extensions
        .get::<Identity>()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if request
        .credentials
        .as_ref()
        .is_none_or(|credentials| credentials.access_key != identity.access_key)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(identity)
}

pub(crate) fn owner<T>(state: &State, request: &S3Request<T>) -> S3Result<String> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        return Ok(web.target.owner.clone());
    }
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Ok("anonymous".to_owned());
    }
    if state.config.security.credential_provider.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(validated_identity(request)?.principal.clone())
}

pub(crate) async fn resolve_actor_authority<T>(
    state: &State,
    request: &S3Request<T>,
) -> S3Result<ActorAuthority> {
    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    if let Some(principal) = provider
        .resolve_principal(&identity.access_key, identity.session_token.as_deref())
        .await
        .map_err(provider_error)?
    {
        return Ok(ActorAuthority::from_principal(&principal));
    }
    Ok(ActorAuthority::root())
}

#[doc(hidden)]
pub async fn authenticate_in_process<T>(
    gateway: &crate::Gateway,
    request: &mut S3Request<T>,
    bucket: &str,
    action: &str,
) -> model::Result<()> {
    let credentials = request
        .credentials
        .as_ref()
        .ok_or(model::Error::Unauthorized)?;
    let Some(provider) = &gateway.state.config.security.credential_provider else {
        return Err(model::Error::Unauthorized);
    };
    let res = resource(Some(bucket), None);
    let auth_ctx = S3AuthContext::new(action, &res);
    let cred = provider
        .lookup(&credentials.access_key)
        .await?
        .ok_or(model::Error::Unauthorized)?;
    if !provider
        .authorize_context(&credentials.access_key, None, &auth_ctx)
        .await?
    {
        return Err(model::Error::Unauthorized);
    }
    let dataset = resolve_bucket(&gateway.state, bucket).ok();
    request.extensions.insert(Identity {
        _lease: None,
        bucket: dataset.map(|_| bucket.to_owned()),
        dataset,
        access_key: credentials.access_key.clone(),
        principal: cred.principal,
        session_token: None,
        is_anonymous: false,
    });
    Ok(())
}

pub(crate) async fn allowed<T>(
    state: &State,
    request: &S3Request<T>,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<bool> {
    let transport = request
        .extensions
        .get::<ClientTransportMeta>()
        .copied()
        .unwrap_or_default();
    let res = resource(bucket, key);
    let loader_state = state;
    let loader_bucket = bucket.map(str::to_owned);
    let loader_key = key.map(str::to_owned);
    let loader = move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
        load_object_tags_lazy(
            loader_state,
            loader_bucket.as_deref(),
            loader_key.as_deref(),
            needs,
        )
    };
    let req_id = request.extensions.get::<contracts::RequestId>().copied();
    let auth_ctx = S3AuthContext {
        action,
        resource: &res,
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
        s3_prefix: None,
        s3_delimiter: None,
        s3_max_keys: None,
        tag_loader: Some(&loader as S3LazyTagLoader<'_>),
        request_id: req_id,
    };

    if request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous)
    {
        let Some(authorizer) = &state.config.security.authorizer else {
            return Ok(false);
        };
        return check_anonymous_authorizer(authorizer, &auth_ctx).map_err(provider_error);
    }

    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    provider
        .authorize_context(
            &identity.access_key,
            identity.session_token.as_deref(),
            &auth_ctx,
        )
        .await
        .map_err(provider_error)
}

/// Resolve the caller's principal and IAM policy snapshot once and evaluate `action` across
/// all `keys` in memory before bounded parallel execution.
pub(crate) async fn evaluate_batch_permissions<T>(
    state: &Arc<State>,
    request: &S3Request<T>,
    action: &str,
    bucket: &str,
    keys: &[&str],
) -> S3Result<Vec<bool>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let transport = request
        .extensions
        .get::<ClientTransportMeta>()
        .copied()
        .unwrap_or_default();
    let is_anonymous = request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous);

    if let Some(authorizer) = state.config.security.authorizer.clone() {
        let principal = if is_anonymous {
            Some(contracts::authz::Principal::anonymous())
        } else {
            let _ = request
                .credentials
                .as_ref()
                .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
            let Some(provider) = &state.config.security.credential_provider else {
                return Err(s3s::s3_error!(AccessDenied));
            };
            let identity = validated_identity(request)?;
            provider
                .resolve_principal(&identity.access_key, identity.session_token.as_deref())
                .await
                .map_err(provider_error)?
                .filter(|p| p.kind() != contracts::authz::PrincipalKind::StaticKey)
        };
        if let Some(principal) = principal {
            let eval_state = Arc::clone(state);
            let action = action.to_owned();
            let bucket = bucket.to_owned();
            let owned_keys: Vec<String> = keys.iter().map(|&k| k.to_owned()).collect();
            let req_id = request.extensions.get::<contracts::RequestId>().copied();
            return tokio::task::spawn_blocking(move || {
                let key_refs: Vec<&str> = owned_keys.iter().map(String::as_str).collect();
                let eval = || {
                    evaluate_authorizer_batch(
                        &eval_state,
                        &authorizer,
                        &principal,
                        &action,
                        &bucket,
                        &key_refs,
                        context::S3BatchAuthMeta {
                            transport,
                            request_id: req_id,
                        },
                    )
                };
                gateway_kit::with_blocking_request_id(req_id, eval)
            })
            .await
            .map_err(|_| s3s::s3_error!(InternalError))?
            .map_err(provider_error);
        }
    }

    if is_anonymous {
        return Ok(vec![false; keys.len()]);
    }
    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    let mut results = Vec::with_capacity(keys.len());
    use futures_util::StreamExt;
    let owned_keys: Vec<String> = keys.iter().map(|&k| k.to_owned()).collect();
    let req_id = request.extensions.get::<contracts::RequestId>().copied();
    let mut stream = futures_util::stream::iter(owned_keys.into_iter().map(|key| async move {
        let res = resource(Some(bucket), Some(&key));
        let loader_bucket = bucket.to_owned();
        let loader_key = key.clone();
        let loader =
            move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
                load_object_tags_lazy(state, Some(&loader_bucket), Some(&loader_key), needs)
            };
        let auth_ctx = S3AuthContext {
            action,
            resource: &res,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            s3_prefix: None,
            s3_delimiter: None,
            s3_max_keys: None,
            tag_loader: Some(&loader as S3LazyTagLoader<'_>),
            request_id: req_id,
        };
        provider
            .authorize_context(
                &identity.access_key,
                identity.session_token.as_deref(),
                &auth_ctx,
            )
            .await
            .map_err(provider_error)
    }))
    .buffered(16);
    while let Some(res) = stream.next().await {
        results.push(res?);
    }
    Ok(results)
}
/// Credential-provider failure: an unknown key is `InvalidAccessKeyId`, and a
/// provider fault or a concurrent provider update is `ServiceUnavailable` (the
/// request did not supply a failed precondition and may succeed on retry);
/// every other kind follows [`crate::object::storage_error`].
pub(crate) fn provider_error(error: model::Error) -> s3s::S3Error {
    use model::ErrorKind as K;
    match error.kind() {
        K::NotFound => s3s::s3_error!(InvalidAccessKeyId),
        K::Conflict | K::Corruption | K::Io | K::Backend => {
            s3s::s3_error!(error, ServiceUnavailable)
        }
        _ => crate::object::storage_error(error),
    }
}

pub(crate) fn resolve_bucket(state: &State, bucket: &str) -> S3Result<DatasetId> {
    let directory = &state.config.security.bucket_directory;
    let lookup = || {
        directory.bucket(bucket).map_err(|e| match e {
            model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
            e => crate::object::storage_error(e),
        })
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(lookup)
        }
        _ => lookup(),
    }
}
pub(crate) fn lease<T>(request: &S3Request<T>) -> Option<Arc<dyn Send + Sync>> {
    request
        .extensions
        .get::<Identity>()
        .and_then(|i| i._lease.clone())
        .or_else(|| {
            request
                .extensions
                .get::<crate::multipart::web::Identity>()
                .and_then(|i| i.target.lease.clone())
        })
}

#[cfg(test)]
pub(crate) fn insert_test_identity<T>(
    request: &mut S3Request<T>,
    access_key: &str,
    principal: &str,
) {
    request.extensions.insert(Identity {
        _lease: None,
        bucket: None,
        dataset: None,
        access_key: access_key.to_owned(),
        principal: principal.to_owned(),
        session_token: None,
        is_anonymous: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::{Container, Create, Directory, Kind};
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct TestDir {
        buckets: AtomicUsize,
        enters: AtomicUsize,
        next_ds: Mutex<Option<DatasetId>>,
        flip: AtomicBool,
        blocker: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl Directory for TestDir {
        fn containers(&self, _: Kind) -> model::Result<Vec<Container>> {
            Ok(Vec::new())
        }
        fn create(&self, _: Create) -> model::Result<Container> {
            Err(model::Error::InvalidArgument("unused".into()))
        }
        fn delete(&self, _: Kind, _: &str, _: u64) -> model::Result<()> {
            Ok(())
        }
        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            self.enters.fetch_add(1, Ordering::SeqCst);
            if self.flip.load(Ordering::SeqCst) {
                *self.next_ds.lock() = Some(DatasetId(99));
            }
            Ok(Box::new(()))
        }
        fn bucket(&self, name: &str) -> model::Result<DatasetId> {
            self.buckets.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.blocker.lock().take() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
            }
            if let Some(ds) = *self.next_ds.lock() {
                return Ok(ds);
            }
            match name {
                "bucket-a" => Ok(DatasetId(11)),
                "bucket-b" => Ok(DatasetId(22)),
                _ => Err(model::Error::NotFound),
            }
        }
    }

    struct DummyProv;
    #[async_trait::async_trait]
    impl crate::CredentialProvider for DummyProv {
        async fn lookup(&self, ak: &str) -> model::Result<Option<crate::SigningCredential>> {
            Ok(Some(crate::SigningCredential {
                secret_key: "secret".into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{ak}"),
            }))
        }
        async fn authorize(
            &self,
            _: &str,
            _: Option<&str>,
            _: &str,
            _: &str,
        ) -> model::Result<bool> {
            Ok(true)
        }
    }

    struct DummyObj;
    impl contracts::ObjectService for DummyObj {
        fn head_object(&self, _: DatasetId, _: &str) -> model::Result<model::ObjectInfo> {
            Err(model::Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn std::io::Read,
            _: model::ObjectCondition,
            _: &[u8],
        ) -> model::Result<model::PutOutcome> {
            Err(model::Error::NotFound)
        }
        fn get_range(
            &self,
            _: &model::ObjectInfo,
            _: u64,
            _: u64,
            _: &mut dyn std::io::Write,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn delete_object(
            &self,
            _: DatasetId,
            _: &str,
            _: model::ObjectCondition,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> model::Result<model::ObjectPage> {
            Ok(model::ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            })
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
    }

    fn make_state(dir: Arc<TestDir>) -> (tempfile::TempDir, Arc<State>) {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = crate::Config::new(crate::test_support::in_memory_persistent_state(), dir);
        cfg.security.credential_provider = Some(Arc::new(DummyProv));
        (
            tmp,
            crate::Gateway::new(Arc::new(DummyObj), cfg)
                .unwrap()
                .state
                .clone(),
        )
    }

    #[tokio::test]
    async fn actions_cached_identity_resolve_race_and_nonblocking_directory() {
        for (op, want) in [
            ("ListObjectsV2", "s3:ListBucket"),
            ("GetObject", "s3:GetObject"),
            ("PutObject", "s3:PutObject"),
            ("UploadPartCopy", "s3:PutObject"),
            ("DeleteObjects", "s3:DeleteObjects"),
            ("ListParts", "s3:ListMultipartUploadParts"),
            ("ListBuckets", "s3:ListAllMyBuckets"),
            ("GetObjectAttributes", "s3:GetObjectAttributes"),
        ] {
            let r = action(op);
            assert!(
                matches!(r, std::borrow::Cow::Borrowed(_)) && r.as_ref() == want,
                "{op}"
            );
        }
        let custom = action("CustomOperation");
        assert!(
            matches!(custom, std::borrow::Cow::Owned(_)) && custom.as_ref() == "s3:CustomOperation"
        );

        let dir = Arc::new(TestDir::default());
        let (_tmp, state) = make_state(dir.clone());
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .unwrap();
        assert_eq!(
            (
                ds,
                lease.is_some(),
                dir.buckets.load(Ordering::SeqCst),
                dir.enters.load(Ordering::SeqCst)
            ),
            (Some(DatasetId(11)), true, 2, 1)
        );
        let mut req = S3Request {
            input: (),
            method: http::Method::GET,
            uri: http::Uri::from_static("/bucket-a/key"),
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
        req.extensions.insert(Identity {
            _lease: lease,
            bucket: Some("bucket-a".into()),
            dataset: ds,
            access_key: "ak".into(),
            principal: "user:ak".into(),
            session_token: None,
            is_anonymous: false,
        });
        assert_eq!(
            (
                authorize(&state, &req, "bucket-a", false).unwrap(),
                dir.buckets.load(Ordering::SeqCst)
            ),
            (DatasetId(11), 2)
        );
        assert_eq!(
            (
                authorize(&state, &req, "bucket-b", false).unwrap(),
                dir.buckets.load(Ordering::SeqCst)
            ),
            (DatasetId(22), 3)
        );

        let dir = Arc::new(TestDir::default());
        dir.flip.store(true, Ordering::SeqCst);
        let (_tmp, state) = make_state(dir.clone());
        let err = resolve_and_enter_bucket(&state, "bucket-a", "GetObject")
            .await
            .err()
            .unwrap();
        assert_eq!(
            (err.code(), dir.enters.load(Ordering::SeqCst)),
            (&s3s::S3ErrorCode::OperationAborted, 1)
        );
        let (ds, lease) = resolve_and_enter_bucket(&state, "bucket-a", "DeleteBucket")
            .await
            .unwrap();
        assert!(ds.is_none() && lease.is_none() && dir.enters.load(Ordering::SeqCst) == 1);
    }

    #[test]
    fn cold_directory_check_does_not_block_current_thread_tokio_reactor() {
        let dir = Arc::new(TestDir::default());
        let (tx, rx) = std::sync::mpsc::channel();
        *dir.blocker.lock() = Some(rx);
        let (_tmp, state) = make_state(dir.clone());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let task = tokio::spawn(async move {
                    resolve_and_enter_bucket(&state, "bucket-a", "GetObject").await
                });
                while dir.buckets.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                tx.send(()).unwrap();
                let (ds, lease) = task.await.unwrap().unwrap();
                assert_eq!((ds, lease.is_some()), (Some(DatasetId(11)), true));
            });
    }
}
