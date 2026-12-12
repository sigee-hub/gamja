/// A validated signing identity. No Debug implementation can accidentally log its secrets.
#[derive(Clone)]
pub struct SigningCredential {
    pub secret_key: contracts::SecretString,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}

/// Send+Sync lazy resource-tag loader passed across async S3 authorization boundaries.
pub type S3LazyTagLoader<'a> = &'a (
        dyn Fn(&contracts::authz::ContextNeeds) -> model::Result<auth::authz::LazyResourceContext>
            + Send
            + Sync
    );

/// Rich S3 request authorization context forwarded to `auth::authz::Authorizer`.
pub struct S3AuthContext<'a> {
    pub action: &'a str,
    pub resource: &'a str,
    pub source_ip: Option<std::net::IpAddr>,
    pub secure_transport: Option<bool>,
    pub s3_prefix: Option<&'a str>,
    pub s3_delimiter: Option<&'a str>,
    pub s3_max_keys: Option<u64>,
    pub tag_loader: Option<S3LazyTagLoader<'a>>,
    pub request_id: Option<contracts::RequestId>,
}

impl<'a> S3AuthContext<'a> {
    pub fn new(action: &'a str, resource: &'a str) -> Self {
        Self {
            action,
            resource,
            source_ip: None,
            secure_transport: None,
            s3_prefix: None,
            s3_delimiter: None,
            s3_max_keys: None,
            tag_loader: None,
            request_id: None,
        }
    }

    pub fn with_authz_request<R>(
        &self,
        session_policy_json: Option<&str>,
        f: impl FnOnce(auth::authz::AuthzRequest<'_>) -> R,
    ) -> R {
        let mut req = auth::authz::AuthzRequest::new(self.action, self.resource);
        req.source_ip = self.source_ip;
        req.secure_transport = self.secure_transport;
        req.s3_prefix = self.s3_prefix;
        req.s3_delimiter = self.s3_delimiter;
        req.s3_max_keys = self.s3_max_keys;
        req.session_policy_json = session_policy_json;
        req.request_id = self.request_id;
        if let Some(loader) = self.tag_loader {
            let adapter = |needs: &contracts::authz::ContextNeeds| loader(needs);
            req.tag_loader = Some(&adapter);
            return f(req);
        }
        f(req)
    }
}

/// Authorization result for a signed S3 request. The owner comes from the authorization snapshot.
pub struct RequestAuthorization {
    pub allowed: bool,
    pub owner: contracts::s3_events::S3EventOwner,
}

impl From<bool> for RequestAuthorization {
    fn from(allowed: bool) -> Self {
        Self {
            allowed,
            owner: contracts::s3_events::S3EventOwner::Unverified,
        }
    }
}

pub type RequestPolicy =
    Box<dyn Fn(&S3AuthContext<'_>) -> model::Result<RequestAuthorization> + Send + Sync>;

pub struct RequestCredential {
    pub credential: SigningCredential,
    pub policy: RequestPolicy,
}

tokio::task_local! {
    pub(crate) static PUT_SIGNING: std::cell::RefCell<Option<(String, RequestCredential)>>;
}

pub(crate) fn take_request_credential(access: &str) -> Option<RequestCredential> {
    PUT_SIGNING
        .try_with(|session| {
            session
                .borrow_mut()
                .take()
                .and_then(|(key, session)| (key == access).then_some(session))
        })
        .ok()
        .flatten()
}

/// External-IAM bridge. Implementations offload raw record/cache misses from async executors.
#[async_trait::async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn request_credential(
        &self,
        _access_key: &str,
    ) -> model::Result<Option<RequestCredential>> {
        Ok(None)
    }
    async fn lookup(&self, access_key: &str) -> model::Result<Option<SigningCredential>>;
    async fn authorize(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> model::Result<bool>;
    async fn authorize_context(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        ctx: &S3AuthContext<'_>,
    ) -> model::Result<bool> {
        self.authorize(access_key, session_token, ctx.action, ctx.resource)
            .await
    }
    async fn authorize_context_with_owner(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        ctx: &S3AuthContext<'_>,
    ) -> model::Result<RequestAuthorization> {
        self.authorize_context(access_key, session_token, ctx)
            .await
            .map(RequestAuthorization::from)
    }
    async fn resolve_principal(
        &self,
        _access_key: &str,
        _session_token: Option<&str>,
    ) -> model::Result<Option<contracts::authz::Principal>> {
        Ok(None)
    }
}

pub(crate) struct Signer(pub std::sync::Arc<dyn CredentialProvider>);

#[async_trait::async_trait]
impl s3s::auth::S3Auth for Signer {
    async fn get_secret_key(&self, access_key: &str) -> s3s::S3Result<s3s::auth::SecretKey> {
        if PUT_SIGNING.try_with(|_| ()).is_ok()
            && valid_key(access_key)
            && let Some(mut session) = self
                .0
                .request_credential(access_key)
                .await
                .map_err(super::provider_error)?
        {
            validate(&session.credential)?;
            let secret = std::mem::take(&mut session.credential.secret_key);
            PUT_SIGNING.with(|slot| *slot.borrow_mut() = Some((access_key.to_owned(), session)));
            return Ok(secret.expose_secret().to_owned().into());
        }
        let credential = lookup(self.0.as_ref(), access_key).await?;
        Ok(credential.secret_key.expose_secret().to_owned().into())
    }
}

pub(crate) async fn lookup(
    provider: &dyn CredentialProvider,
    access_key: &str,
) -> s3s::S3Result<SigningCredential> {
    if !valid_key(access_key) {
        return Err(s3s::s3_error!(InvalidAccessKeyId));
    }
    let credential = provider
        .lookup(access_key)
        .await
        .map_err(super::provider_error)?
        .ok_or_else(|| s3s::s3_error!(InvalidAccessKeyId))?;
    validate(&credential)?;
    Ok(credential)
}

fn valid_key(access_key: &str) -> bool {
    !access_key.is_empty() && access_key.len() <= 128
}

fn validate(credential: &SigningCredential) -> s3s::S3Result<()> {
    if credential.secret_key.expose_secret().is_empty()
        || credential.secret_key.len() > 1024
        || credential.principal.is_empty()
        || credential.principal.len() > 256
        || credential
            .session_token
            .as_ref()
            .is_some_and(|token| token.is_empty() || token.len() > 4096)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    if credential
        .expires_at
        .is_some_and(|expiry| expiry <= crate::object::now())
    {
        return Err(s3s::s3_error!(ExpiredToken));
    }
    if credential.session_token.is_some() && credential.expires_at.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(())
}
