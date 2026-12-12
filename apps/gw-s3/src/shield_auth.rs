#![forbid(unsafe_code)]
//! SigV4 `CredentialProvider` with fail-closed `QuarantineSet` enforcement.

use contracts::iam_actions::{
    is_read_only_s3_action,
    s3::{DELETE_OBJECT, DELETE_OBJECTS, PUT_OBJECT},
};
use gateway_kit::{
    security::SecuritySyncTracker,
    sigv4::{eval_authorizer_in_place, is_session_quarantined, verify_session_token},
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;

pub(crate) struct GatewayCredentialProvider {
    authority: Arc<auth::Authority>,
    quarantine: Arc<contracts::QuarantineSet>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl GatewayCredentialProvider {
    pub(crate) fn new(
        authority: Arc<auth::Authority>,
        quarantine: Arc<contracts::QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self {
            authority,
            quarantine,
            sync_tracker,
        }
    }

    fn is_quarantined_for_action(&self, principal: &str, access_key: &str, action: &str) -> bool {
        is_session_quarantined(
            &self.authority,
            Some(&self.quarantine),
            principal,
            access_key,
            !is_read_only_s3_action(action),
        )
    }
}

#[async_trait::async_trait]
impl s3::CredentialProvider for GatewayCredentialProvider {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        let mut session = self
            .authority
            .signing_session(access)
            .await?
            .ok_or(Error::NotFound)?;
        let principal = std::mem::take(&mut session.credential.principal);
        let secret_key = std::mem::take(&mut session.credential.secret_key);
        let session_token = session.credential.session_token.take();
        let expires_at = session.credential.expires_at;
        let quarantine = Arc::clone(&self.quarantine);
        let authority = Arc::clone(&self.authority);
        let sync_tracker = Arc::clone(&self.sync_tracker);
        let access_owned = access.to_owned();
        let principal_for_policy = principal.clone();

        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key,
                session_token,
                expires_at,
                principal,
            },
            policy: Box::new(move |ctx: &s3::S3AuthContext<'_>| {
                if sync_tracker.is_stale_configured(now_ms()) {
                    return Ok(false.into());
                }
                let read_only = is_read_only_s3_action(ctx.action);
                if is_session_quarantined(
                    &authority,
                    Some(&quarantine),
                    &principal_for_policy,
                    &access_owned,
                    !read_only,
                ) {
                    return Ok(false.into());
                }
                if let Some(authz_principal) = session.authz_principal() {
                    eval_authorizer_with_policies(
                        authority.authorizer(),
                        authz_principal,
                        ctx,
                        session.inline_policy_json(),
                        session.session_policy_json(),
                        true,
                    )
                } else {
                    session
                        .allows(ctx.action, ctx.resource)
                        .map(s3::RequestAuthorization::from)
                }
            }),
        }))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .authority
            .lookup(access)
            .await?
            .map(|credential| s3::SigningCredential {
                secret_key: credential.secret_key,
                session_token: credential.session_token,
                expires_at: credential.expires_at,
                principal: credential.principal,
            }))
    }

    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let ctx = s3::S3AuthContext::new(action, resource);
        self.authorize_context(access, token, &ctx).await
    }

    async fn authorize_context(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<bool> {
        self.evaluate_context(access, token, ctx, false)
            .await
            .map(|decision| decision.allowed)
    }

    async fn authorize_context_with_owner(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
    ) -> Result<s3::RequestAuthorization> {
        self.evaluate_context(access, token, ctx, true).await
    }

    async fn resolve_principal(
        &self,
        access: &str,
        token: Option<&str>,
    ) -> Result<Option<contracts::authz::Principal>> {
        let Some(session) = self.authority.signing_session(access).await? else {
            return Ok(None);
        };
        if !verify_session_token(session.credential.session_token.as_deref(), token) {
            return Ok(None);
        }
        Ok(session.authz_principal().cloned())
    }
}

impl GatewayCredentialProvider {
    async fn evaluate_context(
        &self,
        access: &str,
        token: Option<&str>,
        ctx: &s3::S3AuthContext<'_>,
        capture_owner: bool,
    ) -> Result<s3::RequestAuthorization> {
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(false.into());
        }
        let Some(session) = self.authority.signing_session(access).await? else {
            return Ok(false.into());
        };
        if !verify_session_token(session.credential.session_token.as_deref(), token) {
            return Ok(false.into());
        }
        let principal_str = session.credential.principal.as_str();
        if self.is_quarantined_for_action(principal_str, access, ctx.action) {
            return Ok(false.into());
        }
        if let Some(authz_principal) = session.authz_principal() {
            eval_authorizer_in_place(|| {
                eval_authorizer_with_policies(
                    self.authority.authorizer(),
                    authz_principal,
                    ctx,
                    session.inline_policy_json(),
                    session.session_policy_json(),
                    capture_owner,
                )
            })
        } else {
            session
                .allows(ctx.action, ctx.resource)
                .map(s3::RequestAuthorization::from)
        }
    }
}

fn eval_authorizer_with_policies(
    authorizer: &auth::authz::Authorizer,
    principal: &contracts::authz::Principal,
    ctx: &s3::S3AuthContext<'_>,
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
    capture_owner: bool,
) -> Result<s3::RequestAuthorization> {
    ctx.with_authz_request(session_policy_json, |req| {
        let req = match inline_policy_json {
            Some(inline) => req.with_inline_policy(inline),
            None => req,
        };
        if capture_owner && matches!(ctx.action, PUT_OBJECT | DELETE_OBJECT | DELETE_OBJECTS) {
            let (decision, owner) = authorizer.authorize_s3_publication(principal, &req)?;
            Ok(s3::RequestAuthorization {
                allowed: decision.is_allow(),
                owner,
            })
        } else {
            authorizer
                .authorize(principal, &req)
                .map(|decision| decision.is_allow().into())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
        table::PlatformTableClient,
        test_support::MemTable,
    };
    use s3::CredentialProvider;

    #[tokio::test]
    async fn authority_provider_enforces_quarantine_and_short_circuits_reads() {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        auth_cfg.network.allow_insecure_loopback = true;
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwS3-Unit-Test-Admin-1234!".into()));
        let authority = auth::Authority::new(tables, auth_cfg).await.unwrap();
        let sess = authority
            .local_login(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("GwS3-Unit-Test-Admin-1234!".into()),
            )
            .await
            .unwrap();
        let created = authority
            .create_static_key(
                &sess.cookie,
                &sess.csrf_token,
                auth::static_key::CreateStaticKeyRequest {
                    name: "s3-shield-unit".into(),
                    description: "unit".into(),
                    namespace: None,
                    role_arn: None,
                    policy_json: Some(
                        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":["arn:aws:s3:::docs","arn:aws:s3:::docs/*"]}]}"#.into(),
                    ),
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        let ak = created.access_key;
        let expected_principal = format!("static:{ak}");

        let quarantine = Arc::new(contracts::QuarantineSet::new());
        let sync_tracker = Arc::new(SecuritySyncTracker::with_default_staleness(now_ms()));
        let provider = GatewayCredentialProvider::new(
            Arc::clone(&authority),
            Arc::clone(&quarantine),
            sync_tracker,
        );

        let rc = provider.request_credential(&ak).await.unwrap().unwrap();
        assert!(
            (rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
            .allowed
        );
        let put = s3::S3AuthContext::new(PUT_OBJECT, "arn:aws:s3:::docs/a.txt");
        let result = (rc.policy)(&put).unwrap();
        assert!(result.allowed);
        assert_eq!(result.owner, contracts::s3_events::S3EventOwner::Unverified);

        let store = authority.authz_store();
        let owner = store
            .record_bucket_owner("docs", "tenant-a", "12:3")
            .unwrap();
        let result = (rc.policy)(&put).unwrap();
        assert!(result.allowed);
        assert_eq!(
            result.owner,
            contracts::s3_events::S3EventOwner::Verified {
                namespace: "tenant-a".into(),
                bucket_generation: format!("12:3:{}", owner.generation),
            }
        );
        store.put_resource_policy(
            &auth::authz::ActorAuthority::root(),
            auth::authz::UpsertResourcePolicyInput {
                bucket: "docs".into(),
                authoring_namespace: "root".into(),
                policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::docs/a.txt"}]}"#.into(),
            },
        ).unwrap();
        assert!(!(rc.policy)(&put).unwrap().allowed);
        store
            .delete_resource_policy(&auth::authz::ActorAuthority::root(), "docs")
            .unwrap();

        quarantine
            .quarantine(QuarantinedPrincipal {
                target: QuarantineTarget {
                    principal_id: expected_principal,
                    reason: "burst".into(),
                    worm_lock_id: None,
                },
                incident_id: "inc-1".into(),
                quarantined_at_ms: 1_700_000_000_000,
                quarantined_by: "test".into(),
            })
            .unwrap();
        assert!(
            (rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
            .allowed
        );
        assert!(
            !(rc.policy)(&s3::S3AuthContext::new(
                "s3:PutObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
            .allowed
        );
        quarantine.set_block_reads(true);
        assert!(
            !(rc.policy)(&s3::S3AuthContext::new(
                "s3:GetObject",
                "arn:aws:s3:::docs/a.txt"
            ))
            .unwrap()
            .allowed
        );
        assert!(provider.request_credential("missing").await.is_err());
    }
}
