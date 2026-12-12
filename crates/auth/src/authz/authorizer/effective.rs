//! `EffectiveSet` cache lookup and policy-document assembly for [`Authorizer`].

use super::Authorizer;
use crate::authz::{
    cache::{CachedAuthorization, EffectiveCacheKey, session_digest},
    context::cache_identity_key,
    types::{AuthzRequest, ResourcePolicyRecord, extract_s3_bucket_from_resource},
};
use contracts::authz::{
    Arn, AuthMethod, AuthzDoc, EffectiveSet, EffectiveSetInput, PolicyKind, Principal,
    PrincipalKind, builtin::peer_policy_for_role_name,
};
use model::Result;
use std::{collections::BTreeMap, sync::Arc};

impl Authorizer {
    pub(super) fn load_or_build_effective_set(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        policy_epoch: u64,
        resource_epoch: u64,
        capture_owner: bool,
    ) -> Result<CachedAuthorization> {
        let bucket = extract_s3_bucket_from_resource(req.resource);
        let principal_or_role_id = cache_identity_key(principal);
        let sess_digest = session_digest(
            req.inline_policy_json,
            req.session_policy_json,
            req.resource_policy_json,
            req.resource_policy_namespace,
        );
        let cache_key = EffectiveCacheKey {
            principal_or_role_id,
            policy_epoch,
            resource_epoch,
            session_doc_digest: sess_digest,
            resource_bucket: bucket.clone(),
        };

        if let Some(hit) = self.cache.authorization(&cache_key)
            && (!capture_owner || bucket.is_none() || hit.owner.is_some())
        {
            return Ok(hit);
        }
        let (resource_policy, owner) = match (bucket.as_deref(), capture_owner) {
            (Some(bucket), true) => {
                let (policy, owner) = self.store.get_s3_bucket_authorization(bucket)?;
                (policy, Some(owner))
            }
            (Some(bucket), false) => (self.store.get_resource_policy(bucket)?, None),
            (None, _) => (None, None),
        };
        let input = self.build_effective_input(principal, req, resource_policy)?;
        let entry = CachedAuthorization {
            set: Arc::new(EffectiveSet::build(input)?),
            owner,
        };
        self.cache.insert_authorization(cache_key, entry.clone());
        Ok(entry)
    }

    pub(super) fn build_live_effective_input(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
    ) -> Result<EffectiveSetInput> {
        let policy = extract_s3_bucket_from_resource(req.resource)
            .map(|bucket| self.store.get_resource_policy(&bucket))
            .transpose()?
            .flatten();
        self.build_effective_input(principal, req, policy)
    }

    fn build_effective_input(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        resource_policy: Option<ResourcePolicyRecord>,
    ) -> Result<EffectiveSetInput> {
        let mut input = EffectiveSetInput::default();
        let mut ns_boundaries = BTreeMap::new();

        match principal.kind() {
            PrincipalKind::RoleSession => {
                // Fail closed: an OIDC bearer RoleSession must have gone through verified
                // role assumption (carrying a non-empty role_session_name), never raw `aud`
                // pass-through.
                let bearer_role_verified = principal.auth_method() != AuthMethod::OidcBearer
                    || principal.role_session_name().is_some_and(|s| !s.is_empty());
                if bearer_role_verified
                    && let Some(role_name) = principal.role_name()
                    && let Some(bundle) = self
                        .store
                        .load_role_bundle(principal.namespace(), role_name)?
                    && bundle.role.enabled
                {
                    for pol in &bundle.attached_policies {
                        let doc_id = Arn::iam_policy(&pol.namespace, &pol.name).to_gamja_arn();
                        input.identity_docs.push(AuthzDoc {
                            doc_id,
                            authoring_namespace: pol.namespace.clone(),
                            kind: PolicyKind::Managed,
                            policy: self
                                .cache
                                .compile_cached(&pol.policy_json, PolicyKind::Managed)?,
                        });
                    }
                    if let Some(ref inline_json) = bundle.role.inline_policy_json {
                        let doc_id =
                            Arn::iam_role(&bundle.role.namespace, &bundle.role.name).to_gamja_arn();
                        input.identity_docs.push(AuthzDoc {
                            doc_id,
                            authoring_namespace: bundle.role.namespace.clone(),
                            kind: PolicyKind::Inline,
                            policy: self.cache.compile_cached(inline_json, PolicyKind::Inline)?,
                        });
                    }
                    if let Some(ref pb) = bundle.permission_boundary {
                        let doc_id = Arn::iam_policy(&pb.namespace, &pb.name).to_gamja_arn();
                        input.permission_boundary = Some(AuthzDoc {
                            doc_id,
                            authoring_namespace: pb.namespace.clone(),
                            kind: PolicyKind::Boundary,
                            policy: self
                                .cache
                                .compile_cached(&pb.policy_json, PolicyKind::Boundary)?,
                        });
                    }
                    ns_boundaries = bundle.namespace_boundaries;
                }
            }
            PrincipalKind::Peer => {
                if let Some(role_name) = principal.role_name()
                    && let Some(policy) = peer_policy_for_role_name(role_name)
                {
                    let doc_id = Arn::iam_policy("root", &format!("peer-builtin-{role_name}"))
                        .to_gamja_arn();
                    input.identity_docs.push(AuthzDoc {
                        doc_id,
                        authoring_namespace: "root".to_owned(),
                        kind: PolicyKind::Managed,
                        policy,
                    });
                }
            }
            PrincipalKind::StaticKey => {
                if let Some(inline_json) = req.inline_policy_json {
                    self.store
                        .load_ns_boundary_cached(principal.namespace(), &mut ns_boundaries)?;
                    let doc_id = principal.arn().to_owned();
                    input.identity_docs.push(AuthzDoc {
                        doc_id,
                        authoring_namespace: principal.namespace().to_owned(),
                        kind: PolicyKind::Inline,
                        policy: self.cache.compile_cached(inline_json, PolicyKind::Inline)?,
                    });
                }
            }
            PrincipalKind::Service | PrincipalKind::Anonymous => {}
        }

        if let Some(session_json) = req.session_policy_json {
            input.session_policy = Some(AuthzDoc {
                doc_id: "session:inline".to_owned(),
                authoring_namespace: principal.namespace().to_owned(),
                kind: PolicyKind::Session,
                policy: self
                    .cache
                    .compile_cached(session_json, PolicyKind::Session)?,
            });
        }

        if let Some(res_pol) = resource_policy {
            self.store
                .load_ns_boundary_cached(&res_pol.authoring_namespace, &mut ns_boundaries)?;
            let doc_id = Arn::s3_bucket(&res_pol.bucket).to_gamja_arn();
            input.resource_policy = Some(AuthzDoc {
                doc_id,
                authoring_namespace: res_pol.authoring_namespace,
                kind: PolicyKind::Resource,
                policy: self
                    .cache
                    .compile_cached(&res_pol.policy_json, PolicyKind::Resource)?,
            });
        } else if let Some(res_json) = req.resource_policy_json {
            let res_ns = req.resource_policy_namespace.unwrap_or("root").to_owned();
            self.store
                .load_ns_boundary_cached(&res_ns, &mut ns_boundaries)?;
            let doc_id = req.resource.to_owned();
            input.resource_policy = Some(AuthzDoc {
                doc_id,
                authoring_namespace: res_ns,
                kind: PolicyKind::Resource,
                policy: self.cache.compile_cached(res_json, PolicyKind::Resource)?,
            });
        }

        for (ns, ns_rec) in ns_boundaries {
            if let Some(ref b_json) = ns_rec.boundary_policy_json {
                let doc_id = Arn::iam_namespace(&ns).to_gamja_arn();
                input.namespace_boundaries.insert(
                    ns.clone(),
                    AuthzDoc {
                        doc_id,
                        authoring_namespace: ns,
                        kind: PolicyKind::Boundary,
                        policy: self.cache.compile_cached(b_json, PolicyKind::Boundary)?,
                    },
                );
            }
        }

        Ok(input)
    }
}
