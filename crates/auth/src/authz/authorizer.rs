//! Single 4-stage `Authorizer` pipeline (`Credential` -> `Quarantine` -> `Staleness` -> `Policy`).

mod effective;
mod trace_filter;

use super::{
    cache::EffectiveSetCache,
    context::build_request_context,
    denial::DenialEmitter,
    store::{AuthzEpochTracker, AuthzStore},
    types::{AuthzRequest, CapabilityResult, LazyResourceContext, MAX_CAPABILITIES_BATCH},
};
use crate::VerificationFreshness;
use contracts::{
    QuarantineSet,
    authz::{
        AuthMethod, Decision, DenyReason, EffectiveSet, EvalStage, EvalTrace, NoTrace, Principal,
        PrincipalKind, Recorder, StageOutcome, Tracer, arn_pattern_may_overlap_prefix, evaluate,
        needs,
    },
    iam_actions::is_read_only_action,
    s3_events::S3EventOwner,
};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

/// Hook checking whether a federated issuer URL is currently active.
pub type ActiveIssuerCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Optional hook checking whether a credential has been explicitly revoked.
pub type CredentialRevokedCheck = Arc<dyn Fn(&Principal) -> bool + Send + Sync>;

/// Snapshot of authz epochs and wall-clock timestamp shared across a single authorization scope.
#[derive(Clone, Copy, Debug)]
pub(super) struct EvalSnapshot {
    pub(super) policy_epoch: u64,
    pub(super) resource_epoch: u64,
    pub(super) now_ms: u64,
}

enum PreparedEval {
    PrePolicyDeny(EvalStage, &'static str, DenyReason),
    Policy(
        Arc<EffectiveSet>,
        Option<LazyResourceContext>,
        u64,
        S3EventOwner,
    ),
}

/// Unified 4-stage IAM authorization evaluator with bounded `EffectiveSet` caching.
pub struct Authorizer {
    store: Arc<AuthzStore>,
    cache: Arc<EffectiveSetCache>,
    quarantine: Arc<QuarantineSet>,
    denials: Arc<DenialEmitter>,
    clock: Arc<dyn Clock>,
    max_staleness_ms: u64,
    last_security_sync_ms: Arc<AtomicU64>,
    revocation_epoch: Arc<AtomicU64>,
    local_authz_epochs: Arc<AuthzEpochTracker>,
    is_issuer_active: ActiveIssuerCheck,
    is_credential_revoked: CredentialRevokedCheck,
}

impl Authorizer {
    pub fn new(
        store: Arc<AuthzStore>,
        quarantine: Arc<QuarantineSet>,
        denials: Arc<DenialEmitter>,
        max_staleness_ms: u64,
        cache_max_bytes: usize,
    ) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let now_ms = clock.now_ms();
        let local_authz_epochs = store.local_epochs_handle();
        Self {
            store,
            cache: Arc::new(EffectiveSetCache::new(cache_max_bytes)),
            quarantine,
            denials,
            clock,
            max_staleness_ms,
            last_security_sync_ms: Arc::new(AtomicU64::new(now_ms)),
            revocation_epoch: Arc::new(AtomicU64::new(0)),
            local_authz_epochs,
            is_issuer_active: Arc::new(|_| true),
            is_credential_revoked: Arc::new(|_| false),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        let now_ms = clock.now_ms();
        self.clock = clock;
        self.last_security_sync_ms.store(now_ms, Ordering::Release);
        self
    }

    pub fn with_issuer_check(mut self, check: ActiveIssuerCheck) -> Self {
        self.is_issuer_active = check;
        self
    }

    pub fn with_shared_epochs(
        mut self,
        last_security_sync_ms: Arc<AtomicU64>,
        revocation_epoch: Arc<AtomicU64>,
    ) -> Self {
        self.last_security_sync_ms = last_security_sync_ms;
        self.revocation_epoch = revocation_epoch;
        self
    }

    pub fn with_authz_epochs(mut self, local_authz_epochs: Arc<AuthzEpochTracker>) -> Self {
        self.local_authz_epochs = local_authz_epochs;
        self
    }

    pub fn store(&self) -> &Arc<AuthzStore> {
        &self.store
    }

    pub fn cache(&self) -> &Arc<EffectiveSetCache> {
        &self.cache
    }

    pub fn invalidate_cache(&self) {
        self.cache.clear();
    }

    pub fn denials(&self) -> &Arc<DenialEmitter> {
        &self.denials
    }

    pub fn record_security_sync_at(&self, now_ms: u64) {
        self.last_security_sync_ms
            .fetch_max(now_ms, Ordering::AcqRel);
    }

    pub fn record_security_sync(&self) {
        self.record_security_sync_at(self.clock.now_ms());
    }

    /// Execute the canonical 4-stage pipeline (`Credential` -> `Quarantine` -> `Staleness` -> `Policy`)
    /// on the steady-state cached Data-Plane path.
    pub fn authorize(&self, principal: &Principal, req: &AuthzRequest<'_>) -> Result<Decision> {
        self.authorize_with_freshness(principal, req, VerificationFreshness::CachedDataPlane)
    }

    /// Execute the 4-stage pipeline honoring `freshness`:
    /// - `CachedDataPlane`: uses synced `local_authz_epochs`, local `QuarantineSet`, and bounded
    ///   `EffectiveSetCache`.
    /// - `LiveControlPlane`: enforces live `consistent_read: true` quarantine against
    ///   `_gamja.shield.quarantine` and builds the `EffectiveSet` directly from the live store
    ///   (bypassing `EffectiveSetCache`), failing closed on any storage/RPC error.
    pub fn authorize_with_freshness(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        freshness: VerificationFreshness,
    ) -> Result<Decision> {
        self.authorize_with_owner(principal, req, freshness, false)
            .map(|(decision, _)| decision)
    }

    /// Authorize an S3 publication and return the owner observed with the bucket policy.
    pub fn authorize_s3_publication(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
    ) -> Result<(Decision, S3EventOwner)> {
        self.authorize_with_owner(principal, req, VerificationFreshness::CachedDataPlane, true)
    }

    fn authorize_with_owner(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        freshness: VerificationFreshness,
        capture_owner: bool,
    ) -> Result<(Decision, S3EventOwner)> {
        let snapshot = self.eval_snapshot(freshness)?;
        match self.prepare_stage4(principal, req, freshness, snapshot, capture_owner)? {
            PreparedEval::PrePolicyDeny(stage, detail, reason) => {
                let kind = reason.kind;
                let build_trace = || {
                    let mut tracer = Recorder::new();
                    tracer.record_stage(stage, StageOutcome::Denied, detail);
                    tracer.into_eval_trace(Decision::Deny(DenyReason::new(kind)))
                };
                Ok((
                    self.finalize_deny(principal, req, reason, snapshot.now_ms, build_trace),
                    S3EventOwner::Unverified,
                ))
            }
            PreparedEval::Policy(effective, lazy, now_secs, owner) => {
                let ctx = build_request_context(principal, req, now_secs, lazy.as_ref());
                match evaluate(&effective, &ctx, &mut NoTrace) {
                    Decision::Allow => Ok((Decision::Allow, owner)),
                    Decision::Deny(reason) => {
                        let build_trace = || {
                            let mut tracer = Recorder::new();
                            let traced = evaluate(&effective, &ctx, &mut tracer);
                            tracer.into_eval_trace(traced)
                        };
                        Ok((
                            self.finalize_deny(
                                principal,
                                req,
                                reason,
                                snapshot.now_ms,
                                build_trace,
                            ),
                            S3EventOwner::Unverified,
                        ))
                    }
                }
            }
        }
    }

    fn finalize_deny(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        reason: DenyReason,
        at_ms: u64,
        mut build_trace: impl FnMut() -> EvalTrace,
    ) -> Decision {
        if self.denials.record_sink().is_some() {
            self.denials
                .record_denial(principal, req, reason.kind, at_ms, build_trace);
            Decision::Deny(reason)
        } else {
            self.denials
                .emit(principal, req.action, req.resource, &reason);
            Decision::Deny(reason.with_trace(build_trace()))
        }
    }

    /// Execute the 4-stage pipeline with bounded [`Recorder`] trace (`<= 2_000` statement entries).
    pub fn explain(&self, principal: &Principal, req: &AuthzRequest<'_>) -> Result<EvalTrace> {
        self.explain_with_freshness(principal, req, VerificationFreshness::CachedDataPlane)
    }

    /// Execute the 4-stage pipeline with bounded [`Recorder`] trace and explicit `freshness`.
    pub fn explain_with_freshness(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        freshness: VerificationFreshness,
    ) -> Result<EvalTrace> {
        let snapshot = self.eval_snapshot(freshness)?;
        let mut tracer = Recorder::new();
        let decision = self.evaluate_inner(principal, req, freshness, snapshot, &mut tracer)?;
        Ok(tracer.into_eval_trace(decision))
    }

    /// Batch-evaluate up to 256 `(action, resource)` capability checks for `principal`.
    pub fn capabilities(
        &self,
        principal: &Principal,
        reqs: &[AuthzRequest<'_>],
    ) -> Result<Vec<CapabilityResult>> {
        self.capabilities_with_freshness(principal, reqs, VerificationFreshness::CachedDataPlane)
    }

    /// Batch-evaluate up to 256 `(action, resource)` capability checks with explicit `freshness`,
    /// resolving the authz epoch pair once per batch scope.
    pub fn capabilities_with_freshness(
        &self,
        principal: &Principal,
        reqs: &[AuthzRequest<'_>],
        freshness: VerificationFreshness,
    ) -> Result<Vec<CapabilityResult>> {
        if reqs.len() > MAX_CAPABILITIES_BATCH {
            return Err(Error::InvalidArgument(
                "capabilities batch exceeds maximum of 256 checks".into(),
            ));
        }
        let snapshot = self.eval_snapshot(freshness)?;
        let mut out = Vec::with_capacity(reqs.len());
        for req in reqs {
            let decision =
                self.evaluate_inner(principal, req, freshness, snapshot, &mut NoTrace)?;
            out.push(CapabilityResult {
                action: req.action.to_owned(),
                resource: req.resource.to_owned(),
                decision,
            });
        }
        Ok(out)
    }

    pub(super) fn eval_snapshot(&self, freshness: VerificationFreshness) -> Result<EvalSnapshot> {
        let (policy_epoch, resource_epoch) = match freshness {
            VerificationFreshness::CachedDataPlane => self.local_authz_epochs.load_pair(),
            VerificationFreshness::LiveControlPlane => {
                let (policy_epoch, resource_epoch) = self.store.epoch_pair()?;
                self.local_authz_epochs
                    .observe_pair(policy_epoch, resource_epoch);
                (policy_epoch, resource_epoch)
            }
        };
        Ok(EvalSnapshot {
            policy_epoch,
            resource_epoch,
            now_ms: self.clock.now_ms(),
        })
    }

    /// Run Stages 1-3 (`Credential`, `Quarantine`, `Staleness`) and, if all pass, load the
    /// Stage 4 `EffectiveSet` and lazy resource context once so a deny-path `Recorder` re-run
    /// reuses the exact same policy set and external context without duplicate loader/store calls.
    fn prepare_stage4(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        freshness: VerificationFreshness,
        snapshot: EvalSnapshot,
        capture_owner: bool,
    ) -> Result<PreparedEval> {
        // Keep the structured AuthzRequest ID separate from the ambient log span: both
        // are useful when diagnosing correlation across asynchronous gateway boundaries.
        if let Some(id) = req.request_id {
            model::log::debug(
                "authz",
                "evaluate request",
                &[
                    model::log::Field::display("authz_request_id", &id),
                    model::log::Field::str("action", req.action),
                    model::log::Field::str("resource", req.resource),
                ],
            );
        }
        let now_ms = snapshot.now_ms;
        let now_secs = now_ms / 1_000;

        // Stage 1: Credential validity, revocation epoch, issuer status, SCIM active kill-switch.
        if let Some(reason) = self.check_credential_stage(principal, now_secs) {
            return Ok(PreparedEval::PrePolicyDeny(
                EvalStage::Credential,
                "denied at stage Credential",
                reason,
            ));
        }

        // Stage 2: Ransomware-shield Quarantine (local wait-free on CachedDataPlane;
        // `consistent_read: true` against `_gamja.shield.quarantine` on LiveControlPlane).
        if self.check_quarantine_stage(principal, req.action, freshness, now_secs)? {
            return Ok(PreparedEval::PrePolicyDeny(
                EvalStage::Quarantine,
                "denied at stage Quarantine",
                DenyReason::QUARANTINE,
            ));
        }

        // Stage 3: Security sync staleness (> 120s default).
        if self.check_staleness_stage(now_ms) {
            return Ok(PreparedEval::PrePolicyDeny(
                EvalStage::Staleness,
                "denied at stage Staleness",
                DenyReason::STALENESS,
            ));
        }

        // Stage 4: Policy evaluation (cached EffectiveSet on CachedDataPlane; live store read on
        // LiveControlPlane so cached-mode entries can never be mistaken for a live generation).
        let (effective, owner) = match freshness {
            VerificationFreshness::CachedDataPlane => {
                let entry = self.load_or_build_effective_set(
                    principal,
                    req,
                    snapshot.policy_epoch,
                    snapshot.resource_epoch,
                    capture_owner,
                )?;
                (entry.set, entry.owner.unwrap_or_default())
            }
            VerificationFreshness::LiveControlPlane => {
                let input = self.build_live_effective_input(principal, req)?;
                (
                    Arc::new(EffectiveSet::build(input)?),
                    S3EventOwner::Unverified,
                )
            }
        };
        let ctx_needs = needs(&effective, req.action);
        let lazy = if (ctx_needs.needs_resource_tags
            || ctx_needs.needs_existing_object_tags
            || ctx_needs.needs_leading_keys)
            && let Some(loader) = req.tag_loader
        {
            Some(loader(&ctx_needs)?)
        } else {
            None
        };
        Ok(PreparedEval::Policy(effective, lazy, now_secs, owner))
    }

    pub(super) fn evaluate_inner<T: Tracer>(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        freshness: VerificationFreshness,
        snapshot: EvalSnapshot,
        tracer: &mut T,
    ) -> Result<Decision> {
        match self.prepare_stage4(principal, req, freshness, snapshot, false)? {
            PreparedEval::PrePolicyDeny(stage, detail, reason) => {
                tracer.record_stage(stage, StageOutcome::Denied, detail);
                Ok(Decision::Deny(reason))
            }
            PreparedEval::Policy(effective, lazy, now_secs, _) => {
                let ctx = build_request_context(principal, req, now_secs, lazy.as_ref());
                Ok(evaluate(&effective, &ctx, tracer))
            }
        }
    }

    /// True when `principal` is allowed `action` across the entire `wildcard_arn` subtree
    /// with no partial/conditional `Deny` rules that could restrict individual child objects.
    pub fn covers_prefix_unconditionally(
        &self,
        principal: &Principal,
        action: &str,
        wildcard_arn: &str,
    ) -> Result<bool> {
        let prefix = wildcard_arn.trim_end_matches('*');
        let probe_arn = format!("{prefix}__gamja_prefix_probe_0123456789abcdef__");
        let request_id = model::log::current_request_id()
            .and_then(|id| contracts::RequestId::parse_strict(&id).ok());
        let mut req = AuthzRequest::new(action, wildcard_arn);
        req.request_id = request_id;
        let mut probe_req = AuthzRequest::new(action, &probe_arn);
        probe_req.request_id = request_id;
        if !self.authorize(principal, &req)?.is_allow()
            || !self.authorize(principal, &probe_req)?.is_allow()
        {
            return Ok(false);
        }
        let input = self.build_live_effective_input(principal, &req)?;
        let action_lower = action.to_ascii_lowercase();
        let mut docs: Vec<&contracts::authz::CompiledPolicy> = input
            .identity_docs
            .iter()
            .map(|d| d.policy.as_ref())
            .collect();
        docs.extend(
            input
                .namespace_boundaries
                .values()
                .map(|d| d.policy.as_ref()),
        );
        if let Some(d) = &input.permission_boundary {
            docs.push(d.policy.as_ref());
        }
        if let Some(d) = &input.session_policy {
            docs.push(d.policy.as_ref());
        }
        if let Some(d) = &input.resource_policy {
            docs.push(d.policy.as_ref());
        }
        for doc in docs {
            for stmt in &doc.statements {
                let matches_act = if stmt.negated_actions {
                    !stmt.actions.iter().any(|a| a.matches(&action_lower))
                } else {
                    stmt.actions.iter().any(|a| a.matches(&action_lower))
                };
                if !matches_act {
                    continue;
                }
                if stmt.effect == contracts::authz::Effect::Deny {
                    let touches_prefix = stmt.negated_resources
                        || stmt
                            .resources
                            .iter()
                            .any(|tpl| arn_pattern_may_overlap_prefix(&tpl.raw, prefix));
                    if touches_prefix {
                        return Ok(false);
                    }
                } else if !stmt.conditions.is_empty() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn check_credential_stage(&self, principal: &Principal, now_secs: u64) -> Option<DenyReason> {
        if principal.kind() == PrincipalKind::Anonymous {
            return None;
        }
        if principal.expires_at().is_some_and(|exp| exp <= now_secs) {
            return Some(DenyReason::CREDENTIAL);
        }
        let current_rev = self.revocation_epoch.load(Ordering::Acquire);
        if principal
            .revocation_epoch()
            .is_some_and(|ep| ep < current_rev)
        {
            return Some(DenyReason::CREDENTIAL);
        }
        if !principal.scim_active() {
            return Some(DenyReason::CREDENTIAL);
        }
        if (self.is_credential_revoked)(principal) {
            return Some(DenyReason::CREDENTIAL);
        }
        if matches!(
            principal.auth_method(),
            AuthMethod::OidcBearer
                | AuthMethod::OidcCookie
                | AuthMethod::SamlCookie
                | AuthMethod::SigV4
        ) && principal
            .issuer()
            .is_some_and(|iss| !(self.is_issuer_active)(iss))
        {
            return Some(DenyReason::CREDENTIAL);
        }
        if matches!(
            principal.auth_method(),
            AuthMethod::OidcBearer | AuthMethod::OidcCookie | AuthMethod::SamlCookie
        ) && principal.issuer().is_none()
        {
            return Some(DenyReason::CREDENTIAL);
        }
        None
    }

    fn check_quarantine_stage(
        &self,
        principal: &Principal,
        action: &str,
        freshness: VerificationFreshness,
        now_secs: u64,
    ) -> Result<bool> {
        if principal.kind() == PrincipalKind::Anonymous {
            return Ok(false);
        }
        let read_only = is_read_only_action(action);
        let block_reads = self.quarantine.block_reads();
        if read_only && !block_reads {
            return Ok(false);
        }
        let keys = principal.quarantine_keys();
        match freshness {
            VerificationFreshness::CachedDataPlane => {
                Ok(keys.iter().any(|k| self.quarantine.is_quarantined(k)))
            }
            VerificationFreshness::LiveControlPlane => {
                let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
                crate::live_verify::check_quarantine_live_in_tables(
                    self.store.tables(),
                    &refs,
                    now_secs,
                )
            }
        }
    }

    pub(crate) fn security_is_stale(&self) -> bool {
        self.check_staleness_stage(self.clock.now_ms())
    }

    fn check_staleness_stage(&self, now_ms: u64) -> bool {
        if self.max_staleness_ms == 0 {
            return false;
        }
        let last = self.last_security_sync_ms.load(Ordering::Acquire);
        last == 0 || now_ms.saturating_sub(last) > self.max_staleness_ms
    }
}
