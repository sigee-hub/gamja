//! Plane 1: Event-Driven Pure-Rust Native Decision Engine (`0` background LLM calls).

use std::collections::VecDeque;

use super::{
    features::ClusterFeatureVector,
    history::{DefaultAdvisoryArgs, MaintenanceSuppressionArgs, PrescriptionHistory},
    pipeline::{NATIVE_DECISION_ACTOR, evaluate_matched_rule},
    review::Tier2AiReview,
    rules::RuleSet,
    types::RuleEvalContext,
};
use crate::{
    audit::AuditLog,
    coalescer::CoalesceDecision,
    playbooks::{PlaybookKind, collect_preflight_evidence},
    policy::{ActionTier, ApprovalCardStatus},
};

pub use super::types::{
    CoalescedDecisionContext, CoalescedDecisionOutcome, DecisionEvalResult, DecisionPrescription,
    EvaluateAlertContext, PrescriptionStatus, VerificationCheck, VerificationOutcome,
};

/// Immutable once installed. Editable rule sets cannot perform first-match selection.
pub(super) struct ValidatedRules(RuleSet);

impl ValidatedRules {
    fn new(input: RuleSet) -> Result<Self, String> {
        input.validate_and_clamp().map(Self)
    }

    pub(super) fn as_set(&self) -> &RuleSet {
        &self.0
    }
}

/// Pure-Rust deterministic rule engine with PolicyGate enforcement, Tier-1 verify/rollback,
/// Tier-2 HumanApprovalCard issuance, and BLAKE3 audit logging.
pub struct DecisionEngine {
    rules: ValidatedRules,
    history: PrescriptionHistory,
}

impl Default for DecisionEngine {
    fn default() -> Self {
        Self::with_builtin_rules()
    }
}

impl DecisionEngine {
    /// Reject invalid input before exposing an engine capable of matching rules.
    pub fn new(rules: RuleSet) -> Result<Self, String> {
        ValidatedRules::new(rules).map(Self::from_validated)
    }

    pub fn with_builtin_rules() -> Self {
        Self::from_validated(ValidatedRules(RuleSet::default_builtin()))
    }

    fn from_validated(rules: ValidatedRules) -> Self {
        Self {
            rules,
            history: PrescriptionHistory::new(),
        }
    }

    pub fn rules(&self) -> &RuleSet {
        self.rules.as_set()
    }

    pub fn reload_rules(&mut self, rules: RuleSet) -> Result<usize, String> {
        self.rules = ValidatedRules::new(rules)?;
        Ok(self.rules().rules.len())
    }

    pub fn prescriptions(&self) -> &VecDeque<DecisionPrescription> {
        self.history.entries()
    }

    pub fn list_prescriptions(&self) -> Vec<DecisionPrescription> {
        self.history.clone_list()
    }

    /// Synchronize a [`DecisionPrescription`] status when its Tier-2 [`crate::HumanApprovalCard`] is decided.
    pub fn sync_card_status(&mut self, card_id: &str, status: ApprovalCardStatus) {
        self.history.sync_card_status(card_id, status);
    }

    pub(crate) fn card_prescription_status(&self, card_id: &str) -> Option<PrescriptionStatus> {
        self.history.card_prescription_status(card_id)
    }

    pub(crate) fn set_card_prescription_status(
        &mut self,
        card_id: &str,
        status: PrescriptionStatus,
    ) {
        self.history.set_card_prescription_status(card_id, status);
    }

    pub(crate) fn restore_history(&mut self, prescriptions: Vec<DecisionPrescription>) {
        self.history.restore(prescriptions);
    }

    /// Attach a scrubbed [`Tier2AiReview`] to the [`DecisionPrescription`] linked to `card_id`.
    pub fn attach_card_review(&mut self, card_id: &str, review: Tier2AiReview) {
        self.history.attach_card_review(card_id, review);
    }

    /// Coalesce duplicates and suppress maintenance conflicts before evaluating a new root.
    pub async fn process_with_coalescer(
        &mut self,
        ctx: CoalescedDecisionContext<'_>,
    ) -> Result<CoalescedDecisionOutcome, String> {
        // Fail before ingest so a rejected root cannot suppress a retry.
        self.history.next_sequence()?;
        let now_ms = ctx.alert.timestamp_ms;
        let incident = match ctx.coalescer.ingest(ctx.alert) {
            CoalesceDecision::SuppressedDuplicate {
                incident_id,
                suppressed_duplicates,
                ..
            } => {
                ctx.audit.append(
                    now_ms,
                    "autopilot:coalescer",
                    ActionTier::Tier0ReadOnly,
                    format!("coalesce:{incident_id}"),
                    "coalesced_duplicate",
                );
                return Ok(CoalescedDecisionOutcome::CoalescedDuplicate {
                    incident_id,
                    suppressed_duplicates,
                });
            }
            CoalesceDecision::NewRoot(inc) => inc,
        };

        if let Some(marker) = ctx.maintenance.active_for_alert(ctx.alert) {
            let marker_id = marker.marker_id.clone();
            let kind = marker.kind;
            let features = ClusterFeatureVector::extract(ctx.alert, None, None);
            let prescription =
                self.history
                    .record_maintenance_suppression(MaintenanceSuppressionArgs {
                        incident_id: &incident.incident_id,
                        marker_id: &marker_id,
                        kind,
                        now_ms,
                        features,
                        audit: ctx.audit,
                    })?;
            return Ok(CoalescedDecisionOutcome::SuppressedByMaintenance {
                incident_id: incident.incident_id,
                marker_id,
                kind,
                prescription,
            });
        }

        let eval = self
            .evaluate_resolved(
                EvaluateAlertContext {
                    alert: ctx.alert,
                    incident_id: &incident.incident_id,
                    snapshot: None,
                    maintenance: ctx.maintenance,
                    backend: ctx.backend,
                    audit: ctx.audit,
                    cards: ctx.cards,
                    next_card_seq: ctx.next_card_seq,
                },
                None,
            )
            .await?;
        Ok(CoalescedDecisionOutcome::Evaluated {
            incident_id: incident.incident_id,
            eval,
        })
    }

    /// Deterministically extract features, match rules, enforce PolicyGate, execute Tier-1
    /// (with post-action verification & auto-rollback) or issue Tier-2 HumanApprovalCards.
    pub async fn evaluate_alert(
        &mut self,
        ctx: EvaluateAlertContext<'_>,
    ) -> Result<DecisionEvalResult, String> {
        let marker = ctx.maintenance.active_for_alert(ctx.alert);
        self.evaluate_resolved(ctx, marker).await
    }

    async fn evaluate_resolved(
        &mut self,
        ctx: EvaluateAlertContext<'_>,
        marker: Option<&crate::MaintenanceMarker>,
    ) -> Result<DecisionEvalResult, String> {
        let prescription_id = self.history.allocate_id()?;
        let EvaluateAlertContext {
            alert,
            incident_id,
            snapshot,
            maintenance,
            backend,
            audit,
            cards,
            next_card_seq,
        } = ctx;
        let now_ms = alert.timestamp_ms;
        let actor = AuditLog::autopilot_actor(NATIVE_DECISION_ACTOR);
        let maintenance_marker_id = marker.map(|m| m.marker_id.clone());

        let evidence = match PlaybookKind::from_alert(alert) {
            Some(pb) => Some(collect_preflight_evidence(pb, &alert.subject, backend).await),
            None => None,
        };
        let features = ClusterFeatureVector::extract(alert, evidence.as_ref(), snapshot);

        let Some(rule) = self.rules.match_rule(&features) else {
            return Ok(self.history.record_default_advisory(DefaultAdvisoryArgs {
                prescription_id,
                incident_id,
                alert,
                now_ms,
                actor: &actor,
                audit,
                features,
                evidence,
                maintenance_marker_id,
            }));
        };

        let initial_seq = audit
            .append(
                now_ms,
                &actor,
                rule.action.action_tier(),
                format!("prescription:{prescription_id}:{}", rule.rule_id),
                "prescribed",
            )
            .seq;

        let outcome = evaluate_matched_rule(RuleEvalContext {
            rule,
            alert,
            incident_id,
            features: &features,
            evidence: evidence.as_ref(),
            maintenance,
            maintenance_marker: marker,
            backend,
            audit,
            actor: &actor,
            now_ms,
            cards,
            next_card_seq,
        })
        .await;

        let prescription = DecisionPrescription {
            prescription_id,
            incident_id: incident_id.to_owned(),
            rule_id: rule.rule_id.clone(),
            title: rule.title.clone(),
            root_cause: rule.root_cause.clone(),
            confidence_pct: rule.confidence_pct,
            tier: rule.action.action_tier(),
            recommended_action: outcome.recommended_action,
            rollback_hint: outcome.rollback_hint,
            status: outcome.status,
            approval_card_id: outcome.approval_card_id,
            verification: outcome.verification,
            audit_seq: outcome.audit_seq.unwrap_or(initial_seq),
            created_at_ms: now_ms,
            features,
            dossier: outcome.dossier,
            ai_review: None,
        };
        self.history.push(prescription.clone());

        Ok(DecisionEvalResult {
            prescription,
            executed_tier1: outcome.executed_tier1,
            blocked_cards: outcome.blocked_cards,
            evidence,
            suppressed_by_maintenance: outcome.suppressed_by_maintenance,
            maintenance_marker_id,
        })
    }
}

#[cfg(test)]
mod tests;
