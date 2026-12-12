//! Tier-1 backend dispatch, Tier-2 approval card issuance, and combined execution.

use super::{
    IssueTier2CardOutcome, build_evidence_summary, default_compensatory_rollback,
    rollback::verify_and_maybe_rollback,
};
use crate::{
    decision::{
        dossier::{AssembleInput, Tier2EvidenceDossier},
        types::{PrescriptionStatus, RuleEvalContext, RuleExecOutcome, VerificationOutcome},
    },
    playbooks::ExecutionContext,
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, PolicyGate, Tier1Action,
        Tier2Action,
    },
};

pub(in crate::decision) async fn issue_tier2_card(
    ctx: &mut RuleEvalContext<'_>,
    t2: &Tier2Action,
) -> IssueTier2CardOutcome {
    let t2_args = t2.to_args_json();
    match PolicyGate::evaluate(t2.name(), &t2_args, ctx.maintenance_marker.is_some()) {
        PolicyDecision::RequiresHumanApproval {
            action: gated,
            blast_radius,
            rollback_hint: policy_rb,
        } => {
            let dossier = Tier2EvidenceDossier::assemble_resolved(
                AssembleInput {
                    alert: ctx.alert,
                    action: &gated,
                    blast_radius: &blast_radius,
                    rollback_plan: &policy_rb,
                    features: ctx.features,
                    evidence: ctx.evidence,
                    maintenance: ctx.maintenance,
                    backend: ctx.backend,
                },
                ctx.maintenance_marker,
            )
            .await;
            let card_id = format!("card-{:06}", *ctx.next_card_seq);
            *ctx.next_card_seq += 1;
            let action_name = gated.name().to_owned();
            let card = HumanApprovalCard {
                card_id: card_id.clone(),
                incident_id: Some(ctx.incident_id.to_owned()),
                action: gated,
                action_name: action_name.clone(),
                blast_radius,
                rollback_hint: policy_rb,
                evidence_summary: build_evidence_summary(ctx),
                status: ApprovalCardStatus::Pending,
                created_at_ms: ctx.now_ms,
                decided_at_ms: None,
                decided_by: None,
                decision_reason: None,
                dossier: Some(dossier.clone()),
                ai_review: None,
            };
            ctx.cards.push(card.clone());
            let audit_seq = ctx.append_audit(
                ActionTier::Tier2HumanApprovalRequired,
                action_name,
                "blocked_requires_human_approval",
            );
            IssueTier2CardOutcome {
                status: PrescriptionStatus::PendingApproval,
                blocked_card: Some(card),
                approval_card_id: Some(card_id),
                dossier: Some(dossier),
                audit_seq: Some(audit_seq),
                suppressed_by_maintenance: false,
            }
        }
        PolicyDecision::SuppressedByMaintenance { action_name, .. } => {
            let audit_seq = ctx.append_audit(
                ActionTier::Tier2HumanApprovalRequired,
                action_name,
                "suppressed_maintenance",
            );
            IssueTier2CardOutcome {
                status: PrescriptionStatus::SuppressedByMaintenance,
                blocked_card: None,
                approval_card_id: None,
                dossier: None,
                audit_seq: Some(audit_seq),
                suppressed_by_maintenance: true,
            }
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            let audit_seq = ctx.append_audit(
                ActionTier::Tier0ReadOnly,
                tool_name,
                "rejected_forbidden_tool",
            );
            IssueTier2CardOutcome {
                status: PrescriptionStatus::DeniedByPolicy,
                blocked_card: None,
                approval_card_id: None,
                dossier: None,
                audit_seq: Some(audit_seq),
                suppressed_by_maintenance: false,
            }
        }
        _ => IssueTier2CardOutcome {
            status: PrescriptionStatus::DeniedByPolicy,
            blocked_card: None,
            approval_card_id: None,
            dossier: None,
            audit_seq: None,
            suppressed_by_maintenance: false,
        },
    }
}

/// Per-rule dispatch state shared by single and combined Tier-1 rules.
pub(in crate::decision) struct Tier1Run {
    exec_ctx: ExecutionContext,
    verify_after_exec: bool,
    pub(in crate::decision) executed: Vec<String>,
    sealed_lock_id: Option<String>,
}

impl Tier1Run {
    pub(in crate::decision) fn new(actor: &str, verify_after_exec: bool) -> Self {
        Self {
            exec_ctx: ExecutionContext::new(actor, actor, "autonomous tier-1 remediation"),
            verify_after_exec,
            executed: Vec::new(),
            sealed_lock_id: None,
        }
    }

    pub(in crate::decision) async fn dispatch(
        &mut self,
        ctx: &mut RuleEvalContext<'_>,
        gated: &Tier1Action,
        rollback: impl FnOnce() -> Option<Tier1Action>,
    ) -> (PrescriptionStatus, VerificationOutcome, u64) {
        let tier = ActionTier::Tier1SafeAutonomous;
        let Ok(value) = gated.dispatch_backend(ctx.backend, &self.exec_ctx).await else {
            let seq = ctx.append_audit(tier, gated.name(), "backend_error");
            return (
                PrescriptionStatus::Failed,
                VerificationOutcome::NotRequired,
                seq,
            );
        };
        if let Tier1Action::SealWormSnapshot { .. } = gated {
            self.sealed_lock_id = value
                .get("lock_id")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .or_else(|| Some(format!("worm-{}", ctx.incident_id)));
        }
        self.executed.push(gated.name().to_owned());
        let seq = ctx.append_audit(tier, gated.name(), "executed");
        if self.verify_after_exec && gated.descriptor().supports_post_verification {
            verify_and_maybe_rollback(ctx, gated, rollback().as_ref()).await
        } else {
            (
                PrescriptionStatus::Executed,
                VerificationOutcome::NotRequired,
                seq,
            )
        }
    }
}

fn severity(outcome: &VerificationOutcome) -> u8 {
    match outcome {
        VerificationOutcome::NotRequired => 0,
        VerificationOutcome::Passed { .. } => 1,
        VerificationOutcome::RolledBack { .. } => 2,
        VerificationOutcome::RollbackFailed { .. } => 3,
    }
}

pub(in crate::decision) async fn execute_tier1_and_tier2(
    ctx: &mut RuleEvalContext<'_>,
    tier1_templates: &[Tier1Action<Option<String>>],
    mut t2: Tier2Action,
    verify_after_exec: bool,
) -> RuleExecOutcome {
    let mut run = Tier1Run::new(ctx.actor, verify_after_exec);
    let mut all_t1_ok = true;
    let mut rec_parts = Vec::new();
    let mut verification = VerificationOutcome::NotRequired;
    let mut audit_seq = None;

    for tpl in tier1_templates {
        let mut t1 = tpl.materialize(ctx.features, ctx.incident_id);
        if let Tier1Action::QuarantinePrincipal { worm_lock_id, .. } = &mut t1
            && let Some(lock_id) = &run.sealed_lock_id
        {
            *worm_lock_id = Some(lock_id.clone());
        }
        rec_parts.push(t1.format_summary());
        let args = t1.to_args_json();
        match PolicyGate::evaluate(t1.name(), &args, ctx.maintenance_marker.is_some()) {
            PolicyDecision::ExecuteTier1(gated) => {
                let (status, outcome, seq) = run
                    .dispatch(ctx, &gated, || default_compensatory_rollback(&gated))
                    .await;
                audit_seq = Some(seq);
                all_t1_ok &= status == PrescriptionStatus::Executed;
                // Equal severity keeps the first explanation in rule order.
                if severity(&outcome) > severity(&verification) {
                    verification = outcome;
                }
            }
            PolicyDecision::DeniedBounds { action_name, .. } => {
                all_t1_ok = false;
                audit_seq = Some(ctx.append_audit(
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    "denied_bounds",
                ));
            }
            _ => {
                all_t1_ok = false;
            }
        }
    }

    if let Tier2Action::RestoreWormSnapshot { lock_id, .. } = &mut t2 {
        *lock_id = run
            .sealed_lock_id
            .unwrap_or_else(|| format!("worm-{}", ctx.incident_id));
    }
    rec_parts.push(t2.format_summary());
    let rollback_hint = ctx.rollback_hint_or(|| t2.rollback_hint());

    let card_outcome = issue_tier2_card(ctx, &t2).await;

    if let Some(seq) = card_outcome.audit_seq {
        audit_seq = Some(seq);
    }
    let status = match card_outcome.status {
        PrescriptionStatus::PendingApproval if !all_t1_ok => PrescriptionStatus::Failed,
        other => other,
    };

    RuleExecOutcome {
        recommended_action: rec_parts.join(" + "),
        rollback_hint,
        status,
        executed_tier1: run.executed,
        blocked_cards: card_outcome.blocked_card.into_iter().collect(),
        approval_card_id: card_outcome.approval_card_id,
        dossier: card_outcome.dossier,
        verification: Some(verification),
        audit_seq,
        suppressed_by_maintenance: card_outcome.suppressed_by_maintenance,
    }
}

#[cfg(test)]
mod tests;
