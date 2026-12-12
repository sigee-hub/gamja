//! Tier-1, Tier-2, combined, and advisory rule evaluation pipeline.

use super::{
    features::Placement,
    rules::RuleActionSpec,
    types::{PrescriptionStatus, RuleEvalContext, RuleExecOutcome, VerificationOutcome},
    verify::{Tier1Run, default_compensatory_rollback, execute_tier1_and_tier2, issue_tier2_card},
};
use crate::policy::{ActionTier, PolicyDecision, PolicyGate, Tier1Action, Tier2Action};

pub(super) const NATIVE_DECISION_ACTOR: &str = "native-decision-engine";

pub(super) async fn evaluate_matched_rule(
    mut ctx: RuleEvalContext<'_>,
    placement: Placement,
) -> RuleExecOutcome {
    let rule_action = &ctx.rule.action;
    match rule_action {
        RuleActionSpec::Tier1 {
            action,
            rollback_action,
            verify_after_exec,
        } => {
            evaluate_tier1_rule(
                &mut ctx,
                action,
                rollback_action.as_ref(),
                *verify_after_exec,
            )
            .await
        }
        RuleActionSpec::Tier2 { action } => match action.materialize(ctx.features, &placement) {
            Ok(action) => evaluate_tier2_rule(&mut ctx, action).await,
            Err(reason) => evaluate_advisory_rule(&mut ctx, &reason),
        },
        RuleActionSpec::Tier1AndTier2 {
            tier1_actions,
            tier2_action,
            verify_after_exec,
        } => {
            let tier2_action = match tier2_action.materialize(ctx.features, &placement) {
                Ok(action) => action,
                Err(reason) => return evaluate_advisory_rule(&mut ctx, &reason),
            };
            execute_tier1_and_tier2(&mut ctx, tier1_actions, tier2_action, *verify_after_exec).await
        }
        RuleActionSpec::Advisory { recommendation } => {
            evaluate_advisory_rule(&mut ctx, recommendation)
        }
    }
}

fn evaluate_advisory_rule(ctx: &mut RuleEvalContext<'_>, recommendation: &str) -> RuleExecOutcome {
    let seq = ctx.append_audit(
        ActionTier::Tier0ReadOnly,
        format!("advisory:{}", ctx.rule.rule_id),
        "advisory_recorded",
    );
    let rollback_hint =
        ctx.rollback_hint_or(|| "Read-only advisory; no cluster mutation executed".to_owned());
    RuleExecOutcome {
        recommended_action: recommendation.to_owned(),
        rollback_hint,
        status: PrescriptionStatus::Advisory,
        executed_tier1: Vec::new(),
        blocked_cards: Vec::new(),
        approval_card_id: None,
        dossier: None,
        verification: Some(VerificationOutcome::NotRequired),
        audit_seq: Some(seq),
        suppressed_by_maintenance: false,
    }
}

async fn evaluate_tier1_rule(
    ctx: &mut RuleEvalContext<'_>,
    action: &Tier1Action<Option<String>>,
    rollback_action: Option<&Tier1Action<Option<String>>>,
    verify_after_exec: bool,
) -> RuleExecOutcome {
    let t1 = action.materialize(ctx.features, ctx.incident_id);
    let rb = rollback_action
        .map(|tpl| tpl.materialize(ctx.features, ctx.incident_id))
        .or_else(|| default_compensatory_rollback(&t1));
    let recommended_action = t1.format_summary();
    let rollback_hint = ctx.rollback_hint_or(|| {
        rb.as_ref()
            .map(Tier1Action::format_summary)
            .unwrap_or_else(|| "No compensatory action".to_owned())
    });
    let json_args = t1.to_args_json();
    let mut run = Tier1Run::new(ctx.actor, verify_after_exec);
    let mut verification = Some(VerificationOutcome::NotRequired);
    let mut suppressed_by_maintenance = false;
    let mut audit_seq = None;

    let status = match PolicyGate::evaluate(t1.name(), &json_args, ctx.maintenance_marker.is_some())
    {
        PolicyDecision::ExecuteTier1(gated) => {
            let (status, outcome, seq) = run.dispatch(ctx, &gated, || rb).await;
            verification = Some(outcome);
            audit_seq = Some(seq);
            status
        }
        PolicyDecision::SuppressedByMaintenance { action_name, .. } => {
            suppressed_by_maintenance = true;
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "suppressed_maintenance",
            ));
            PrescriptionStatus::SuppressedByMaintenance
        }
        PolicyDecision::DeniedBounds { action_name, .. } => {
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "denied_bounds",
            ));
            PrescriptionStatus::DeniedByPolicy
        }
        PolicyDecision::ForbiddenDataRead { tool_name, .. } => {
            audit_seq = Some(ctx.append_audit(
                ActionTier::Tier0ReadOnly,
                tool_name,
                "rejected_forbidden_tool",
            ));
            PrescriptionStatus::DeniedByPolicy
        }
        PolicyDecision::ExecuteTier0(_) | PolicyDecision::RequiresHumanApproval { .. } => {
            PrescriptionStatus::DeniedByPolicy
        }
    };

    RuleExecOutcome {
        recommended_action,
        rollback_hint,
        status,
        executed_tier1: run.executed,
        blocked_cards: Vec::new(),
        approval_card_id: None,
        dossier: None,
        verification,
        audit_seq,
        suppressed_by_maintenance,
    }
}

async fn evaluate_tier2_rule(ctx: &mut RuleEvalContext<'_>, t2: Tier2Action) -> RuleExecOutcome {
    let recommended_action = t2.format_summary();
    let rollback_hint = ctx.rollback_hint_or(|| t2.rollback_hint());
    let card_outcome = issue_tier2_card(ctx, &t2).await;
    RuleExecOutcome {
        recommended_action,
        rollback_hint,
        status: card_outcome.status,
        executed_tier1: Vec::new(),
        blocked_cards: card_outcome.blocked_card.into_iter().collect(),
        approval_card_id: card_outcome.approval_card_id,
        dossier: card_outcome.dossier,
        verification: Some(VerificationOutcome::NotRequired),
        audit_seq: card_outcome.audit_seq,
        suppressed_by_maintenance: card_outcome.suppressed_by_maintenance,
    }
}
