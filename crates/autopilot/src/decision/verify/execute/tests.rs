use super::*;
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    decision::{
        ClusterFeatureVector, RuleActionSpec, RuleSet, Tier2Template, VerificationCheck,
        pipeline::evaluate_matched_rule,
    },
    playbooks::{BoxFuture, ClusterBackend},
    policy::Tier0Tool,
};
use contracts::events::EventSeverity;
use serde_json::Value;

#[derive(Clone, Copy)]
enum Check {
    Pass,
    RollBack,
    FailRollback,
    BackendError,
}

struct Backend {
    scrub: Check,
    rebalance: Check,
}

impl Backend {
    fn check(&self, action: &Tier1Action) -> Check {
        match action {
            Tier1Action::AdjustScrubIops { .. } => self.scrub,
            Tier1Action::SetRebalanceThrottle { .. } => self.rebalance,
            _ => panic!("unexpected action"),
        }
    }
}

impl ClusterBackend for Backend {
    fn execute_tier0<'a>(&'a self, _: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Ok(Value::Null) })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        assert_eq!(exec.actor, "operator");
        Box::pin(async move {
            if matches!(self.check(action), Check::BackendError) {
                return Err("offline".into());
            }
            Ok(Value::Null)
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("approval must remain pending")
    }

    fn verify_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            Ok(VerificationCheck {
                passed: matches!(self.check(action), Check::Pass),
                reason: action.name().into(),
            })
        })
    }

    fn execute_rollback<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: Option<&'a Tier1Action>,
        _: &'a str,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            match self.check(action) {
                Check::FailRollback => Err("offline".into()),
                Check::RollBack => Ok(Value::Null),
                Check::Pass | Check::BackendError => panic!("unexpected rollback"),
            }
        })
    }
}

async fn run_rule(
    action: RuleActionSpec,
    scrub: Check,
    rebalance: Check,
) -> (RuleExecOutcome, AuditLog) {
    let mut rule = RuleSet::default().rules.remove(0);
    rule.action = action;
    let mut audit = AuditLog::new();
    let ctx = RuleEvalContext {
        rule: &rule,
        alert: &AlertEvent {
            event_id: "alert".into(),
            cluster: "prod".into(),
            zone: "a".into(),
            subject: "node-1".into(),
            event_type: "degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1,
            summary: "lag".into(),
            details: Value::Null,
        },
        incident_id: "incident",
        features: &ClusterFeatureVector::default(),
        evidence: None,
        maintenance: &MaintenanceConflictGuard::new(),
        maintenance_marker: None,
        backend: &Backend { scrub, rebalance },
        audit: &mut audit,
        actor: "operator",
        now_ms: 1,
        cards: &mut Vec::new(),
        next_card_seq: &mut 1,
    };
    let result = evaluate_matched_rule(ctx, Default::default()).await;
    assert_eq!(result.audit_seq, audit.head_seq());
    audit.verify_chain().unwrap();
    (result, audit)
}

fn scrub_action() -> Tier1Action<Option<String>> {
    Tier1Action::AdjustScrubIops {
        node_id: Some("node-1".into()),
        iops_limit: 500,
    }
}

async fn combined(scrub: Check, rebalance: Check, verify: bool) -> (RuleExecOutcome, AuditLog) {
    let action = RuleActionSpec::Tier1AndTier2 {
        tier1_actions: vec![
            scrub_action(),
            Tier1Action::SetRebalanceThrottle {
                target: Some("node-1".into()),
                mbps: 100,
            },
        ],
        tier2_action: Tier2Template::DecommissionNode {
            node_id: Some("node-1".into()),
            reason: "degraded".into(),
        },
        verify_after_exec: verify,
    };
    let (result, audit) = run_rule(action, scrub, rebalance).await;
    assert!(result.approval_card_id.is_some());
    (result, audit)
}

#[tokio::test]
async fn single_and_combined_dispatch_share_the_same_audit_prefix() {
    use Check::*;
    for (check, verify, status, expected) in [
        (
            Pass,
            true,
            PrescriptionStatus::Executed,
            &["executed", "verified_passed"][..],
        ),
        (Pass, false, PrescriptionStatus::Executed, &["executed"]),
        (
            RollBack,
            true,
            PrescriptionStatus::RolledBack,
            &["executed", "rolled_back"],
        ),
        (
            FailRollback,
            true,
            PrescriptionStatus::Failed,
            &["executed", "rollback_failed"],
        ),
        (
            BackendError,
            true,
            PrescriptionStatus::Failed,
            &["backend_error"],
        ),
    ] {
        let action = RuleActionSpec::Tier1 {
            action: scrub_action(),
            rollback_action: None,
            verify_after_exec: verify,
        };
        let (single, audit) = run_rule(action, check, Pass).await;
        assert_eq!(single.status, status);
        assert_eq!(
            audit
                .entries()
                .iter()
                .map(|e| e.status.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        let (multi, log) = combined(check, Pass, verify).await;
        for (i, entry) in audit.entries().iter().enumerate() {
            let step = &log.entries()[i];
            assert_eq!(
                (&entry.action, &entry.status, entry.seq),
                (&step.action, &step.status, step.seq)
            );
        }
        assert_eq!(log.entries()[expected.len()].action, "SetRebalanceThrottle");
        assert_eq!(
            log.entries().back().unwrap().status,
            "blocked_requires_human_approval"
        );
        if matches!(check, BackendError) {
            assert!(single.executed_tier1.is_empty());
            assert_eq!(single.verification, Some(VerificationOutcome::NotRequired));
            assert_eq!(multi.executed_tier1, ["SetRebalanceThrottle"]);
            assert_eq!(multi.status, PrescriptionStatus::Failed);
        } else {
            assert_eq!(single.executed_tier1, ["AdjustScrubIops"]);
            assert_eq!(
                multi.executed_tier1,
                ["AdjustScrubIops", "SetRebalanceThrottle"]
            );
            assert_eq!(single.verification, multi.verification);
        }
    }
}

#[tokio::test]
async fn later_pass_keeps_rollback_details_and_both_audit_events() {
    use Check::*;
    let reason = "AdjustScrubIops".to_owned();
    for (first, event, expected) in [
        (
            RollBack,
            "rolled_back",
            VerificationOutcome::RolledBack {
                reason: reason.clone(),
            },
        ),
        (
            FailRollback,
            "rollback_failed",
            VerificationOutcome::RollbackFailed {
                reason,
                rollback_error: "offline".into(),
            },
        ),
    ] {
        let (result, audit) = combined(first, Pass, true).await;
        assert_eq!(result.status, PrescriptionStatus::Failed);
        assert_eq!(result.verification, Some(expected));
        assert_eq!(
            audit
                .entries()
                .iter()
                .map(|e| e.status.as_str())
                .collect::<Vec<_>>(),
            [
                "executed",
                event,
                "executed",
                "verified_passed",
                "blocked_requires_human_approval"
            ]
        );
    }
}

#[tokio::test]
async fn worst_rollback_wins_with_first_reason_on_ties() {
    use Check::*;
    for (first, second, reason) in [
        (RollBack, FailRollback, "SetRebalanceThrottle"),
        (FailRollback, RollBack, "AdjustScrubIops"),
        (FailRollback, FailRollback, "AdjustScrubIops"),
    ] {
        let (result, _) = combined(first, second, true).await;
        assert_eq!(result.status, PrescriptionStatus::Failed);
        assert_eq!(
            result.verification,
            Some(VerificationOutcome::RollbackFailed {
                reason: reason.into(),
                rollback_error: "offline".into()
            })
        );
    }
}

#[tokio::test]
async fn successful_and_skipped_checks_leave_card_pending() {
    for (verify, expected) in [
        (
            true,
            VerificationOutcome::Passed {
                detail: "AdjustScrubIops".into(),
            },
        ),
        (false, VerificationOutcome::NotRequired),
    ] {
        let (result, _) = combined(Check::Pass, Check::Pass, verify).await;
        assert_eq!(result.status, PrescriptionStatus::PendingApproval);
        assert_eq!(result.verification, Some(expected));
    }
}

async fn failover(
    details: Value,
    snapshot: Value,
    rules: RuleSet,
) -> crate::decision::DecisionEvalResult {
    use crate::decision::{DecisionEngine, EvaluateAlertContext};
    DecisionEngine::new(rules)
        .evaluate_alert(EvaluateAlertContext {
            alert: &AlertEvent {
                event_id: "alert".into(),
                cluster: "prod".into(),
                zone: "a".into(),
                subject: "unrelated-node".into(),
                event_type: "quorum".into(),
                severity: EventSeverity::Critical,
                timestamp_ms: 1,
                summary: String::new(),
                details,
            },
            incident_id: "incident",
            snapshot: Some(&snapshot),
            maintenance: &MaintenanceConflictGuard::new(),
            backend: &Backend {
                scrub: Check::Pass,
                rebalance: Check::Pass,
            },
            audit: &mut AuditLog::new(),
            cards: &mut Vec::new(),
            next_card_seq: &mut 1,
        })
        .await
        .expect("evaluate failover alert")
}

fn assert_pending(result: crate::decision::DecisionEvalResult) {
    assert_eq!(
        result.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(result.prescription.features.group_id.as_deref(), Some("B"));
    assert_eq!(
        result.prescription.features.standby_replica_id.as_deref(),
        Some("b2")
    );
    assert_eq!(result.blocked_cards.len(), 1);
    assert_eq!(result.blocked_cards[0].status, ApprovalCardStatus::Pending);
    assert!(matches!(&result.blocked_cards[0].action,
        Tier2Action::ForceFailover {group_id, target_replica_id, ..}
        if group_id == "B" && target_replica_id == "b2"));
}

fn assert_advisory(result: crate::decision::DecisionEvalResult) -> String {
    assert!(result.blocked_cards.is_empty());
    assert!(result.executed_tier1.is_empty());
    let rx = result.prescription;
    assert_eq!(rx.status, PrescriptionStatus::Advisory);
    assert_eq!(rx.tier, ActionTier::Tier0ReadOnly);
    assert!(rx.approval_card_id.is_none());
    rx.recommended_action
}

#[tokio::test]
async fn failover_uses_only_the_affected_groups_standby_in_either_order() {
    use serde_json::json;
    let a = json!({"group_id":"A","sub_quorum_fail_closed":false,"standby_replica_id":"a2"});
    let b = json!({"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b2",
        "leader_replica":"b1","members":["b1","b2"]});
    for groups in [json!([a, b]), json!([b, a])] {
        assert_pending(
            failover(
                Value::Null,
                json!({"replica_groups":groups}),
                RuleSet::default_builtin(),
            )
            .await,
        );
    }
    assert_pending(
        failover(
            json!({"sub_quorum_groups":1,"group_id":"B","target_replica_id":"b2"}),
            Value::Null,
            RuleSet::default_builtin(),
        )
        .await,
    );
}

#[tokio::test]
async fn ambiguous_failover_lists_sorted_groups_unless_an_explicit_group_matches() {
    use serde_json::json;
    let snapshot = json!({"matching_groups":[
        {"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b2"},
        {"group_id":"A","sub_quorum_fail_closed":true,"standby_replica_id":"a2"}
    ]});
    let message =
        assert_advisory(failover(Value::Null, snapshot.clone(), RuleSet::default_builtin()).await);
    assert!(message.contains("[A, B]"));
    assert_pending(
        failover(
            json!({"group_id":"B"}),
            snapshot.clone(),
            RuleSet::default_builtin(),
        )
        .await,
    );
    for details in [
        json!({"group_id":"C"}),
        json!({"group_id":"B","target_replica_id":"a2"}),
    ] {
        assert_advisory(failover(details, snapshot.clone(), RuleSet::default_builtin()).await);
    }
}

#[tokio::test]
async fn failover_rejects_missing_unrelated_and_contradictory_placement() {
    use serde_json::json;
    let b = json!({"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b2"});
    assert_advisory(
        failover(
            json!({"group_id":"A","target_replica_id":"a2","sub_quorum_groups":1}),
            json!({"replica_groups":[b]}),
            RuleSet::default_builtin(),
        )
        .await,
    );
    for snapshot in [
        json!({"sub_quorum_groups":1}),
        json!({"replica_groups":[{"group_id":"A","sub_quorum_fail_closed":false,"standby_replica_id":"a2"},
            {"group_id":"B","sub_quorum_fail_closed":true}]}),
        json!({"replica_groups":[b,{"group_id":"B","sub_quorum_fail_closed":false}]}),
        json!({"replica_groups":[b,{"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b3"}]}),
        json!({"replica_groups":[b,{"sub_quorum_fail_closed":true}]}),
        json!({"replica_groups":[b],"group_id":"B","leader_replica":"b2"}),
        json!({"replica_groups":[b],"group_id":"B","members":["b1"]}),
        json!({"replica_groups":[b],"group_id":"A"}),
        json!({"replica_groups":[b],"target_replica_id":"a2"}),
        json!({"replica_groups":[b],"group_id":"A","target_replica_id":"a2","sub_quorum_groups":1}),
        json!({"replica_groups":[b],"sub_quorum_groups":2}),
        json!({"replica_groups":[b],"sub_quorum_groups":0}),
        json!({"replica_groups":[b],"group_id":"B","members":["b2","b2"]}),
        json!({"replica_groups":[b],"group_id":"B","members":["b2"],"leader_replica":"b1"}),
    ] {
        assert_advisory(failover(Value::Null, snapshot, RuleSet::default_builtin()).await);
    }
}

#[tokio::test]
async fn flat_failover_requires_consistent_counts() {
    use serde_json::json;
    for (groups, degraded, closed) in [(1, 1, 0), (0, 1, 1), (1, 2, 1), (1, 1, 1)] {
        let details = json!({
            "sub_quorum_groups": groups, "degraded_groups": degraded,
            "sub_quorum_fail_closed_count": closed, "group_id":"B","target_replica_id":"b2"
        });
        let result = failover(details, Value::Null, RuleSet::default_builtin()).await;
        if groups == degraded && groups == closed {
            assert_pending(result);
        } else {
            assert_advisory(result);
        }
    }
}

#[tokio::test]
async fn unscoped_replica_hints_only_constrain_group_evidence() {
    use serde_json::json;
    let snapshot = json!({"replica_groups":[
        {"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b2"}
    ]});
    let hints = json!({"target_replica_id":"b2","standby_replica_id":"a2"});
    assert_advisory(failover(hints.clone(), snapshot.clone(), RuleSet::default_builtin()).await);
    assert_advisory(failover(hints, snapshot.clone(), combined_failover("b2")).await);
    let matching = json!({"target_replica_id":"b2","standby_replica_id":"b2"});
    assert_pending(failover(matching.clone(), snapshot, RuleSet::default_builtin()).await);
    assert_advisory(
        failover(
            matching,
            json!({"replica_groups":[
                {"group_id":"B","sub_quorum_fail_closed":true}
            ]}),
            RuleSet::default_builtin(),
        )
        .await,
    );
}

fn combined_failover(target: &str) -> RuleSet {
    let mut rules = RuleSet::default_builtin();
    let rule = rules
        .rules
        .iter_mut()
        .find(|r| r.rule_id == "builtin-sub-quorum-failover")
        .unwrap();
    rule.action = RuleActionSpec::Tier1AndTier2 {
        tier1_actions: vec![scrub_action()],
        tier2_action: Tier2Template::ForceFailover {
            group_id: Some("B".into()),
            target_replica_id: Some(target.into()),
            reason: "quorum".into(),
        },
        verify_after_exec: false,
    };
    rules
}

#[tokio::test]
async fn combined_rule_rejects_a_mismatched_template_before_tier_one() {
    use serde_json::json;
    assert_advisory(
        failover(
            Value::Null,
            json!({"replica_groups":[
                {"group_id":"B","sub_quorum_fail_closed":true,"standby_replica_id":"b2"}
            ]}),
            combined_failover("a2"),
        )
        .await,
    );
}
