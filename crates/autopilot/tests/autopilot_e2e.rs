#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! End-to-end tests for `crates/autopilot` (2-plane engine, Decision AI Tier-2, ransomware kill-switch).

use autopilot::{
    AlertEvent, ApprovalCardStatus, AuditIntegrityError, AuditLog, AutopilotConfig,
    AutopilotEngine, BoxFuture, ClusterBackend, DecisionPrescription, EvidenceBundle,
    HumanApprovalCard, LlmProvider, MAX_AGENT_STEPS, MIN_SCRUB_IOPS, MaintenanceKind,
    MaintenanceMarker, PlaybookKind, PrescriptionStatus, ReviewVerdict, SecretString,
    TicketOutcome, Tier0Tool, Tier1Action, Tier2Action, Tier2ApprovalMode, ToolRegistry,
    VerificationCheck, VerificationOutcome,
};
use contracts::{
    events::EventSeverity,
    security_shield::{RANSOMWARE_EVENT, RansomwareAlertPayload, WormLockRecord, WormLockTarget},
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[derive(Clone, Debug)]
struct CapturedReq {
    headers: HashMap<String, String>,
    raw_body: String,
    json_body: Value,
}

struct MockLlm {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedReq>>>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MockLlm {
    async fn start(responses: Vec<(u16, String)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cap_c = Arc::clone(&captured);
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        let Ok((mut s, _)) = res else { break; };
                        let (q, cap) = (Arc::clone(&queue), Arc::clone(&cap_c));
                        tokio::spawn(async move {
                            if let Some(req) = read_req(&mut s).await {
                                cap.lock().unwrap().push(req);
                                let (code, body) = q.lock().unwrap().pop_front()
                                    .unwrap_or_else(|| ok_content("ok"));
                                let resp = format!(
                                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\n\
                                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = s.write_all(resp.as_bytes()).await;
                            }
                        });
                    }
                }
            }
        });
        Self {
            base_url: format!("http://{addr}/v1"),
            captured,
            _shutdown: tx,
        }
    }
    fn captured(&self) -> Vec<CapturedReq> {
        self.captured.lock().unwrap().clone()
    }
}

fn ok_msg(val: Value) -> (u16, String) {
    (200, val.to_string())
}
fn ok_content(content: &str) -> (u16, String) {
    ok_msg(json!({"choices":[{"message":{"role":"assistant","content":content}}]}))
}

async fn read_req(s: &mut TcpStream) -> Option<CapturedReq> {
    let (mut buf, mut tmp) = (Vec::with_capacity(4096), [0u8; 4096]);
    let (mut hdr_end, mut clen) = (None, 0usize);
    while let Ok(n) = s.read(&mut tmp).await {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if hdr_end.is_none()
            && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            hdr_end = Some(p + 4);
            for line in String::from_utf8_lossy(&buf[..p]).lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    clen = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if hdr_end.is_some_and(|e| buf.len() >= e + clen) {
            break;
        }
    }
    let end = hdr_end?;
    let headers = String::from_utf8_lossy(&buf[..end - 4])
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let raw_body = String::from_utf8_lossy(&buf[end..buf.len().min(end + clen)]).into_owned();
    let json_body = serde_json::from_str(&raw_body).unwrap_or(Value::Null);
    Some(CapturedReq {
        headers,
        raw_body,
        json_body,
    })
}

#[derive(Default)]
struct TestBackend {
    tier1: Mutex<Vec<Tier1Action>>,
    tier2: Mutex<Vec<Tier2Action>>,
    rollbacks: Mutex<Vec<Tier1Action>>,
    sealed_locks: Mutex<Vec<WormLockRecord>>,
    quarantined: Mutex<Vec<(String, String, Option<String>)>>,
    restored_locks: Mutex<Vec<String>>,
    injected_diag: Mutex<Option<String>>,
    regression: Mutex<Option<String>>,
    rich_tier0: bool,
}

impl ClusterBackend for TestBackend {
    fn execute_tier0<'a>(&'a self, tool: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let extra = self.injected_diag.lock().unwrap().clone();
            if !self.rich_tier0 {
                let d = extra.unwrap_or_else(|| "clean".into());
                return Ok(
                    json!({"tool": tool.name(), "status": "degraded", "nvme_p99_ms": 240, "diag": d}),
                );
            }
            match tool {
                Tier0Tool::GetClusterHealth => Ok(json!({
                    "cluster_id": "prod-kr", "term": 9, "revision": 128, "quorum_size": 3,
                    "agents_count": 3, "replica_groups_count": 4, "sub_quorum_groups": 1,
                    "diag": extra.unwrap_or_else(|| "quorum ok".into()),
                })),
                Tier0Tool::GetNodeMetrics { node_id } => {
                    let st = if node_id.as_deref() == Some("node-healthy-01") {
                        "active"
                    } else {
                        "degraded"
                    };
                    Ok(json!({"nodes": [{
                        "node_id": node_id.as_deref().unwrap_or("node-03"), "state": st,
                        "committed_bytes": 750, "capacity_bytes": 1000, "mem_used_bytes": 400,
                        "mem_budget_bytes": 1000, "p99_latency_ms": 220, "lag_orders": 14,
                        "api_key": "sk-or-v1-node-secret-leak-999999"
                    }]}))
                }
                Tier0Tool::GetScrubStatus { .. } => {
                    Ok(json!({"scrub": [{"node_id": "node-03", "scrub_lag_pct": 18}]}))
                }
                Tier0Tool::ListLogMetadata { .. } => Ok(json!({"events": [{
                    "time_ms": 1_700_000_000_500u64, "severity": "critical",
                    "type": "io.gamja.quorum.degraded", "subject": "rg-99",
                    "summary": "leader lost heartbeat; email=admin@example.com"
                }]})),
                Tier0Tool::ExplainPlacement { key_or_group } => Ok(json!({"matching_groups": [{
                    "group_id": if key_or_group.contains("rg-99") { "rg-99" } else { "rg-01" },
                    "sub_quorum_fail_closed": key_or_group.contains("rg-99")
                }]})),
            }
        })
    }
    fn execute_tier1<'a>(
        &'a self,
        a: &'a Tier1Action,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            self.tier1.lock().unwrap().push(a.clone());
            Ok(json!({"ok": true, "action": a.name()}))
        })
    }
    fn execute_tier2_approved<'a>(
        &'a self,
        a: &'a Tier2Action,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            self.tier2.lock().unwrap().push(a.clone());
            Ok(json!({"ok": true, "approved_action": a.name()}))
        })
    }
    fn verify_tier1<'a>(
        &'a self,
        _: &'a Tier1Action,
        _: &'a autopilot::ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            match self.regression.lock().unwrap().clone() {
                Some(reason) => Ok(VerificationCheck {
                    passed: false,
                    reason,
                }),
                None => Ok(VerificationCheck {
                    passed: true,
                    reason: "stable".into(),
                }),
            }
        })
    }
    fn execute_rollback<'a>(
        &'a self,
        a: &'a Tier1Action,
        rb: Option<&'a Tier1Action>,
        reason: &'a str,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            self.rollbacks.lock().unwrap().push(a.clone());
            if let Some(r) = rb {
                self.tier1.lock().unwrap().push(r.clone());
            }
            Ok(json!({"rolled_back": true, "reason": reason}))
        })
    }
    fn seal_worm_snapshot<'a>(
        &'a self,
        a: &'a Tier1Action,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let Tier1Action::SealWormSnapshot {
                scope,
                snapshot_id,
                base_generation,
                retain_secs,
                principal_id,
                reason,
            } = a
            else {
                return Err("expected SealWormSnapshot".into());
            };
            let lock_id = format!("worm-lock-{base_generation}");
            self.sealed_locks.lock().unwrap().push(WormLockRecord {
                lock_id: lock_id.clone(),
                target: WormLockTarget {
                    scope: scope.clone(),
                    snapshot_id: snapshot_id.clone(),
                    branch_id: None,
                    base_generation: *base_generation,
                    principal_id: principal_id.clone(),
                    reason: reason.clone(),
                },
                retain_until_ms: 2_000_000 + retain_secs * 1000,
                sealed_at_ms: 2_000_000,
                sealed_by: "native-decision-engine".into(),
            });
            Ok(json!({"sealed": true, "lock_id": lock_id}))
        })
    }
    fn quarantine_principal<'a>(
        &'a self,
        a: &'a Tier1Action,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let Tier1Action::QuarantinePrincipal {
                principal_id,
                incident_id,
                worm_lock_id,
                ..
            } = a
            else {
                return Err("expected QuarantinePrincipal".into());
            };
            self.quarantined.lock().unwrap().push((
                principal_id.clone(),
                incident_id.clone(),
                worm_lock_id.clone(),
            ));
            Ok(json!({"quarantined": true, "principal_id": principal_id}))
        })
    }
    fn restore_worm_snapshot<'a>(
        &'a self,
        a: &'a Tier2Action,
        _: &'a autopilot::ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let Tier2Action::RestoreWormSnapshot { lock_id, .. } = a else {
                return Err("expected RestoreWormSnapshot".into());
            };
            self.restored_locks.lock().unwrap().push(lock_id.clone());
            Ok(json!({"restored": true, "lock_id": lock_id}))
        })
    }
}

fn or_cfg(base_url: String) -> AutopilotConfig {
    AutopilotConfig {
        provider: LlmProvider::OpenRouter,
        api_key: Some(SecretString::new("sk-or-v1-test-openrouter-key")),
        base_url,
        ..Default::default()
    }
}

fn ev(id: &str, subj: &str, ty: &str, ts: u64, summary: &str, details: Value) -> AlertEvent {
    AlertEvent {
        event_id: id.into(),
        cluster: "prod-kr".into(),
        zone: "az-a".into(),
        subject: subj.into(),
        event_type: ty.into(),
        severity: EventSeverity::Critical,
        timestamp_ms: ts,
        summary: summary.into(),
        details,
    }
}

fn quorum_ev(id: &str, ts: u64) -> AlertEvent {
    ev(
        id,
        "rg-99",
        "io.gamja.quorum.degraded",
        ts,
        "sub-quorum Authorization: Bearer secret-summary-token-777",
        json!({"sub_quorum_groups": 1, "group_id": "rg-99", "target_replica_id": "rep-2", "token": "raw-details-secret-token"}),
    )
}

struct Done {
    model: String,
    steps: usize,
    t1: Vec<String>,
    cards: Vec<HumanApprovalCard>,
    rx: DecisionPrescription,
    ev: Option<EvidenceBundle>,
}

async fn run_done(eng: &mut AutopilotEngine, alert: AlertEvent) -> Done {
    let TicketOutcome::Completed {
        model_used,
        steps_taken,
        executed_tier1,
        blocked_cards,
        prescription,
        evidence,
        ..
    } = eng.handle_ticket(alert).await.unwrap()
    else {
        panic!("expected Completed");
    };
    Done {
        model: model_used,
        steps: steps_taken,
        t1: executed_tier1,
        cards: blocked_cards,
        rx: *prescription.unwrap(),
        ev: evidence,
    }
}

#[tokio::test]
async fn plane1_zero_llm_coalescer_maintenance_rollback_and_human_approval() {
    let mock = MockLlm::start(vec![ok_content("unused")]).await;
    let backend = Arc::new(TestBackend::default());

    // 1. handle_ticket & decide_now make 0 LLM calls even with OpenRouter configured.
    let mut eng = AutopilotEngine::new(or_cfg(mock.base_url.clone()), backend.clone()).unwrap();
    let d = run_done(
        &mut eng,
        ev(
            "e1",
            "node-03",
            "io.gamja.scrub.checksum_mismatch",
            1_700_000_000_000,
            "lag",
            json!({}),
        ),
    )
    .await;
    assert_eq!(d.model, "native-decision-engine");
    assert_eq!(d.steps, 0);
    assert_eq!(d.t1, ["AdjustScrubIops"]);
    let eb = d.ev.unwrap();
    assert!(eb.zero_data_payload_reads && eb.playbook == PlaybookKind::ScrubChecksumMismatch);
    assert_eq!(d.rx.status, PrescriptionStatus::Executed);
    assert_eq!(d.rx.rule_id, "builtin-scrub-lag-remediation");

    let a2 = ev(
        "e2",
        "pool-0",
        "io.gamja.rebalance.pressure",
        1_700_000_002_000,
        "r",
        json!({"max_disk_pressure_pct": 88}),
    );
    let eval = eng.decide_now(a2).await.unwrap();
    assert_eq!(eval.executed_tier1, ["SetRebalanceThrottle"]);
    assert_eq!(eval.prescription.status, PrescriptionStatus::Executed);
    assert!(eng.list_prescriptions().len() == 2 && mock.captured().is_empty());

    // 2. Offline engine + hot-reload custom rule clamping iops_limit to MIN_SCRUB_IOPS.
    let mut off = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    assert!(!off.is_llm_enabled());
    let custom = r#"{"version":1,"rules":[{"rule_id":"c1","title":"t","root_cause":"r","priority":99,"confidence_pct":95,"condition":{"op":"metric_threshold","metric":"scrub_lag_pct","cmp":">=","value":10},"action":{"tier":"tier1","action":{"kind":"adjust_scrub_iops","iops_limit":1},"verify_after_exec":true}}]}"#;
    assert_eq!(
        off.reload_rules(autopilot::RuleSet::from_json_str(custom).unwrap())
            .unwrap(),
        1
    );
    let a3 = ev(
        "e3",
        "node-07",
        "io.gamja.scrub.lag",
        1_700_000_010_000,
        "l",
        json!({"scrub_lag_pct": 22}),
    );
    assert!(matches!(
        off.ingest_ticket(a3).await.unwrap(),
        TicketOutcome::Completed { .. }
    ));
    let last = backend.tier1.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last,
        Tier1Action::AdjustScrubIops {
            node_id: "node-07".into(),
            iops_limit: MIN_SCRUB_IOPS
        }
    );

    // 3. Coalescer 60s dedup + active maintenance conflict guard.
    let b2 = Arc::new(TestBackend::default());
    let mut e2 = AutopilotEngine::new(AutopilotConfig::default(), b2.clone()).unwrap();
    let c1 = ev(
        "c1",
        "node-03",
        "io.gamja.disk.io_slow",
        100_000,
        "p99",
        json!({}),
    );
    let c2 = ev(
        "c2",
        "node-03",
        "io.gamja.disk.io_slow",
        145_000,
        "p99",
        json!({}),
    );
    assert!(matches!(
        e2.handle_ticket(c1).await.unwrap(),
        TicketOutcome::Completed { .. }
    ));
    assert!(matches!(
        e2.handle_ticket(c2).await.unwrap(),
        TicketOutcome::CoalescedDuplicate {
            suppressed_duplicates: 1,
            ..
        }
    ));
    assert_eq!(b2.tier1.lock().unwrap().len(), 1);
    e2.maintenance_guard_mut()
        .register_marker(MaintenanceMarker {
            marker_id: "m-1".into(),
            kind: MaintenanceKind::RollingUpgrade,
            cluster: "prod-kr".into(),
            zone: Some("az-a".into()),
            subject: Some("node-03".into()),
            started_at_ms: 200_000,
            expires_at_ms: Some(300_000),
            reason: "upgrade".into(),
        });
    let m1 = ev(
        "m1",
        "node-03",
        "io.gamja.quorum.degraded",
        210_000,
        "p",
        json!({}),
    );
    assert!(matches!(
        e2.handle_ticket(m1).await.unwrap(),
        TicketOutcome::SuppressedByMaintenance {
            kind: MaintenanceKind::RollingUpgrade,
            ..
        }
    ));
    let m2 = ev(
        "m2",
        "node-03",
        "io.gamja.disk.io_slow",
        220_000,
        "s",
        json!({}),
    );
    let md = e2.decide_now(m2).await.unwrap();
    assert!(md.suppressed_by_maintenance && md.maintenance_marker_id.as_deref() == Some("m-1"));
    assert_eq!(
        md.prescription.status,
        PrescriptionStatus::SuppressedByMaintenance
    );

    // 4. Tier-1 regression auto-rollback + Tier-2 card human approval + BLAKE3 tamper detection.
    *b2.regression.lock().unwrap() = Some("p99 regressed".into());
    let mut e3 = AutopilotEngine::new(AutopilotConfig::default(), b2.clone()).unwrap();
    let rb = ev(
        "rb1",
        "node-05",
        "io.gamja.scrub.checksum_mismatch",
        1_700_000_000_000,
        "l",
        json!({"scrub_lag_pct": 40}),
    );
    let rd = run_done(&mut e3, rb).await;
    assert_eq!(rd.rx.status, PrescriptionStatus::RolledBack);
    assert_eq!(
        rd.rx.verification,
        Some(VerificationOutcome::RolledBack {
            reason: "p99 regressed".into()
        })
    );
    assert_eq!(b2.rollbacks.lock().unwrap().len(), 1);
    assert!(
        e3.audit_log()
            .entries()
            .iter()
            .any(|e| e.status == "rolled_back" && e.action == "rollback:AdjustScrubIops")
    );

    *b2.regression.lock().unwrap() = None;
    let qd = run_done(&mut e3, quorum_ev("q1", 1_700_000_010_000)).await;
    assert_eq!(qd.cards.len(), 1);
    assert_eq!(qd.cards[0].action_name, "ForceFailover");
    assert_eq!(qd.cards[0].status, ApprovalCardStatus::Pending);
    assert!(
        b2.tier2.lock().unwrap().is_empty() && qd.rx.status == PrescriptionStatus::PendingApproval
    );
    let app = e3
        .approve_card(&qd.cards[0].card_id, "bob", 1_700_000_020_000)
        .await
        .unwrap();
    assert_eq!(app.card.status, ApprovalCardStatus::Approved);
    assert_eq!(b2.tier2.lock().unwrap().len(), 1);
    let rx_st = e3
        .list_prescriptions()
        .iter()
        .find(|p| p.prescription_id == qd.rx.prescription_id)
        .unwrap()
        .status;
    assert_eq!(rx_st, PrescriptionStatus::Approved);
    assert!(e3.audit_log().verify_chain().is_ok());
    let mut tampered: Vec<_> = e3.audit_log().entries().iter().cloned().collect();
    tampered[0].status = "tampered".into();
    assert!(matches!(
        AuditLog::from_entries(tampered).verify_chain(),
        Err(AuditIntegrityError::EntryHashMismatch { seq: 1, .. })
    ));
}

#[tokio::test]
async fn ask_operator_fallback_llm_redaction_and_step_cap() {
    let backend = Arc::new(TestBackend::default());
    let mut off = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    off.handle_ticket(quorum_ev("fb1", 1_700_000_000_000))
        .await
        .unwrap();
    let fb = off
        .ask_operator("Active?", "ctx", 1_700_000_005_000)
        .await
        .unwrap();
    assert_eq!(fb.model_used, "native-decision-fallback");
    assert_eq!(fb.steps_taken, 0);
    assert!(fb.answer.contains("rx-000001") && fb.answer.contains("confirm card-000001"));

    let mock = MockLlm::start(vec![
        ok_msg(json!({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[
            {"id":"c1","type":"function","function":{"name":"get_object","arguments":"{\"bucket\":\"b\",\"key\":\"k\"}"}},
            {"id":"c2","type":"function","function":{"name":"get_node_metrics","arguments":"{\"node_id\":\"node-04\"}"}},
            {"id":"c3","type":"function","function":{"name":"escalate_deep_rca","arguments":"{\"reason\":\"deep\"}"}}
        ]}}]})),
        ok_content("Prescription rx-000001 queued card-000001; run `confirm card-000001`."),
    ]).await;
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsupersecretkeymaterial\n-----END RSA PRIVATE KEY-----";
    *backend.injected_diag.lock().unwrap() = Some(format!(
        "Authorization: Bearer leaked-bearer-999 api_key=sk-or-v1-secret1234567890 {pem} db=https://admin:hunter2@db.internal:5432/prod email=ops@example.com"
    ));
    let mut cfg = or_cfg(mock.base_url.clone());
    cfg.tier2_approval_mode = Tier2ApprovalMode::ManualOnly;
    let mut eng = AutopilotEngine::new(cfg, backend.clone()).unwrap();
    let mut qa = quorum_ev("e1", 1_700_000_010_000);
    qa.summary = "Bearer topsecret_sum ops2@example.com".into();
    eng.handle_ticket(qa).await.unwrap();
    assert!(mock.captured().is_empty());

    let ans = eng
        .ask_operator(
            "Explain; token=secret_tok_42",
            "dsn=https://svc:pass987@pg.internal/g",
            1_700_000_020_000,
        )
        .await
        .unwrap();
    assert!(ans.escalated_to_deep && ans.model_used == "anthropic/claude-sonnet-4");
    assert_eq!(ans.rejected_forbidden_tools, ["get_object"]);
    let reqs = mock.captured();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].json_body["model"], "google/gemini-2.5-flash");
    assert_eq!(reqs[1].json_body["model"], "anthropic/claude-sonnet-4");
    assert_eq!(
        reqs[0].headers.get("http-referer").map(String::as_str),
        Some("https://gamja.local")
    );
    let wire: String = reqs.iter().map(|r| r.raw_body.as_str()).collect();
    assert!(
        wire.contains("rx-000001")
            && wire.contains("card-000001")
            && wire.contains("BLAKE3 Audit Context:")
    );
    for s in [
        "leaked-bearer-999",
        "sk-or-v1-secret1234567890",
        "MIIEowIBAAKCAQEAsupersecretkeymaterial",
        "admin:hunter2",
        "svc:pass987",
        "secret_tok_42",
        "ops@example.com",
        "ops2@example.com",
        "topsecret_sum",
    ] {
        assert!(!wire.contains(s), "leaked: {s}");
    }

    // Data-body tool blocking + step cap + keyless local Ollama.
    assert!(
        ToolRegistry::tier0_only_definitions()
            .iter()
            .all(|d| !d.function.name.starts_with("read_"))
    );
    let tc = |id: &str, name: &str, args: &str| {
        ok_msg(
            json!({"choices":[{"message":{"role":"assistant","tool_calls":[{"id":id,"type":"function","function":{"name":name,"arguments":args}}]}}]}),
        )
    };
    let mut steps: Vec<_> = (1..=7)
        .map(|i| tc(&i.to_string(), "get_cluster_health", "{}"))
        .collect();
    steps.push(tc("8", "read_block", r#"{"block_id":42}"#));
    steps.push(ok_content("unreachable"));
    let cap_mock = MockLlm::start(steps).await;
    let cap_cfg = AutopilotConfig {
        provider: LlmProvider::OpenAiCompat,
        api_key: None,
        base_url: cap_mock.base_url.clone(),
        allow_keyless_local: true,
        ..Default::default()
    };
    let mut cap_eng = AutopilotEngine::new(cap_cfg, backend).unwrap();
    let cap_ans = cap_eng
        .ask_operator("Why slow?", "diag", 1_700_000_000_000)
        .await
        .unwrap();
    assert_eq!(
        (cap_ans.steps_taken, cap_ans.step_cap_reached),
        (MAX_AGENT_STEPS, true)
    );
    assert_eq!(cap_ans.rejected_forbidden_tools, ["read_block"]);
    assert!(
        cap_mock.captured().len() == 8
            && !cap_mock.captured()[0].headers.contains_key("authorization")
    );
}

#[tokio::test]
async fn decision_ai_tier2_approve_reject_fallbacks_circuit_breaker_and_modes() {
    let mk_dec = |d: &str, c: u8, r: &str| {
        ok_content(
            &json!({"decision":d,"confidence_pct":c,"reasoning":r,"risk_checks":["ok"]})
                .to_string(),
        )
    };
    let mock = MockLlm::start(vec![
        mk_dec("approve", 94, "Standby caught up"),
        mk_dec("reject", 91, "Standby stale"),
        mk_dec("approve", 60, "Low conf"),
        mk_dec("escalate_to_human", 78, "Need SRE"),
        ok_content("not valid json"),
        (500, "internal upstream error".into()),
    ])
    .await;

    let backend = Arc::new(TestBackend {
        rich_tier0: true,
        ..Default::default()
    });
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsupersecretpem\n-----END RSA PRIVATE KEY-----";
    *backend.injected_diag.lock().unwrap() = Some(format!(
        "dsn=https://svc:hunter2@db.internal:5432/prod {pem}"
    ));

    // 1. AutoApprove + Reject + dossier scrubbing + BLAKE3 audit detail.
    let mut eng = AutopilotEngine::new(or_cfg(mock.base_url.clone()), backend.clone()).unwrap();
    assert_eq!(eng.tier2_approval_mode(), Tier2ApprovalMode::AutoApprove);
    let d = run_done(&mut eng, quorum_ev("a1", 1_700_000_000_000)).await;
    let card = &d.cards[0];
    let dossier = card.dossier.as_ref().unwrap();
    let rev = card.ai_review.as_ref().unwrap();
    assert!(
        dossier.verify_evidence_hash()
            && dossier.cluster_summary.term == 9
            && dossier.cluster_summary.revision == 128
    );
    let actor = "decision-ai:openrouter:anthropic/claude-sonnet-4";
    assert_eq!(card.status, ApprovalCardStatus::Approved);
    assert_eq!(card.decided_by.as_deref(), Some(actor));
    assert_eq!(
        (rev.decision, rev.confidence_pct),
        (ReviewVerdict::Approve, 94)
    );
    assert_eq!(rev.evidence_hash, dossier.evidence_hash);
    assert_eq!(
        (
            d.rx.status,
            backend.tier2.lock().unwrap().len(),
            eng.circuit_breaker_status().count
        ),
        (PrescriptionStatus::Approved, 1, 1)
    );
    let ae = eng
        .audit_log()
        .entries()
        .iter()
        .find(|e| e.actor == actor)
        .unwrap();
    assert!(
        ae.status == "auto_approved_by_decision_ai"
            && ae
                .detail
                .as_deref()
                .unwrap()
                .contains(&dossier.evidence_hash)
    );
    let req0 = &mock.captured()[0];
    assert_eq!(req0.json_body["response_format"]["type"], "json_object");
    for s in [
        "secret-summary-token-777",
        "raw-details-secret-token",
        "sk-or-v1-node-secret-leak-999999",
        "admin@example.com",
        "svc:hunter2",
        "MIIEowIBAAKCAQEAsupersecretpem",
    ] {
        assert!(!req0.raw_body.contains(s), "leaked: {s}");
    }

    let rej = eng
        .decide_now(quorum_ev("r1", 1_700_000_010_000))
        .await
        .unwrap();
    assert_eq!(rej.blocked_cards[0].status, ApprovalCardStatus::Rejected);
    assert_eq!(rej.prescription.status, PrescriptionStatus::Rejected);
    assert_eq!(backend.tier2.lock().unwrap().len(), 1);

    // 2. Safe fallbacks: air-gapped, low confidence, escalate_to_human, invalid JSON, HTTP 500.
    fn fb_reason(c: &HumanApprovalCard) -> Option<&str> {
        c.ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref())
    }
    let mut air = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    let ae = air
        .decide_now(quorum_ev("air", 1_700_000_000_000))
        .await
        .unwrap();
    assert_eq!(fb_reason(&ae.blocked_cards[0]), Some("llm_unconfigured"));
    for (id, ts, reason) in [
        ("f1", 1_700_000_020_000, "low_confidence:60<85"),
        ("f2", 1_700_000_021_000, "escalate_to_human"),
        ("f3", 1_700_000_022_000, "invalid_json"),
        ("f4", 1_700_000_023_000, "llm_error"),
    ] {
        let r = eng.decide_now(quorum_ev(id, ts)).await.unwrap();
        assert_eq!(r.prescription.status, PrescriptionStatus::PendingApproval);
        assert_eq!(r.blocked_cards[0].status, ApprovalCardStatus::Pending);
        assert_eq!(fb_reason(&r.blocked_cards[0]), Some(reason));
    }
    assert_eq!(backend.tier2.lock().unwrap().len(), 1);

    // 3. Hourly circuit breaker + Advisory/ManualOnly modes + Tier-1 0ms bypass.
    let cb_mock = MockLlm::start(vec![
        mk_dec("approve", 97, "ok"),
        mk_dec("approve", 97, "ok"),
        mk_dec("approve", 96, "adv Bearer leaked-in-llm"),
    ])
    .await;
    let b3 = Arc::new(TestBackend {
        rich_tier0: true,
        ..Default::default()
    });
    let mut cb_cfg = or_cfg(cb_mock.base_url.clone());
    cb_cfg.tier2_max_auto_approvals_per_hour = 2;
    let mut cb_eng = AutopilotEngine::new(cb_cfg, b3.clone()).unwrap();
    let t1 = ev(
        "t1",
        "node-healthy-01",
        "io.gamja.scrub.checksum_mismatch",
        1_700_000_000_000,
        "l",
        json!({"scrub_lag_pct": 30}),
    );
    assert!(matches!(
        cb_eng.handle_ticket(t1).await.unwrap(),
        TicketOutcome::Completed { .. }
    ));
    assert!(b3.tier1.lock().unwrap().len() == 1 && cb_mock.captured().is_empty());

    for (id, ts) in [("cb1", 1_700_000_001_000), ("cb2", 1_700_000_002_000)] {
        let r = cb_eng.decide_now(quorum_ev(id, ts)).await.unwrap();
        assert_eq!(r.blocked_cards[0].status, ApprovalCardStatus::Approved);
    }
    let st = cb_eng.circuit_breaker_status();
    assert!(st.count == 2 && st.limit == 2 && st.remaining == 0 && st.tripped);
    let cb3 = cb_eng
        .decide_now(quorum_ev("cb3", 1_700_000_003_000))
        .await
        .unwrap();
    assert_eq!(
        fb_reason(&cb3.blocked_cards[0]),
        Some("circuit_breaker_tripped:2/2")
    );

    cb_eng.set_tier2_approval_mode(Tier2ApprovalMode::Advisory);
    let adv = cb_eng
        .decide_now(quorum_ev("adv", 1_700_000_005_000))
        .await
        .unwrap();
    assert_eq!(adv.prescription.status, PrescriptionStatus::PendingApproval);
    assert_eq!(adv.blocked_cards[0].status, ApprovalCardStatus::Pending);
    assert!(
        !adv.blocked_cards[0]
            .ai_review
            .as_ref()
            .unwrap()
            .reasoning
            .contains("leaked-in-llm")
    );
    cb_eng.set_tier2_approval_mode(Tier2ApprovalMode::ManualOnly);
    let man = cb_eng
        .decide_now(quorum_ev("man", 1_700_000_010_000))
        .await
        .unwrap();
    assert!(
        man.blocked_cards[0].status == ApprovalCardStatus::Pending
            && man.blocked_cards[0].ai_review.is_none()
    );
    assert!(cb_eng.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn ransomware_killswitch_definite_vs_advisory_signals() {
    let backend = Arc::new(TestBackend::default());
    let mut eng = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    eng.maintenance_guard_mut()
        .register_marker(MaintenanceMarker {
            marker_id: "m1".into(),
            kind: MaintenanceKind::RollingUpgrade,
            cluster: "prod".into(),
            zone: None,
            subject: Some("node-01".into()),
            started_at_ms: 1_000_000,
            expires_at_ms: Some(5_000_000),
            reason: "upgrade".into(),
        });
    let mk_p = |p: &str, b: &str, g: u64, ts: u64, ow: u32, del: u32, ext: u32, note: bool| {
        RansomwareAlertPayload {
            principal_id: p.into(),
            bucket: b.into(),
            burst_ops: 32,
            burst_bytes: 2 * 1024 * 1024,
            observed_ratio_pct: 99,
            window_secs: 30,
            pre_infection_generation: g,
            sample_keys: vec!["f.locked".into()],
            detected_at_ms: ts,
            overwrite_ops: ow,
            delete_ops: del,
            extension_mutated_ops: ext,
            ransom_note_detected: note,
        }
    };

    // 1. Definite overwrite+ext bypasses maintenance -> SealWormSnapshot + QuarantinePrincipal + Restore card.
    let ce1 = mk_p("user:mallory", "finance", 42, 2_000_000, 16, 0, 16, false)
        .to_cloud_event("rw1", "gamja-pool/node-01")
        .unwrap();
    assert_eq!(ce1.event_type, RANSOMWARE_EVENT);
    let d1 = run_done(&mut eng, AlertEvent::from_cloud_event(&ce1, "prod", "az-a")).await;
    assert_eq!(d1.t1, ["SealWormSnapshot", "QuarantinePrincipal"]);
    assert_eq!(d1.ev.unwrap().playbook, PlaybookKind::RansomwareSuspected);
    assert_eq!(d1.cards[0].action_name, "RestoreWormSnapshot");
    assert_eq!(
        backend.sealed_locks.lock().unwrap()[0].lock_id,
        "worm-lock-42"
    );
    assert_eq!(
        backend.quarantined.lock().unwrap()[0].2.as_deref(),
        Some("worm-lock-42")
    );
    assert!(backend.tier1.lock().unwrap().is_empty());
    assert_eq!(d1.rx.rule_id, "builtin-ransomware-kill-switch");
    assert_eq!(d1.rx.status, PrescriptionStatus::PendingApproval);
    let ex = eng
        .approve_card(&d1.cards[0].card_id, "sec-admin", 2_005_000)
        .await
        .unwrap();
    assert_eq!(ex.card.status, ApprovalCardStatus::Approved);
    assert_eq!(
        backend.restored_locks.lock().unwrap().as_slice(),
        ["worm-lock-42"]
    );

    // 2. Ransom note & delete+ext also trigger kill-switch.
    for (id, p) in [
        (
            "rw-note",
            mk_p("user:note", "hr", 77, 3_000_000, 0, 0, 0, true),
        ),
        (
            "rw-del",
            mk_p("user:del", "legal", 88, 3_100_000, 0, 8, 8, false),
        ),
    ] {
        let ce = p.to_cloud_event(id, "gamja-gw-s3/node-02").unwrap();
        let d = run_done(&mut eng, AlertEvent::from_cloud_event(&ce, "prod", "az-a")).await;
        assert_eq!(d.t1, ["SealWormSnapshot", "QuarantinePrincipal"]);
        assert!(d.cards.len() == 1 && d.rx.rule_id == "builtin-ransomware-kill-switch");
    }
    assert_eq!(backend.sealed_locks.lock().unwrap().len(), 3);
    assert_eq!(backend.quarantined.lock().unwrap().len(), 3);

    // 3. Non-definite signals (plain burst, normal overwrite, legacy JSON) -> Advisory only.
    let legacy: RansomwareAlertPayload = serde_json::from_str(
        r#"{"principal_id":"user:leg","bucket":"leg","burst_ops":32,"burst_bytes":2097152,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":12,"sample_keys":["a"],"detected_at_ms":2200000}"#,
    ).unwrap();
    for (id, p) in [
        (
            "adv1",
            mk_p("user:bak", "archives", 10, 2_000_000, 0, 0, 0, false),
        ),
        (
            "adv2",
            mk_p("user:ci", "artifacts", 11, 2_100_000, 48, 0, 0, false),
        ),
        ("adv3", legacy),
    ] {
        assert!(!p.has_ransomware_signal());
        let ce = p.to_cloud_event(id, "gamja-gw-s3/node-03").unwrap();
        let d = run_done(&mut eng, AlertEvent::from_cloud_event(&ce, "prod", "az-a")).await;
        assert!(
            d.t1.is_empty() && d.cards.is_empty() && d.rx.status == PrescriptionStatus::Advisory
        );
    }
    assert_eq!(backend.sealed_locks.lock().unwrap().len(), 3);
    assert_eq!(backend.quarantined.lock().unwrap().len(), 3);
    assert!(eng.audit_log().verify_chain().is_ok());
}
