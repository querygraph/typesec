use super::*;

const YAML: &str = r#"
policies:
  - uid: "policy:ai-agent-001"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "analytics"
          - leftOperand: dateTime
            operator: lt
            rightOperand: "2099-01-01T00:00:00Z"
      - type: prohibition
        assignee: "agent:summarizer"
        action: exfiltrate
        target: "asset:customer-data"
"#;

fn engine() -> OdrlEngine {
    OdrlEngine::from_yaml(YAML).expect("engine build ok")
}

#[test]
fn read_allowed_with_correct_purpose() {
    let e = engine();
    let ctx = ConstraintContext::default().with_purpose("analytics");
    let result = e.check_with_context("agent:summarizer", "read", "customer-data", &ctx);
    assert_eq!(result, PolicyResult::Allow);
}

#[test]
fn read_denied_wrong_purpose() {
    let e = engine();
    let ctx = ConstraintContext::default().with_purpose("billing");
    let result = e.check_with_context("agent:summarizer", "read", "customer-data", &ctx);
    // No permission matched (purpose constraint failed) → delegate
    assert!(matches!(result, PolicyResult::Delegate(_)));
}

#[test]
fn exfiltrate_is_prohibited() {
    let e = engine();
    let ctx = ConstraintContext::default();
    let result = e.check_with_context("agent:summarizer", "ai:exfiltrate", "customer-data", &ctx);
    assert!(matches!(result, PolicyResult::Deny(_)));
}

#[test]
fn unknown_subject_delegates() {
    let e = engine();
    let ctx = ConstraintContext::default().with_purpose("analytics");
    let result = e.check_with_context("agent:unknown", "read", "customer-data", &ctx);
    assert!(matches!(result, PolicyResult::Delegate(_)));
}

#[test]
fn exact_rule_index_is_built_at_construction() {
    let e = engine();
    assert_eq!(
        e.exact_rules
            .get("agent:summarizer")
            .and_then(|actions| actions.get("read"))
            .expect("read rule indexed")
            .len(),
        1
    );
    assert_eq!(
        e.exact_rules
            .get("agent:summarizer")
            .and_then(|actions| actions.get("ai:exfiltrate"))
            .expect("exfiltrate rule indexed")
            .len(),
        1
    );
}

#[test]
fn indexed_use_action_matches_any_action() {
    let yaml = r#"
policies:
  - uid: "policy:any-action"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:operator"
        action: use
        target: "asset:ops/*"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("engine build ok");
    assert_eq!(
        e.wildcard_action_rules
            .get("agent:operator")
            .expect("use rule indexed")
            .len(),
        1
    );

    let ctx = ConstraintContext::default();
    let result = e.check_with_context("agent:operator", "execute", "ops/restart", &ctx);
    assert_eq!(result, PolicyResult::Allow);
}

#[test]
fn indexed_exact_action_still_checks_target_globs() {
    let yaml = r#"
policies:
  - uid: "policy:reports"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:analyst"
        action: read
        target: "asset:reports/**"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("engine build ok");
    let ctx = ConstraintContext::default();

    assert_eq!(
        e.check_with_context("agent:analyst", "read", "reports/2026/q1", &ctx),
        PolicyResult::Allow
    );
    assert!(matches!(
        e.check_with_context("agent:analyst", "read", "metrics/q1", &ctx),
        PolicyResult::Delegate(_)
    ));
}

#[test]
fn constraint_failure_is_recorded_in_audit_trail() {
    let e = engine();
    // Wrong purpose → the read permission's `purpose` constraint fails.
    let ctx = ConstraintContext::default().with_purpose("billing");
    let (verdict, events) = e.decide("agent:summarizer", "read", "customer-data", &ctx);

    assert!(matches!(verdict, PolicyResult::Delegate(_)));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev.verdict, OdrlVerdict::ConstraintFailed { .. })),
        "a constraint-failed rule must appear in the audit trail, not vanish"
    );
}

#[test]
fn all_matched_permissions_are_logged() {
    let yaml = r#"
policies:
  - uid: "policy:a"
    type: Set
    rules:
      - type: permission
        assignee: "agent:x"
        action: read
        target: "asset:doc"
  - uid: "policy:b"
    type: Set
    rules:
      - type: permission
        assignee: "agent:x"
        action: read
        target: "asset:doc"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("engine build ok");
    let ctx = ConstraintContext::default();
    let (verdict, events) = e.decide("agent:x", "read", "doc", &ctx);

    assert_eq!(verdict, PolicyResult::Allow);
    let permitted = events
        .iter()
        .filter(|ev| matches!(ev.verdict, OdrlVerdict::Permitted))
        .count();
    assert_eq!(permitted, 2, "every matching permission should be logged");
}

#[test]
fn prohibition_does_not_stop_later_permission_scan() {
    let yaml = r#"
policies:
  - uid: "policy:block"
    type: Set
    rules:
      - type: prohibition
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
  - uid: "policy:allow"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("engine build ok");
    let ctx = ConstraintContext::default();
    let result = e.check_with_context("agent:summarizer", "read", "customer-data", &ctx);
    assert!(matches!(result, PolicyResult::Deny(_)));
}

#[test]
fn duty_only_match_is_a_documented_no_op() {
    // A duty rule is parsed and indexed but not evaluated as a grant, so a
    // request whose only matching rule is a duty yields no permission and
    // delegates (rather than silently allowing).
    let yaml = r#"
policies:
  - uid: "policy:duty"
    type: Set
    rules:
      - type: duty
        assignee: "agent:x"
        action: read
        target: "asset:doc"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("engine build ok");
    let ctx = ConstraintContext::default();
    let result = e.check_with_context("agent:x", "read", "doc", &ctx);
    assert!(
        matches!(result, PolicyResult::Delegate(_)),
        "a duty-only match must not allow; it has no permission semantics"
    );
}

const CONDITIONAL_PROHIBITIONS: &str = r#"
policies:
  - uid: "policy:conditional"
    type: Set
    rules:
      - type: permission
        assignee: "alice"
        action: use
        target: "doc"
      - type: prohibition
        assignee: "alice"
        action: read
        target: "doc"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "marketing"
      - type: prohibition
        assignee: "alice"
        action: exfiltrate
        target: "doc"
        constraints:
          - leftOperand: region
            operator: neq
            rightOperand: "EU"
"#;

/// Regression for the Lean counterexample `marketing_bypass_by_omission`:
/// withholding context must never switch a prohibition off.
#[test]
fn missing_context_does_not_disable_prohibitions() {
    let e = OdrlEngine::from_yaml(CONDITIONAL_PROHIBITIONS).unwrap();
    let empty = ConstraintContext::default();
    for action in ["read", "ai:exfiltrate"] {
        let result = e.check_with_context("alice", action, "doc", &empty);
        assert!(
            matches!(&result, PolicyResult::Deny(reason) if reason.contains("did not decide")),
            "{action}: {result:?}"
        );
    }
    // A context that decides the constraint false lifts the prohibition.
    let analytics = ConstraintContext::default().with_purpose("analytics");
    assert_eq!(
        e.check_with_context("alice", "read", "doc", &analytics),
        PolicyResult::Allow
    );
    let eu = ConstraintContext::default().with("region", "EU");
    assert_eq!(
        e.check_with_context("alice", "ai:exfiltrate", "doc", &eu),
        PolicyResult::Allow
    );
    // ...and one that decides it true denies, as before.
    let marketing = ConstraintContext::default().with_purpose("marketing");
    assert!(matches!(
        e.check_with_context("alice", "read", "doc", &marketing),
        PolicyResult::Deny(_)
    ));
}

#[test]
fn missing_context_still_fails_permissions_closed() {
    let e = engine();
    let result = e.check_with_context(
        "agent:summarizer",
        "read",
        "customer-data",
        &ConstraintContext::default(),
    );
    assert_ne!(result, PolicyResult::Allow);
}

const BAD_PROHIBITION_TARGET: &str = r#"
policies:
  - uid: "policy:typo"
    type: Set
    rules:
      - type: permission
        assignee: "alice"
        action: read
        target: "docs/*"
      - type: prohibition
        assignee: "alice"
        action: read
        target: "docs/[secret"
"#;

#[test]
fn invalid_target_globs_are_rejected_or_fail_closed() {
    assert!(OdrlEngine::from_yaml(BAD_PROHIBITION_TARGET).is_err());
    let doc = crate::model::OdrlDocument::from_yaml(BAD_PROHIBITION_TARGET).unwrap();
    let e = OdrlEngine::new(doc);
    assert!(matches!(
        e.check_with_context(
            "alice",
            "read",
            "docs/public",
            &ConstraintContext::default()
        ),
        PolicyResult::Deny(_)
    ));
}

#[test]
fn read_secret_is_its_own_action() {
    let yaml = r#"
policies:
  - uid: "policy:vault"
    type: Set
    rules:
      - type: permission
        assignee: "agent:ops"
        action: read_secret
        target: "asset:vault"
"#;
    let e = OdrlEngine::from_yaml(yaml).expect("read_secret parses");
    let ctx = ConstraintContext::default();
    assert_eq!(
        e.check_with_context("agent:ops", "read_secret", "vault", &ctx),
        PolicyResult::Allow
    );
    assert!(matches!(
        e.check_with_context("agent:ops", "read_sensitive", "vault", &ctx),
        PolicyResult::Delegate(_)
    ));
}
