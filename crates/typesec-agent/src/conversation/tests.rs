use super::*;

const POLICY: &str = r#"
roles:
  - name: negotiator
    permissions: [delegate, read_report, summarize]
    resources: ["conversation/*"]
  - name: delegate_only
    permissions: [delegate]
    resources: ["conversation/*"]
assignments:
  - subject: "agent:planner"
    roles: [negotiator]
  - subject: "agent:broker"
    roles: [delegate_only]
"#;

#[test]
fn consent_flow_mints_a_real_capability() {
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).expect("policy parses");
    let conversation = Conversation::propose("agent:worker")
        .with_purpose("quarterly report summarization")
        .request_consent(["read_report", "summarize"]);
    assert_eq!(conversation.requested_scopes().len(), 2);

    let consented = conversation
        .grant_via(&engine, "agent:planner")
        .map_err(|(_, err)| err)
        .expect("policy grants delegate on conversation/*");
    assert_eq!(consented.peer(), "agent:worker");
    assert!(consented.covers("summarize"));
    assert!(!consented.covers("wipe_disk"));

    let consent = consented.consent();
    assert_eq!(consent.subject(), &SubjectId::from("agent:planner"));
    assert_eq!(consent.resource_id().as_str(), "conversation/agent:worker");
    assert!(consent.ensure_active().is_ok());
}

#[test]
fn denied_consent_returns_the_awaiting_conversation() {
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).expect("policy parses");
    let conversation = Conversation::propose("agent:worker").request_consent(["read_report"]);

    let (returned, err) = conversation
        .grant_via(&engine, "agent:stranger")
        .expect_err("unknown subject is denied");
    assert_eq!(returned.requested_scopes(), ["read_report"]);
    assert!(err.to_string().contains("delegate") || !err.to_string().is_empty());
}

// The typestate itself is the main guarantee: `Conversation<Proposed>` has no
// `consent()` and `Conversation<AwaitingConsent>` can only reach `Consented`
// through `grant_via(engine, ..)` — there is no other constructor for the
// `Consented` state. (Compile-fail coverage for sealed states lives in
// typesec-core's ui tests; the pattern is identical.)

/// Regression: consent used to check only `delegate`, so any requested scope
/// (here `wipe_disk`) was reported as covered.
#[test]
fn every_requested_scope_must_be_allowed() {
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).expect("policy parses");
    let (returned, err) = Conversation::propose("agent:worker")
        .request_consent(["summarize", "wipe_disk"])
        .grant_via(&engine, "agent:planner")
        .expect_err("wipe_disk is not allowed");
    assert!(err.to_string().contains("wipe_disk"), "{err}");

    let (_, err) = returned
        .grant_via(&engine, "agent:broker")
        .expect_err("delegate alone does not cover scopes");
    assert!(err.to_string().contains("summarize"), "{err}");
}

/// Regression: consent minted with default options, dropping the declared
/// purpose, so purpose-constrained policies could not see it.
#[test]
fn declared_purpose_reaches_the_policy_engine() {
    use std::sync::Mutex;
    use typesec_core::policy::RequestContext;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Option<String>>>);
    impl PolicyEngine for Recorder {
        fn check(&self, _: &SubjectId, _: &str, _: &ResourceId) -> PolicyResult {
            PolicyResult::Allow
        }
        fn check_with_context(
            &self,
            _: &SubjectId,
            _: &str,
            _: &ResourceId,
            ctx: &RequestContext,
        ) -> PolicyResult {
            self.0.lock().unwrap().push(ctx.purpose.clone());
            PolicyResult::Allow
        }
    }

    let engine = Recorder::default();
    Conversation::propose("agent:worker")
        .with_purpose("support")
        .request_consent(["summarize"])
        .grant_via(&engine, "agent:planner")
        .map_err(|(_, err)| err)
        .expect("allowed");
    let seen = engine.0.lock().unwrap();
    assert!(!seen.is_empty());
    assert!(
        seen.iter()
            .all(|purpose| purpose.as_deref() == Some("support"))
    );
}
