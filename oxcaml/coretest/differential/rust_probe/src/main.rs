// Differential probe: prints observable strings of typesec-core/agent, one
// "key<TAB>value" per line; ../probe.ml prints the same keys. Run ../run.sh.
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeZone, Utc};
use serde_json::json;
use typesec_agent::interop::{ToolBinding, ToolCallGuard, ToolCallRequest, mcp, pydantic_ai};
use typesec_agent::{Conversation, ProtectedTool, SecureAgent, TaskError, ToolFuture, ToolRegistry};
use typesec_core::combinator::{CombineStrategy, PolicyEngineBuilder};
use typesec_core::lattice::LatticeEngine;
use typesec_core::policy::*;
use typesec_core::resource::GenericResource;
use typesec_core::secure_value::*;
use typesec_core::typestate::*;
use typesec_core::*;
use typesec_rbac::RbacEngine;

fn p(k: &str, v: impl std::fmt::Display) {
    println!("{k}\t{}", v.to_string().replace('\n', "\\n"));
}

struct Fixed(PolicyResult);
impl PolicyEngine for Fixed {
    fn check(&self, _: &SubjectId, _: &str, _: &ResourceId) -> PolicyResult {
        self.0.clone()
    }
}
fn allow() -> Arc<dyn PolicyEngine> { Arc::new(Fixed(PolicyResult::Allow)) }
fn deny(r: &str) -> Arc<dyn PolicyEngine> { Arc::new(Fixed(PolicyResult::Deny(r.into()))) }
fn deleg() -> Arc<dyn PolicyEngine> { Arc::new(Fixed(PolicyResult::delegate("test", "abstain"))) }

const RBAC: &str = r#"
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*"]
  - name: writer
    permissions: [write]
    resources: ["data/*"]
  - name: negotiator
    permissions: [delegate, summarize]
    resources: ["conversation/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst, negotiator]
  - subject: "agent:writer"
    roles: [writer]
"#;

fn no_op(_: &GenericResource) -> ToolFuture<'_> { Box::pin(async { Ok(()) }) }

fn main() {
    let rbac = Arc::new(RbacEngine::from_yaml(RBAC).unwrap());
    let r = GenericResource::new("reports/q1", "report");
    let opts = MintOptions::default();

    // Capability errors and displays (cap ids advance identically on both sides).
    let e = mint_capability::<CanWrite, _>(rbac.as_ref(), "agent:analyst", &r).unwrap_err();
    p("cap.denied", e);
    p("cap.unhandled", mint_capability::<CanRead, _>(deleg().as_ref(), "s", &r).unwrap_err());
    p("cap.engine_error", CapabilityError::engine_error("join failed"));
    let cap: Capability<CanRead, GenericResource> = mint_capability(rbac.as_ref(), "agent:analyst", &r).unwrap();
    p("cap.display", &cap);
    p("cap.id", cap.id());
    let epoch = RevocationEpoch::new();
    let o = MintOptions { revocation: Some(epoch.clone()), ..MintOptions::default() };
    let c2: Capability<CanRead, GenericResource> = mint_capability_with(rbac.as_ref(), "agent:analyst", &r, &o).unwrap();
    epoch.revoke_all();
    epoch.revoke_all();
    p("cap.revoked", c2.ensure_active().unwrap_err());
    let list = Arc::new(CapabilityRevocationList::new());
    let o = MintOptions::default().with_revocation_list(list.clone());
    let c3: Capability<CanRead, GenericResource> = mint_capability_with(rbac.as_ref(), "agent:analyst", &r, &o).unwrap();
    list.revoke(c3.id());
    p("cap.revoked_by_id", c3.ensure_active().unwrap_err());

    // Secure values.
    let sv: SecureValue<Sensitive, &str, GenericResource> = SecureValue::protect("ssn", &GenericResource::new("customer/1", "c"));
    p("sv.debug", format!("{sv:?}"));
    let other: Capability<CanReadSensitive, GenericResource> = mint_capability(&*allow(), "a", &GenericResource::new("customer/2", "c")).unwrap();
    p("sv.mismatch", sv.clone().reveal(&other).unwrap_err());
    let pubv: SecureValue<Public, u8, GenericResource> = SecureValue::protect(1, &GenericResource::new("customer/2", "c"));
    p("sv.zip", sv.clone().zip(pubv).unwrap_err());
    for (l, a) in [(Public::name(), Public::read_authority()), (Internal::name(), Internal::read_authority()), (Sensitive::name(), Sensitive::read_authority()), (Secret::name(), Secret::read_authority())] {
        p(&format!("sv.authority.{l}"), a);
    }

    // Typestate.
    let a = Agent::new(allow());
    p("ts.unauth_debug", format!("{a:?}"));
    p("ts.empty_subject", a.authenticate_unverified(Credentials::new("", "t")).unwrap_err());
    p("ts.empty_token", Agent::new(allow()).authenticate_unverified(Credentials::new("s", "")).unwrap_err());
    p("ts.creds_debug", format!("{:?}", Credentials::new("agent:x", "secret")));
    p("ts.token_debug", format!("{:?}", Token::new("secret")));
    p("ts.cap_error", AgentError::from(CapabilityError::UnhandledDelegation));
    let auth = Agent::new(allow()).authenticate_unverified(Credentials::new("agent:x", "t")).unwrap();
    p("ts.auth_debug", format!("{auth:?}"));

    // Combinators and lattice.
    let cases: [(&str, CombineStrategy, Vec<Arc<dyn PolicyEngine>>); 6] = [
        ("all", CombineStrategy::AllowIfAll, vec![deny("a"), allow(), deny("b")]),
        ("any", CombineStrategy::AllowIfAny, vec![deny("a"), deny("b"), deleg()]),
        ("deny", CombineStrategy::DenyOverrides, vec![allow(), deny("a"), deny("b")]),
        ("prio", CombineStrategy::PriorityOrder, vec![deleg(), deny("x"), allow()]),
        ("none", CombineStrategy::PriorityOrder, vec![deleg()]),
        ("empty", CombineStrategy::AllowIfAll, vec![]),
    ];
    for (name, s, engines) in cases {
        let mut b = PolicyEngineBuilder::new().strategy(s);
        for e in engines { b = b.add_engine(e); }
        p(&format!("comb.{name}"), b.build().check(&"s".into(), "read", &"r".into()));
    }
    let lat = LatticeEngine::new(rbac.clone());
    for (s, a, res) in [("agent:writer", "read", "data/x"), ("agent:writer", "delete", "data/x"), ("agent:analyst", "read_internal", "reports/q1"), ("agent:analyst", "write", "reports/q1")] {
        p(&format!("lattice.{s}.{a}"), lat.check(&s.into(), a, &res.into()));
    }
    p("fallback", rbac.as_ref().check(&"nobody".into(), "read", &"x".into()));

    // Agent, tools, task errors.
    let agent = SecureAgent::new(rbac.clone()).authenticate_unverified(Credentials::new("agent:analyst", "t")).unwrap();
    p("agent.debug", format!("{agent:?}"));
    let cap: Capability<CanRead, GenericResource> = futures::executor::block_on(agent.request_capability(&r)).unwrap();
    let q2 = GenericResource::new("reports/q2", "report");
    p("task.resource", futures::executor::block_on(agent.execute(&cap, &q2, |_| async { Ok(()) })).unwrap_err());
    let other = SecureAgent::new(allow()).authenticate_unverified(Credentials::new("agent:other", "t")).unwrap();
    p("task.subject", futures::executor::block_on(other.execute(&cap, &r, |_| async { Ok(()) })).unwrap_err());
    let short: Capability<CanRead, GenericResource> = futures::executor::block_on(agent.request_capability_with(&r, MintOptions { ttl: Duration::from_secs(300), revocation: Some(epoch.clone()), ..opts.clone() })).unwrap();
    epoch.revoke_all();
    p("task.revoked", futures::executor::block_on(agent.execute(&short, &r, |_| async { Ok(()) })).unwrap_err());
    let mut reg = ToolRegistry::new();
    reg.register(ProtectedTool::<CanExecute, _, _>::new("t", "d", r.clone(), no_op));
    p("task.registry", futures::executor::block_on(reg.invoke("t", &agent, &cap)).unwrap_err());
    p("task.unknown", futures::executor::block_on(reg.invoke("nope", &agent, &cap)).unwrap_err());
    p("task.failed", TaskError::ActionFailed("boom".into()));
    p("builder.none", typesec_agent::AgentBuilder::new().build().unwrap_err());

    // Conversations.
    for (name, scopes, subject) in [("ok", vec!["summarize"], "agent:analyst"), ("scope", vec!["summarize", "wipe"], "agent:analyst"), ("stranger", vec!["summarize"], "agent:x"), ("noscope", vec![], "agent:x")] {
        let c = Conversation::propose("agent:worker").with_purpose("support").request_consent(scopes);
        match c.grant_via(rbac.as_ref(), subject) {
            Ok(c) => p(&format!("conv.{name}"), format!("{:?}|{}", c, c.consent())),
            Err((c, e)) => p(&format!("conv.{name}"), format!("{c:?}|{e}")),
        }
    }

    // Interop extras.
    let guard = ToolCallGuard::new(rbac.clone()).bind(ToolBinding::new("read_report", "read", "reports/q1"));
    let denied = guard.check(&"agent:writer".into(), ToolCallRequest::new("read_report", json!({})).with_call_id("7"), &RequestContext::default());
    p("interop.taint", denied.protect_output::<Sensitive, _>(1).unwrap_err());
    p("interop.mcp_echo", mcp::denial_with_id(&denied, json!("x")).unwrap());
    let b = pydantic_ai::binding_from_metadata("t", &json!({"typesec_required_permission": "read", "typesec_resource_id": "r"})).unwrap();
    p("interop.pydantic", format!("{}|{}|{}", b.tool_name, b.action, b.resource));
    let ok = guard.check(&"agent:analyst".into(), ToolCallRequest::new("read_report", json!({})), &RequestContext::default());
    p("interop.protected", format!("{:?}", ok.protect_output::<Secret, _>(1).unwrap()));

    // Audit timestamp.
    p("audit.ts", format_audit_timestamp(&Utc.timestamp_opt(1765700000, 123_900_000).unwrap()));
    let w: Capability<CanWrite, GenericResource> = mint_capability(rbac.as_ref(), "agent:writer", &GenericResource::new("data/x", "d")).unwrap();
    p("cap.weakened", w.coerce_ref::<CanRead>());
    p("cognition", serde_json::to_string(&CognitionEffect::NoChange).unwrap());
}
