use std::sync::Arc;

use serde_json::json;
use typesec_core::policy::{RequestContext, SubjectId};

use super::*;
use crate::interop::{ToolCallGuard, ToolCallRequest};

const POLICY: &str = r#"
roles:
  - name: engineer
    permissions: [execute]
    resources: ["infra/*"]
assignments:
  - subject: "agent:engineer"
    roles: [engineer]
"#;

fn ctx() -> RequestContext {
    RequestContext::default()
}

/// Regression: `infra/../secrets` matched `infra/*` as a string while naming
/// a path outside it, for both glob-constrained and resource arguments.
#[test]
fn traversal_in_guarded_arguments_is_refused() {
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).expect("policy parses");
    let guard = ToolCallGuard::new(Arc::new(engine))
        .bind(
            ToolBinding::new("deploy", "execute", "infra/prod")
                .arg_glob("env", "infra/*")
                .expect("valid glob"),
        )
        .bind(
            ToolBinding::new("fetch", "execute", "infra/unspecified").resource_from_arg("target"),
        );
    let subject = SubjectId::from("agent:engineer");

    for value in [
        "infra/../secrets",
        "infra/./prod",
        "infra//prod",
        "infra/prod/",
        "infra\\..\\secrets",
        "infra/prod\u{0}",
    ] {
        for (tool, arg) in [("deploy", "env"), ("fetch", "target")] {
            let checked = guard.check(
                &subject,
                ToolCallRequest::new(tool, json!({ arg: value })),
                &ctx(),
            );
            assert!(!checked.verdict.is_allowed(), "{tool} {value:?} allowed");
        }
    }
    // Well-formed values (including URLs) still pass the path check.
    let ok = guard.check(
        &subject,
        ToolCallRequest::new("deploy", json!({ "env": "infra/prod" })),
        &ctx(),
    );
    assert!(ok.verdict.is_allowed());
    assert!(check_path_value("https://example.com/a/b").is_ok());
    assert!(check_path_value("https://example.com/a/../b").is_err());
}
