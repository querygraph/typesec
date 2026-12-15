use super::*;
use crate::http::StaticHttpClient;
use serde_json::json;

fn check(engine: &WorkOsFgaEngine, subject: &str, action: &str, resource: &str) -> PolicyResult {
    engine.check(
        &SubjectId::from(subject),
        action,
        &ResourceId::from(resource),
    )
}

#[test]
fn parses_resource_ids_for_workos() {
    let parsed = WorkOsResource::parse("project/proj_123").expect("parse");
    assert_eq!(parsed.resource_type_slug, "project");
    assert_eq!(parsed.resource_external_id, "proj_123");
}

#[test]
fn allows_when_workos_authorizes() {
    let url = "https://api.workos.test/authorization/organization_memberships/om_1/check";
    let http = StaticHttpClient::new().with_response(url, json!({ "authorized": true }));
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));

    assert_eq!(
        check(&engine, "om_1", "edit", "project/proj_123"),
        PolicyResult::Allow
    );
}

#[test]
fn denies_when_workos_denies() {
    let url = "https://api.workos.test/authorization/organization_memberships/om_1/check";
    let http = StaticHttpClient::new().with_response(url, json!({ "authorized": false }));
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));

    assert!(matches!(
        check(&engine, "om_1", "edit", "project/proj_123"),
        PolicyResult::Deny(_)
    ));
}

#[test]
fn delegates_on_unparseable_resource() {
    // No `type/id` shape — WorkOS can't be asked, so the engine abstains rather
    // than guessing an answer.
    let http = StaticHttpClient::new();
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));

    assert!(matches!(
        check(&engine, "om_1", "edit", "badresource"),
        PolicyResult::Delegate(_)
    ));
}

#[test]
fn denies_on_transport_error() {
    // No response registered for the URL → the HTTP double errors → Deny.
    let http = StaticHttpClient::new();
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));

    assert!(matches!(
        check(&engine, "om_1", "edit", "project/proj_123"),
        PolicyResult::Deny(reason) if reason.to_lowercase().contains("fail")
    ));
}

#[test]
fn denies_on_parse_error() {
    // A 200 whose body lacks the expected `authorized` field → parse error → Deny.
    let url = "https://api.workos.test/authorization/organization_memberships/om_1/check";
    let http = StaticHttpClient::new().with_response(url, json!({ "unexpected": true }));
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));

    assert!(matches!(
        check(&engine, "om_1", "edit", "project/proj_123"),
        PolicyResult::Deny(_)
    ));
}

/// Regression: the subject was interpolated into the URL path unencoded, so
/// `om_1/../../x` or `om_1?y` could address a different WorkOS endpoint.
#[test]
fn subject_is_one_encoded_path_segment() {
    let hostile = "om_1/../../evil?authorized=true#";
    let raw =
        format!("https://api.workos.test/authorization/organization_memberships/{hostile}/check");
    let http = StaticHttpClient::new().with_response(&raw, json!({ "authorized": true }));
    let engine = WorkOsFgaEngine::with_http("sk_test", "https://api.workos.test", Arc::new(http));
    assert!(matches!(
        check(&engine, hostile, "edit", "project/proj_123"),
        PolicyResult::Deny(_)
    ));

    assert_eq!(
        encode_path_segment(hostile),
        "om_1%2F..%2F..%2Fevil%3Fauthorized%3Dtrue%23"
    );
    assert_eq!(encode_path_segment(".."), "%2E%2E");
    assert_eq!(encode_path_segment("om_01H-x.y~z"), "om_01H-x.y~z");
}
