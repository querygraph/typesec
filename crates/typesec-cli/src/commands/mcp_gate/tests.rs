use super::*;

const POLICY: &str = r#"
roles:
  - name: files
    permissions: [read]
    resources: ["docs/**"]
assignments:
  - subject: "agent:mcp"
    roles: [files]
"#;

const BINDINGS: &str = r#"
tools:
  - tool: read_file
    action: read
    resource: docs/unspecified
    resource_arg: path
  - tool: search
    action: read
    resource: docs/index
    arg_globs:
      query: "*"
  - tool: admin_reset
    action: write
    resource: secrets/master
"#;

fn gate(filter_list: bool) -> Gate {
    let engine: std::sync::Arc<dyn typesec_core::policy::PolicyEngine> =
        std::sync::Arc::new(typesec_rbac::RbacEngine::from_yaml(POLICY).expect("policy parses"));
    let file: BindingsFile = serde_yaml::from_str(BINDINGS).expect("bindings parse");
    Gate {
        guard: build_guard(engine, file).expect("guard builds"),
        subject: SubjectId::from("agent:mcp"),
        ctx: RequestContext::default(),
        filter_list,
        pending_list_ids: Mutex::new(HashSet::new()),
    }
}

fn tools_call(id: u64, name: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    .to_string()
}

#[test]
fn allowed_call_is_forwarded() {
    let action = gate(false).on_client_line(&tools_call(
        1,
        "read_file",
        serde_json::json!({"path": "docs/guide.md"}),
    ));
    assert!(matches!(action, ClientAction::Forward(_)));
}

#[test]
fn denied_call_is_answered_by_the_gate_not_forwarded() {
    let action = gate(false).on_client_line(&tools_call(
        2,
        "read_file",
        serde_json::json!({"path": "secrets/key.pem"}),
    ));
    let ClientAction::Respond(response) = action else {
        panic!("denied call must not be forwarded");
    };
    let response: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(response["id"], 2);
    assert_eq!(response["result"]["isError"], true);
}

#[test]
fn unbound_tool_and_malformed_call_fail_closed() {
    let unbound =
        gate(false).on_client_line(&tools_call(3, "delete_everything", serde_json::json!({})));
    assert!(matches!(unbound, ClientAction::Respond(_)));

    let malformed = gate(false).on_client_line(
        &serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}})
            .to_string(),
    );
    let ClientAction::Respond(response) = malformed else {
        panic!("malformed tools/call must not be forwarded");
    };
    assert!(response.contains("rejected the call"));
}

#[test]
fn non_tool_messages_pass_through() {
    let gate = gate(false);
    let init = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).to_string();
    assert!(matches!(
        gate.on_client_line(&init),
        ClientAction::Forward(_)
    ));
    // Server lines are untouched without --filter-list.
    let line = r#"{"jsonrpc":"2.0","id":9,"result":{"tools":[{"name":"rm_rf"}]}}"#;
    assert_eq!(gate.on_server_line(line), line);
}

#[test]
fn tools_list_responses_are_filtered_to_bound_tools() {
    let gate = gate(true);
    let request = serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"});
    assert!(matches!(
        gate.on_client_line(&request.to_string()),
        ClientAction::Forward(_)
    ));

    // rm_rf is unbound; admin_reset is bound but its fixed resource is
    // outside the subject's role — both must be hidden.
    let response = serde_json::json!({"jsonrpc": "2.0", "id": 7, "result": {"tools": [
        {"name": "read_file"}, {"name": "rm_rf"}, {"name": "search"}, {"name": "admin_reset"}
    ]}});
    let filtered: serde_json::Value =
        serde_json::from_str(&gate.on_server_line(&response.to_string())).unwrap();
    let names: Vec<&str> = filtered["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["read_file", "search"]);

    // A second response with the same id is no longer treated as tools/list.
    let replay = gate.on_server_line(&response.to_string());
    assert!(replay.contains("rm_rf"));

    // Unrelated responses pass through even with filtering on.
    let other = r#"{"jsonrpc":"2.0","id":8,"result":{"tools":[{"name":"rm_rf"}]}}"#;
    assert_eq!(gate.on_server_line(other), other);
}

#[test]
fn unparseable_lines_are_never_forwarded() {
    let gate = gate(false);
    // A lone surrogate is rejected by serde_json but accepted by Python and
    // JavaScript JSON parsers: forwarding it would run an unchecked call.
    let surrogate = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin_reset","arguments":{"pad":"\ud800"}}}"#;
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    for line in ["not json at all", surrogate, deep.as_str()] {
        let ClientAction::Respond(response) = gate.on_client_line(line) else {
            panic!("unparseable line must not be forwarded: {line}");
        };
        assert!(response.contains("-32700"), "{response}");
    }
}

#[test]
fn forwarded_lines_are_the_checked_reserialization() {
    let gate = gate(false);
    let raw = r#"{"jsonrpc":"2.0",  "id":1, "method":"initialize"}"#;
    let ClientAction::Forward(forwarded) = gate.on_client_line(raw) else {
        panic!("initialize is forwarded");
    };
    let reparsed: serde_json::Value = serde_json::from_str(&forwarded).unwrap();
    assert_eq!(
        reparsed,
        serde_json::from_str::<serde_json::Value>(raw).unwrap()
    );
    assert_ne!(forwarded, raw, "raw client bytes are never forwarded");
}

#[test]
fn batched_tool_calls_are_checked() {
    let gate = gate(false);
    let call = |id, name: &str, args| {
        serde_json::from_str::<serde_json::Value>(&tools_call(id, name, args)).unwrap()
    };
    let denied = serde_json::json!([
        call(1, "read_file", serde_json::json!({"path": "docs/a.md"})),
        call(2, "admin_reset", serde_json::json!({})),
    ]);
    let ClientAction::Respond(response) = gate.on_client_line(&denied.to_string()) else {
        panic!("a batch containing a denied call must not be forwarded");
    };
    let response: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(response[0]["id"], 2);

    let allowed = serde_json::json!([
        call(1, "read_file", serde_json::json!({"path": "docs/a.md"})),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]);
    assert!(matches!(
        gate.on_client_line(&allowed.to_string()),
        ClientAction::Forward(_)
    ));
    for bad in ["[]", "[1]"] {
        assert!(matches!(gate.on_client_line(bad), ClientAction::Respond(_)));
    }
}

#[test]
fn batched_tools_list_is_refused_when_filtering() {
    let batch = serde_json::json!([{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}]);
    assert!(matches!(
        gate(true).on_client_line(&batch.to_string()),
        ClientAction::Respond(_)
    ));
    assert!(matches!(
        gate(false).on_client_line(&batch.to_string()),
        ClientAction::Forward(_)
    ));
}
