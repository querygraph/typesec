(* The dialect half of crates/typesec-agent/src/interop/tests.rs: codecs,
   denials, policy-aware listing, tainting, delegation. *)

open Typesec
open Typesec_agent
open Test_harness
open Test_interop

let run () =
  test "openai_parses_completion_message_and_bare_array" (fun () ->
      let calls = parse "openai" (j {|{"choices": [{"message": {"tool_calls": [{"id": "call_1", "type": "function",
               "function": {"name": "read_report", "arguments": "{\"quarter\": \"q1\"}"}}]}}]}|}) in
      eq_int "one" (List.length calls) 1;
      let c = List.hd calls in
      eq_str "name" c.tool_name "read_report";
      check "id" (c.call_id = Some "call_1");
      eq_str "arg" (str [ "quarter" ] c.arguments) "q1";
      eq_int "message" (List.length (parse "openai" (j {|{"tool_calls": [{"id": "call_2", "function": {"name": "read_file", "arguments": {"path": "code/x"}}}]}|}))) 1;
      let bare = parse "openai" (j {|[{"function": {"name": "read_report"}}]|}) in
      check "empty args" ((List.hd bare).arguments = Json.Object []));
  test "openai_denial_is_a_tool_role_message" (fun () ->
      let call = check_call "agent:engineer" ~call_id:"call_9" "read_report" "{}" in
      let d = denial "openai" call in
      eq_str "role" (str [ "role" ] d) "tool";
      eq_str "id" (str [ "tool_call_id" ] d) "call_9";
      check "content" (contains ~sub:"denied" (str [ "content" ] d)));
  test "anthropic_parses_tool_use_blocks_and_renders_error_result" (fun () ->
      let calls = parse "anthropic" (j {|{"content": [{"type": "text", "text": "let me check"},
                 {"type": "tool_use", "id": "toolu_1", "name": "read_report", "input": {"q": 1}}]}|}) in
      eq_int "one" (List.length calls) 1;
      check "id" ((List.hd calls).call_id = Some "toolu_1");
      let d = denial "anthropic" (Tool_guard.check (guard ()) ~subject:"agent:engineer" (List.hd calls) ctx) in
      eq_str "type" (str [ "type" ] d) "tool_result";
      eq_str "id" (str [ "tool_use_id" ] d) "toolu_1";
      check "is_error" (field [ "is_error" ] d = Some (Json.Bool true)));
  test "langchain_parses_tool_calls_and_renders_error_tool_message" (fun () ->
      let calls = parse "langchain" (j {|[{"name": "read_file", "args": {"path": "code/a.rs"}, "id": "lc_1", "type": "tool_call"}]|}) in
      eq_str "name" (List.hd calls).tool_name "read_file";
      let d = denial "langchain" (Tool_guard.check (guard ()) ~subject:"agent:analyst" (List.hd calls) ctx) in
      eq_str "type" (str [ "type" ] d) "tool";
      eq_str "status" (str [ "status" ] d) "error";
      eq_str "id" (str [ "tool_call_id" ] d) "lc_1");
  test "pydantic_ai_parses_parts_and_renders_retry_prompt" (fun () ->
      let calls = parse "pydantic-ai" (j {|{"parts": [{"part_kind": "text", "content": "checking"},
                 {"part_kind": "tool-call", "tool_name": "read_report", "args": "{\"quarter\": \"q1\"}", "tool_call_id": "pyd_1"}]}|}) in
      eq_int "one" (List.length calls) 1;
      eq_str "arg" (str [ "quarter" ] (List.hd calls).arguments) "q1";
      let d = denial "pydantic-ai" (Tool_guard.check (guard ()) ~subject:"agent:engineer" (List.hd calls) ctx) in
      eq_str "kind" (str [ "part_kind" ] d) "retry-prompt";
      eq_str "tool" (str [ "tool_name" ] d) "read_report";
      eq_str "id" (str [ "tool_call_id" ] d) "pyd_1");
  test "pydantic_ai_binding_from_capability_metadata" (fun () ->
      let b = Option.get (Interop.pydantic_binding_from_metadata "summarize_report"
          (j {|{"typesec_required_permission": "read", "typesec_resource_id": "reports/q1"}|})) in
      eq_str "action" b.action "read";
      eq_str "resource" b.resource "reports/q1";
      check "missing keys" (Interop.pydantic_binding_from_metadata "t" (j "{}") = None));
  test "mcp_parses_tools_call_requests_and_skips_other_methods" (fun () ->
      let calls = parse "mcp" (j {|[{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
          {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_report", "arguments": {"report": "reports/q1"}}},
          {"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}]|}) in
      eq_int "one" (List.length calls) 1;
      eq_str "name" (List.hd calls).tool_name "read_report";
      check "id" ((List.hd calls).call_id = Some "2");
      let single = parse "mcp" (j {|{"jsonrpc": "2.0", "id": "abc", "method": "tools/call", "params": {"name": "read_report"}}|}) in
      check "string id" ((List.hd single).call_id = Some "abc");
      check "empty args" ((List.hd single).arguments = Json.Object []);
      let other = j {|{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}|} in
      check "no calls" (parse "mcp" other = []);
      check "not tools/call" (not (Interop.mcp_is_tools_call other)));
  test "mcp_denial_is_a_jsonrpc_error_result" (fun () ->
      let calls = parse "mcp" (j {|{"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "drop_tables", "arguments": {}}}|}) in
      let call = Tool_guard.check (guard ()) ~subject:"agent:analyst" (List.hd calls) ctx in
      let d = denial "mcp" call in
      eq_str "jsonrpc" (str [ "jsonrpc" ] d) "2.0";
      eq_str "numeric id" (Json.to_string (Option.get (field [ "id" ] d))) "42";
      check "isError" (field [ "result"; "isError" ] d = Some (Json.Bool true));
      (match field [ "result"; "content" ] d with
      | Some (Json.Array (first :: _)) -> check "deny by default" (contains ~sub:"deny by default" (str [ "text" ] first))
      | _ -> fail "content");
      let echoed = Option.get (Interop.mcp_denial_with_id call (Json.String "weird-id")) in
      eq_str "echoed" (str [ "id" ] echoed) "weird-id");
  test "malformed_payloads_error_instead_of_passing_silently" (fun () ->
      check "openai object" (raises (fun () -> parse "openai" (j {|{"nope": 1}|})));
      check "openai args" (raises (fun () -> parse "openai" (j {|[{"function": {"name": "x", "arguments": "{bad"}}]|})));
      check "langchain name" (raises (fun () -> parse "langchain" (j {|[{"args": {}}]|})));
      check "anthropic number" (raises (fun () -> parse "anthropic" (j "42"))));
  test "protected_output_requires_a_matching_capability_to_reveal" (fun () ->
      let g = guard () in
      let ok = Tool_guard.check g ~subject:"agent:analyst" (Interop.request "read_report" (j "{}")) ctx in
      let secret = get_ok "protect" (Interop.protect_output Secure_value.sensitive ok "q1 revenue: 42") in
      eq_str "resource" (Secure_value.resource_id secret) "reports/q1";
      let engine = rbac {|
roles:
  - name: analyst
    permissions: [read_sensitive]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|} in
      let cap = get_ok "cap" (Capability.mint_capability Perm.read_sensitive engine ~subject:"agent:analyst"
          (Resource.generic ~id:"reports/q1" ~kind:Interop.tool_output_kind)) in
      check "reveals" (Secure_value.reveal Secure_value.read_sensitive_sensitive cap secret = Ok "q1 revenue: 42");
      let denied = Tool_guard.check g ~subject:"agent:engineer" (Interop.request "read_report" (j "{}")) ctx in
      check "denied refused" (match Interop.protect_output Secure_value.sensitive denied "nope" with Error (Interop.Not_allowed _) -> true | _ -> false);
      let unbound = Tool_guard.check g ~subject:"agent:analyst" (Interop.request "mystery_tool" (j "{}")) ctx in
      check "unbound refused" (match Interop.protect_output Secure_value.sensitive unbound "nope" with Error (Interop.Not_allowed _) -> true | _ -> false));
  test "tool_listing_is_policy_aware_across_dialects" (fun () ->
      let g = guard () in
      let keep name = Tool_guard.allows_listing g ~subject:"agent:analyst" name ctx in
      check "read_report" (keep "read_report");
      check "read_file per-arg" (keep "read_file");
      check "unbound hidden" (not (keep "unbound_tool"));
      check "engineer hidden" (not (Tool_guard.allows_listing g ~subject:"agent:engineer" "read_report" ctx));
      let count = function Json.Array a -> List.length a | _ -> -1 in
      let openai_tools = j {|[{"type": "function", "function": {"name": "read_report"}}, {"type": "function", "function": {"name": "unbound_tool"}},
                              {"type": "function", "name": "read_file"}, {"type": "function"}]|} in
      eq_int "openai" (count ((dialect "openai").filter openai_tools keep)) 2;
      eq_int "anthropic" (count ((dialect "anthropic").filter (j {|[{"name": "read_report"}, {"name": "unbound_tool"}]|}) keep)) 1;
      let filtered = (dialect "mcp").filter (j {|{"tools": [{"name": "read_report"}, {"name": "unbound_tool"}]}|}) keep in
      eq_int "mcp" (count (Option.get (Json.get "tools" filtered))) 1);
  test "delegation_is_not_permission" (fun () ->
      let g = Tool_guard.create (odrl {|
policies:
  - uid: "policy:1"
    type: Set
    rules:
      - type: permission
        assignee: "agent:analyst"
        action: read
        target: "customer-data"
|}) in
      Tool_guard.bind g (Tool_guard.binding ~tool:"unrelated" ~action:"write" ~resource:"somewhere-else");
      let call = Tool_guard.check g ~subject:"agent:analyst" (Interop.request "unrelated" (j "{}")) ctx in
      check "delegate" (match call.verdict with Tool_guard.Delegate _ -> true | _ -> false);
      check "not allowed" (not (allowed call));
      check "message" (contains ~sub:"not authorized" (Option.get (Tool_guard.denial_message call))));
  test "taint_error_messages" (fun () ->
      eq_str "not allowed" (Interop.taint_error_to_string (Interop.Not_allowed "x")) "cannot protect output of a call that was not allowed: x";
      eq_str "unresolved" (Interop.taint_error_to_string Interop.Unresolved_resource) "call has no resolved resource to tie the output to")
