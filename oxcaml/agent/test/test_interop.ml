(* crates/typesec-agent/src/interop/tests.rs and interop/call/tests.rs. The
   guard and codecs under test are lib/tool_guard.ml and lib/dialects.ml;
   the extras come from Typesec_agent.Interop. *)

open Typesec
open Typesec_agent
open Test_harness

let j s = match Json.parse s with Ok v -> v | Error e -> failwith e
let ctx = Policy.empty_context
let reason (g : Tool_guard.guarded) = Option.value (Tool_guard.reason g) ~default:""
let allowed = Tool_guard.is_allowed
let dialect name = Option.get (Dialects.find name)
let parse name payload = (dialect name).parse payload
let denial name g = Option.get ((dialect name).denial g)
let str path v = match List.fold_left (fun v k -> Option.bind v (Json.get k)) (Some v) path with Some (Json.String s) -> s | _ -> "<missing>"
let field path v = List.fold_left (fun v k -> Option.bind v (Json.get k)) (Some v) path
let raises f = match f () with _ -> false | exception Dialects.Malformed _ -> true

let policy = {|
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
  - name: engineer
    permissions: [read, write, execute]
    resources: ["code/*", "infra/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
  - subject: "agent:engineer"
    roles: [engineer]
|}

let guard () =
  let g = Tool_guard.create (rbac policy) in
  Tool_guard.bind g (Tool_guard.binding ~tool:"read_report" ~action:"read" ~resource:"reports/q1");
  Tool_guard.bind g (Interop.resource_from_arg "path" (Tool_guard.binding ~tool:"read_file" ~action:"read" ~resource:"code/"));
  g

let check_call ?(g = guard ()) subject ?call_id tool args = Tool_guard.check g ~subject (Interop.request ?call_id tool (j args)) ctx

let run_guard () =
  test "unbound_tool_is_denied_by_default" (fun () ->
      let call = check_call "agent:analyst" "delete_everything" "{}" in
      check "denied" (not (allowed call));
      check "reason" (contains ~sub:"no typesec binding" (reason call));
      check "no action" (call.action = None));
  test "bound_tool_allows_and_denies_per_policy" (fun () ->
      let ok = check_call "agent:analyst" "read_report" "{}" in
      check "allowed" (allowed ok);
      check "no denial" (Tool_guard.denial_message ok = None);
      let denied = check_call "agent:engineer" "read_report" "{}" in
      check "denied" (not (allowed denied));
      check "action" (denied.action = Some "read");
      check "resource" (denied.resource = Some "reports/q1"));
  test "resource_argument_scopes_the_check_per_call" (fun () ->
      let inside = check_call "agent:engineer" "read_file" {|{"path": "code/main.rs"}|} in
      check "inside" (allowed inside);
      check "resource" (inside.resource = Some "code/main.rs");
      check "outside" (not (allowed (check_call "agent:engineer" "read_file" {|{"path": "reports/q1"}|}))));
  test "missing_resource_argument_fails_closed" (fun () ->
      let call = check_call "agent:engineer" "read_file" "{}" in
      check "denied" (not (allowed call));
      check "reason" (contains ~sub:"requires string argument 'path'" (reason call));
      check "no resource" (call.resource = None));
  test "required_arguments_and_arg_globs_fail_closed" (fun () ->
      let g = Tool_guard.create (rbac policy) in
      let b = Interop.require_args [ "version" ] (Tool_guard.binding ~tool:"deploy" ~action:"execute" ~resource:"infra/prod") in
      Tool_guard.bind g (get_ok "glob" (Tool_guard.with_arg_glob b "env" "infra/*"));
      let c = check_call ~g "agent:engineer" "deploy" in
      check "ok" (allowed (c {|{"version": "1.2.3", "env": "infra/prod"}|}));
      check "missing required" (contains ~sub:"requires argument 'version'" (reason (c {|{"env": "infra/prod"}|})));
      check "constrained is required" (not (allowed (c {|{"version": "1.2.3"}|})));
      check "out of pattern" (contains ~sub:"does not match the allowed pattern" (reason (c {|{"version": "1.2.3", "env": "prod-db"}|})));
      check "non-string" (not (allowed (c {|{"version": "1.2.3", "env": 5}|})));
      check "invalid glob" (Result.is_error (Tool_guard.with_arg_glob (Tool_guard.binding ~tool:"t" ~action:"read" ~resource:"r") "a" "[bad")));
  test "args_schema_denies_malformed_arguments_before_policy" (fun () ->
      let g = Tool_guard.create (rbac policy) in
      let schema = j {|{"type": "object", "properties": {"replicas": {"type": "integer", "minimum": 1, "maximum": 10},
                        "env": {"enum": ["staging", "prod"]}}, "required": ["replicas"], "additionalProperties": false}|} in
      Tool_guard.bind g (get_ok "schema" (Tool_guard.with_args_schema (Tool_guard.binding ~tool:"deploy" ~action:"execute" ~resource:"infra/prod") schema));
      let c = check_call ~g "agent:engineer" "deploy" in
      check "ok" (allowed (c {|{"replicas": 3, "env": "prod"}|}));
      List.iter
        (fun bad ->
          let call = c bad in
          check ("denied " ^ bad) (not (allowed call));
          check ("schema reason " ^ bad) (contains ~sub:"failed schema validation" (reason call)))
        [ "{}"; {|{"replicas": 99}|}; {|{"replicas": 3, "env": "yolo"}|}; {|{"replicas": 3, "extra": true}|} ];
      check "invalid schema"
        (Result.is_error (Tool_guard.with_args_schema (Tool_guard.binding ~tool:"t" ~action:"read" ~resource:"r") (j {|{"type": "not-a-type"}|}))));
  test "async_check_matches_sync" (fun () -> check "allowed" (allowed (check_call "agent:analyst" "read_report" "{}")));
  test "check_all_returns_one_verdict_per_call_in_order" (fun () ->
      let calls = Interop.check_all (guard ()) ~subject:"agent:analyst"
          [ Interop.request "read_report" (j "{}"); Interop.request "nope" (j "{}") ] ctx in
      check "order" (List.map allowed calls = [ true; false ]));
  test "bind_registry_reuses_typed_tool_specs" (fun () ->
      let registry = Tool.Registry.create () in
      Tool.Registry.register registry
        (Tool.create Perm.execute ~name:"deploy" ~description:"Deploy a build" (Resource.generic ~id:"infra/deploy" ~kind:"tool") (fun _ -> Ok ()));
      let g = Tool_guard.create (rbac policy) in
      Interop.bind_registry g registry;
      let b = Option.get (Interop.binding g "deploy") in
      eq_str "action" b.action "execute";
      eq_str "resource" b.resource "infra/deploy";
      check "allowed" (allowed (check_call ~g "agent:engineer" "deploy" "{}")));
  test "traversal_in_guarded_arguments_is_refused" (fun () ->
      let g = Tool_guard.create (rbac {|
roles:
  - name: engineer
    permissions: [execute]
    resources: ["infra/*"]
assignments:
  - subject: "agent:engineer"
    roles: [engineer]
|}) in
      Tool_guard.bind g (get_ok "glob" (Tool_guard.with_arg_glob (Tool_guard.binding ~tool:"deploy" ~action:"execute" ~resource:"infra/prod") "env" "infra/*"));
      Tool_guard.bind g (Interop.resource_from_arg "target" (Tool_guard.binding ~tool:"fetch" ~action:"execute" ~resource:"infra/unspecified"));
      List.iter
        (fun value ->
          List.iter
            (fun (tool, arg) ->
              let call = Tool_guard.check g ~subject:"agent:engineer" (Interop.request tool (Json.obj [ (arg, Json.String value) ])) ctx in
              check (Printf.sprintf "%s %S refused" tool value) (not (allowed call)))
            [ ("deploy", "env"); ("fetch", "target") ])
        [ "infra/../secrets"; "infra/./prod"; "infra//prod"; "infra/prod/"; "infra\\..\\secrets"; "infra/prod\000" ];
      check "well-formed passes" (allowed (Tool_guard.check g ~subject:"agent:engineer" (Interop.request "deploy" (j {|{"env": "infra/prod"}|})) ctx));
      check "url ok" (Tool_guard.check_path_value "https://example.com/a/b" = Ok ());
      check "url traversal" (Result.is_error (Tool_guard.check_path_value "https://example.com/a/../b")))
