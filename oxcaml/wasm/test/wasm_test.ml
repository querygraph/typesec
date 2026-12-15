(* crates/typesec-wasm/src/tests.rs and the memory.rs test. *)

open Typesec
module W = Typesec_wasm

let failures = ref 0
let check name c = if not c then (incr failures; Printf.printf "FAIL %s\n%!" name)
let json s = match Json.parse s with Ok v -> v | Error e -> failwith e
let ok = function Ok v -> v | Error e -> failwith e
let path keys v = List.fold_left (fun v k -> match v with Some v -> (match k with `K k -> Json.get k v | `I i -> Option.bind (Json.as_array v) (fun l -> List.nth_opt l i)) | None -> None) (Some v) keys

let policy = "\nroles:\n  - name: analyst\n    permissions: [read]\n    resources: [\"reports/*\"]\nassignments:\n  - subject: \"agent:analyst\"\n    roles: [analyst]\n"

let bindings =
  {|[
  {"tool": "read_report", "action": "read", "resource": "reports/unspecified",
   "resource_arg": "report"},
  {"tool": "wipe_disk", "action": "execute", "resource": "infra/disk"}
]|}

let tool_gate () = ok (W.Tool_gate.create ~policy_yaml:policy ~format:"rbac" ~bindings_json:bindings)

let wasm_gate_checks_decisions () =
  let gate = ok (W.Gate.create ~policy_yaml:policy ~format:"rbac") in
  let d a = json (W.Gate.check gate ~subject:"agent:analyst" ~action:a ~resource:"reports/q1" ~purpose:None) in
  check "allowed" (Json.get "allowed" (d "read") = Some (Json.Bool true));
  check "denied" (Json.get "allowed" (d "write") = Some (Json.Bool false));
  check "graph unsupported on wasm"
    (W.Gate.create ~policy_yaml:policy ~format:"graph" = Error "unknown policy format 'graph' (wasm supports rbac and odrl)")

let wasm_tool_gate_guards_openai_turns () =
  let payload =
    {|{"tool_calls": [
        {"id": "c1", "function": {"name": "read_report",
                                  "arguments": "{\"report\": \"reports/q1\"}"}},
        {"id": "c2", "function": {"name": "wipe_disk", "arguments": "{}"}}
    ]}|}
  in
  let report = json (ok (W.Tool_gate.guard_json (tool_gate ()) ~subject:"agent:analyst" ~payload_json:payload ~dialect:"openai" ~purpose:None)) in
  check "first allowed" (path [ `I 0; `K "allowed" ] report = Some (Json.Bool true));
  check "second denied" (path [ `I 1; `K "allowed" ] report = Some (Json.Bool false));
  check "denial role" (path [ `I 1; `K "denial"; `K "role" ] report = Some (Json.String "tool"))

let wasm_tool_gate_filters_listings () =
  let tools = {|[{"name": "read_report"}, {"name": "wipe_disk"}, {"name": "ghost"}]|} in
  let filtered = json (ok (W.Tool_gate.filter_tools (tool_gate ()) ~subject:"agent:analyst" ~tools_json:tools ~dialect:"anthropic" ~purpose:None)) in
  let names = match filtered with Json.Array xs -> List.filter_map (Json.get_string "name") xs | _ -> [] in
  check "only read_report listed" (names = [ "read_report" ])

let memory_policy =
  "\nroles:\n  - name: keeper\n    permissions: [read, write, delete]\n    resources: [\"memory/**\"]\nassignments:\n  - subject: \"agent:js\"\n    roles: [keeper]\n"

let wasm_memory_vault_roundtrips_and_gates () =
  let vault = ok (W.Memory_vault.create ~policy_yaml:memory_policy ~format:"rbac") in
  let space = "memory/user:alice/profile" in
  let stored = json (ok (W.Memory_vault.remember vault ~subject:"agent:js" ~space ~text:"likes wasm" ~kind:None)) in
  let id = Option.get (Json.get_string "id" stored) in
  let recall = json (ok (W.Memory_vault.recall vault ~subject:"agent:js" ~space ~query:None ~clearance:None)) in
  check "recall text" (path [ `K "hits"; `I 0; `K "text" ] recall = Some (Json.String "likes wasm"));
  let public = json (ok (W.Memory_vault.recall vault ~subject:"agent:js" ~space ~query:None ~clearance:(Some "public"))) in
  check "public redacts" (Json.get "hits" public = Some (Json.Array []) && (match Json.get "redacted" public with Some (Json.Array [ _ ]) -> true | _ -> false));
  check "stranger denied" (Result.is_error (W.Memory_vault.recall vault ~subject:"agent:stranger" ~space ~query:None ~clearance:None));
  let forgotten = json (ok (W.Memory_vault.forget vault ~subject:"agent:js" ~space ~ids:[ id ])) in
  check "forgotten" (match Json.get "forgotten" forgotten with Some (Json.Array [ _ ]) -> true | _ -> false)

(* serde_norway reads an empty document as an empty mapping. *)
let empty_policy_reports_missing_roles () =
  check "empty policy"
    (W.Gate.create ~policy_yaml:"" ~format:"rbac" = Error "RBAC YAML parse error: YAML parse error: missing field `roles`");
  check "blank policy"
    (W.Gate.create ~policy_yaml:"\n" ~format:"rbac"
    = Error "RBAC YAML parse error: YAML parse error: missing field `roles` at line 2 column 1")

let () =
  empty_policy_reports_missing_roles ();
  wasm_gate_checks_decisions ();
  wasm_tool_gate_guards_openai_turns ();
  wasm_tool_gate_filters_listings ();
  wasm_memory_vault_roundtrips_and_gates ();
  if !failures > 0 then exit 1 else print_endline "typesec wasm tests passed"
