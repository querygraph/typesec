(* agent.rs tests (the `agent` feature) and the MemoryGate router checks that
   lived in oxcaml/test/unit.ml before the memory library existed. *)

open Typesec
open Check

let policy =
  {|
roles:
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
|}

let engine () = Rbac.engine (Result.get_ok (Rbac.of_yaml policy))
let router () = Router.create (Vault.create (fst (Store.in_memory ()))) (engine ())
let call tool args : Tool_guard.request = { call_id = None; tool_name = tool; arguments = Json.obj args }
let ctx = Policy.empty_context
let s v = Json.String v
let handle_ok name r = ok ~to_string:Error.to_string name r
let array k v = match Json.get k v with Some (Json.Array xs) -> xs | _ -> fail "missing array %s" k

let bindings_map_tools_onto_the_action_resource_plane () =
  let bs = Router.bindings () in
  check "three" (List.length bs = 3);
  let remember = some "remember" (List.find_opt (fun (b : Tool_guard.binding) -> b.tool = Router.tool_remember) bs) in
  eq_str "action" ~expected:"write" remember.action;
  check "resource arg" (remember.resource_arg = Some "space");
  check "required" (remember.required_args = [ "text" ])

let guard_denies_memory_tools_the_subject_cannot_reach () =
  let guard = Tool_guard.create (engine ()) in
  List.iter (Tool_guard.bind guard) (Router.bindings ());
  let subject = "agent:reader" in
  let read_ok = Tool_guard.check guard ~subject (call Router.tool_recall [ ("space", s "memory/user:alice/profile") ]) ctx in
  check "read allowed" (Tool_guard.is_allowed read_ok);
  let write_denied =
    Tool_guard.check guard ~subject (call Router.tool_remember [ ("space", s "memory/user:alice/profile"); ("text", s "x") ]) ctx
  in
  check "reader cannot write" (not (Tool_guard.is_allowed write_denied));
  let other = Tool_guard.check guard ~subject (call Router.tool_recall [ ("space", s "memory/user:bob/profile") ]) ctx in
  check "reader cannot read bob's memory" (not (Tool_guard.is_allowed other))

let router_remembers_then_recalls_through_tool_calls () =
  let r = router () in
  let remembered =
    handle_ok "remember"
      (Router.handle r ~subject:"agent:keeper"
         (call Router.tool_remember [ ("space", s "memory/user:alice/profile"); ("text", s "likes espresso"); ("kind", s "profile") ])
         ctx)
  in
  check "id" (Utf8.starts_with ~prefix:"mem-" (some "id" (Json.get_string "id" remembered)));
  let recalled = handle_ok "recall" (Router.handle r ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s "memory/user:alice/profile") ]) ctx) in
  let hits = array "hits" recalled in
  check "one hit" (List.length hits = 1);
  check "text" (Json.get_string "text" (List.hd hits) = Some "likes espresso")

let router_recall_clearance_redacts_hotter_records () =
  let r = router () in
  ignore
    (handle_ok "remember"
       (Router.handle r ~subject:"agent:keeper" (call Router.tool_remember [ ("space", s "memory/user:alice/profile"); ("text", s "public note") ]) ctx));
  let public =
    handle_ok "recall"
      (Router.handle r ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s "memory/user:alice/profile"); ("clearance", s "public") ]) ctx)
  in
  check "no hits" (array "hits" public = []);
  check "one redacted" (List.length (array "redacted" public) = 1)

let router_denies_when_engine_denies_mint () =
  let r = router () in
  match Router.handle r ~subject:"agent:reader" (call Router.tool_remember [ ("space", s "memory/user:alice/profile"); ("text", s "x") ]) ctx with
  | Error (Error.Policy_denied _) -> ()
  | _ -> fail "expected PolicyDenied"

let model_chosen_clearance_cannot_exceed_the_deployment_maximum () =
  let r = router () in
  let space = Space.create "user:alice" "profile" in
  let write = Result.get_ok (Capability.mint Perm.write (engine ()) ~subject:"agent:keeper" ~resource:(Space.resource_id space) ()) in
  ignore
    (handle_ok "seed"
       (Vault.remember (Router.vault r) space write
          (Record.draft Space.Semantic (Record.text "launch code 0000") Record.Operator |> Record.with_label Label.Secret)));
  List.iter
    (fun clearance ->
      let result =
        handle_ok clearance
          (Router.handle r ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s "memory/user:alice/profile"); ("clearance", s clearance) ]) ctx)
      in
      check clearance (array "hits" result = []))
    [ "secret"; "Internal"; "nonsense" ];
  let raised = Router.create ~max_clearance:Label.Secret (Router.vault r) (engine ()) in
  let result =
    handle_ok "raised"
      (Router.handle raised ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s "memory/user:alice/profile"); ("clearance", s "secret") ]) ctx)
  in
  check "raised maximum reveals" (List.length (array "hits" result) = 1)

let malformed_space_arguments_are_refused () =
  let r = router () in
  List.iter
    (fun space ->
      check (space ^ " was accepted")
        (Result.is_error (Router.handle r ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s space) ]) ctx)))
    [ "user:alice"; "user:alice/profile"; "memory/profile"; "memory//profile"; "memory/user:alice/"; "memory/../profile";
      "memory/user:alice/.." ];
  ignore (handle_ok "well-formed space" (Router.handle r ~subject:"agent:keeper" (call Router.tool_recall [ ("space", s "memory/user:alice/profile") ]) ctx))

(* Formerly oxcaml/test/unit.ml `memory ()`: the MemoryGate surface. *)
let memory_gate_router_flows () =
  let yaml = "roles:\n  - name: k\n    permissions: [read, write, delete]\n    resources: [\"memory/**\"]\nassignments:\n  - subject: a\n    roles: [k]\n" in
  let r = Router.create ~max_clearance:Label.Secret (Vault.create (fst (Store.in_memory ()))) (Rbac.engine (Result.get_ok (Rbac.of_yaml yaml))) in
  let space = "memory/u/p" in
  let go tool args = Router.handle r ~subject:"a" (call tool (("space", s space) :: args)) ctx in
  let id = some "id" (Json.get_string "id" (handle_ok "remember" (go Router.tool_remember [ ("text", s "Likes TEA") ]))) in
  check "memory id shape" (String.length id = 44 && Utf8.starts_with ~prefix:"mem-" id);
  let recall args = handle_ok "recall" (go Router.tool_recall args) in
  let hit = recall [ ("query", s "tea") ] in
  check "memory recall hit" (List.length (array "hits" hit) = 1 && array "redacted" hit = []);
  let listing = recall [ ("clearance", s "public") ] in
  check "memory redacted listing" (array "hits" listing = [] && List.length (array "redacted" listing) = 1);
  let suppressed = recall [ ("query", s "tea"); ("clearance", s "public") ] in
  check "memory suppressed content query" (array "hits" suppressed = [] && array "redacted" suppressed = []);
  check "memory denied" (Result.is_error (Router.handle r ~subject:"b" (call Router.tool_remember [ ("space", s space); ("text", s "x") ]) ctx));
  let forgotten = handle_ok "forget" (go Router.tool_forget [ ("ids", Json.Array [ s id; s id ]) ]) in
  check "memory forget" (array "forgotten" forgotten = [ s id ])

let unknown_memory_tools_and_missing_arguments_are_errors () =
  let r = router () in
  let space = ("space", s "memory/user:alice/profile") in
  check "unknown tool"
    (Router.handle r ~subject:"agent:keeper" (call "memory.wipe" [ space ]) ctx
     = Error (Error.Store (Error.Backend "unknown memory tool 'memory.wipe'")));
  check "missing text"
    (Router.handle r ~subject:"agent:keeper" (call Router.tool_remember [ space ]) ctx
     = Error (Error.Store (Error.Backend "memory tool call is missing string argument 'text'")))

let tests =
  [ ("bindings_map_tools_onto_the_action_resource_plane", bindings_map_tools_onto_the_action_resource_plane);
    ("guard_denies_memory_tools_the_subject_cannot_reach", guard_denies_memory_tools_the_subject_cannot_reach);
    ("router_remembers_then_recalls_through_tool_calls", router_remembers_then_recalls_through_tool_calls);
    ("router_recall_clearance_redacts_hotter_records", router_recall_clearance_redacts_hotter_records);
    ("router_denies_when_engine_denies_mint", router_denies_when_engine_denies_mint);
    ("model_chosen_clearance_cannot_exceed_the_deployment_maximum", model_chosen_clearance_cannot_exceed_the_deployment_maximum);
    ("malformed_space_arguments_are_refused", malformed_space_arguments_are_refused);
    ("memory_gate_router_flows", memory_gate_router_flows);
    ("unknown_memory_tools_and_missing_arguments_are_errors", unknown_memory_tools_and_missing_arguments_are_errors) ]
