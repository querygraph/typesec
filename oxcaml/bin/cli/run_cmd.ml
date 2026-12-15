(* `typesec run` (`commands/run.rs`): simulate an agent task, or a
   multi-agent scenario, under a policy. *)

open Typesec
open Common
module Agent = Typesec_agent.Secure_agent

type step = { agent : string; action : string; resource : string; purpose : string option; expect : string option }
type scenario = { name : string option; policy : string; format : string option; s_purpose : string option; steps : step list }

(* serde_yaml into `ScenarioDocument { scenario: Scenario }`. *)
let decode_scenario (root : Yaml.node) : scenario =
  let open Yaml_decode in
  let top = fields ~path:"" ~what:"ScenarioDocument" root in
  let node = match List.assoc_opt "scenario" top with Some n -> n | None -> missing ~path:"" root "scenario" in
  let path = "scenario" in
  let fs = fields ~path ~what:"Scenario" node in
  let steps =
    required_list ~path node fs "steps" (fun ~path n ->
        let s = fields ~path ~what:"ScenarioStep" n in
        { agent = required_string ~path n s "agent"; action = required_string ~path n s "action";
          resource = required_string ~path n s "resource"; purpose = optional_string ~path s "purpose";
          expect = optional_string ~path s "expect" })
  in
  { name = optional_string ~path fs "name"; policy = required_string ~path node fs "policy";
    format = optional_string ~path fs "format"; s_purpose = optional_string ~path fs "purpose"; steps }

let authenticate engine subject token =
  Agent.authenticate_unverified (Agent.create engine) (Typestate.credentials ~subject ~token)
  |> Result.map_error Typestate.error_to_string

(* `simulate_task`: one decision, printed. *)
let simulate agent ~action ~resource ctx success =
  Printf.printf "Requesting: action='%s' on '%s'\n" action resource;
  let result = Policy.check (Agent.engine agent) ~subject:(Agent.subject agent) ~action ~resource ctx in
  (match result with
  | Policy.Allow -> Printf.printf "  ✓ ALLOWED — capability granted\n  → %s\n" success
  | Policy.Deny r -> Printf.printf "  ✗ DENIED — %s\n" r
  | Policy.Delegate d -> Printf.printf "  → DELEGATED to %s: %s (no definitive answer)\n" d.engine d.reason);
  result

let label = function Policy.Allow -> "allow" | Policy.Deny _ -> "deny" | Policy.Delegate _ -> "delegate"

(* `Path::parent().join(policy)` for a relative policy path. *)
let resolve_policy scenario_path policy =
  if Filename.is_relative policy then
    match String.rindex_opt scenario_path '/' with
    | None -> policy
    | Some 0 -> "/" ^ policy
    | Some i -> String.sub scenario_path 0 i ^ "/" ^ policy
  else policy

let run_scenario path =
  let yaml = read_or_fail path in
  let doc = ok (decode_yaml yaml decode_scenario) in
  let policy_path = resolve_policy path doc.policy in
  let policy_yaml = read_or_fail policy_path in
  let engine = ok (load_engine (detect_format doc.format policy_yaml) policy_yaml) in
  Printf.printf "Scenario: %s\nPolicy: %s\nSteps: %d\n\n" (Option.value doc.name ~default:"unnamed") policy_path
    (List.length doc.steps);
  let mismatches = ref 0 in
  List.iteri
    (fun i step ->
      let ctx = request_context (match step.purpose with Some _ as p -> p | None -> doc.s_purpose) in
      let agent =
        match authenticate engine step.agent "scenario-token" with
        | Ok a -> a
        | Error e -> fail (Printf.sprintf "scenario step %d auth failed: %s" (i + 1) e)
      in
      Printf.printf "[%d] agent='%s' action='%s' resource='%s'\n" (i + 1) (Agent.subject agent) step.action step.resource;
      let result = simulate agent ~action:step.action ~resource:step.resource ctx "Step completed" in
      Option.iter
        (fun expected ->
          let expected = String.lowercase_ascii expected and actual = label result in
          if actual = expected then Printf.printf "  ✓ EXPECTED %s\n" expected
          else begin
            Printf.printf "  ✗ EXPECTED %s, got %s\n" expected actual;
            incr mismatches
          end)
        step.expect;
      print_newline ())
    doc.steps;
  if !mismatches > 0 then fail (Printf.sprintf "%d scenario expectation(s) failed" !mismatches);
  0

let tasks =
  [ ("summarize", ("read", "Task: summarize/read completed")); ("read", ("read", "Task: summarize/read completed"));
    ("write", ("write", "Task: write completed")); ("infer", ("ai:infer", "Task: AI inference completed"));
    ("exfiltrate", ("ai:exfiltrate", "Task: exfiltrate (DANGEROUS!)")) ]

let run (p : Clap.parsed) =
  match Clap.get p "scenario" with
  | Some scenario -> run_scenario scenario
  | None ->
      let need k = match Clap.get p k with Some v -> v | None -> fail (Printf.sprintf "--%s is required unless --scenario is used" k) in
      let policy = need "policy" in
      let agent_id = need "agent" in
      let task = need "task" in
      let yaml = read_or_fail policy in
      let ctx = request_context (Clap.get p "purpose") in
      let engine = ok (load_engine (detect_format (Clap.get p "format") yaml) yaml) in
      let agent = match authenticate engine agent_id "cli-token" with Ok a -> a | Error e -> fail ("auth failed: " ^ e) in
      Printf.printf "Agent '%s' authenticated ✓\nRunning task: %s\n\n" (Agent.subject agent) task;
      let resource = match Clap.get p "input" with Some i -> i | None -> "simulation:" ^ agent_id in
      let action, success =
        match List.assoc_opt task tasks with
        | Some t -> t
        | None -> fail (Printf.sprintf "Unknown task: '%s'. Try: summarize, write, infer, exfiltrate" task)
      in
      code_for_result (simulate agent ~action ~resource ctx success)
