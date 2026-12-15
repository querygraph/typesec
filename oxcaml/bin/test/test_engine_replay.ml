(* commands/engine/tests.rs and commands/replay/tests.rs. *)

open Typesec
open Test_harness
open Typesec_cli

let old_policy =
  {|
roles:
  - name: analyst
    permissions: [read, write]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|}

(* The edited policy revokes `write`. *)
let new_policy =
  {|
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|}

let record action decision : Decisions.record =
  { ts = "2026-07-03T00:00:00.000Z"; subject = "agent:analyst"; action; resource = "reports/q1"; purpose = None; decision;
    reason = None }

let opt = function Some s -> s | None -> "<none>"

let run () =
  test "detect_format_prefers_explicit_flag" (fun () ->
      eq_str "explicit wins" (opt (Common.detect_format (Some "odrl") "roles:\n  - name: a")) "odrl");
  test "detect_format_sniffs_body_by_precedence" (fun () ->
      eq_str "graph" (opt (Common.detect_format None "graph_policy:\n  graph: {}")) "graph";
      eq_str "rbac" (opt (Common.detect_format None "roles:\n  - name: a")) "rbac";
      eq_str "odrl" (opt (Common.detect_format None "policies:\n  - uid: p")) "odrl";
      check "none" (Common.detect_format None "unrelated: true" = None));
  test "detect_format_graph_outranks_rbac_and_odrl" (fun () ->
      eq_str "graph" (opt (Common.detect_format None "graph_policy:\n  graph: {}\nroles: []\npolicies: []")) "graph");
  test "exit_codes_follow_the_verdict" (fun () ->
      eq_int "allow" (Common.code_for_result Policy.Allow) 0;
      eq_int "deny" (Common.code_for_result (Policy.Deny "no")) 1;
      eq_int "delegate" (Common.code_for_result (Policy.delegate "e" "abstain")) 2);
  test "request_context_carries_purpose" (fun () ->
      check "purpose" ((Common.request_context (Some "analytics")).purpose = Some "analytics");
      check "none" ((Common.request_context None).purpose = None));
  test "replay_flags_only_changed_verdicts" (fun () ->
      let replayed, changes = Decisions.replay (rbac new_policy) [ record "read" "allow"; record "write" "allow" ] in
      eq_int "replayed" replayed 2;
      eq_int "only the revoked write changes" (List.length changes) 1;
      let c = List.hd changes in
      eq_str "action" c.record.action "write";
      eq_str "new decision" c.new_decision "deny";
      check "reason" (c.new_reason <> None));
  test "replay_is_clean_when_the_policy_is_unchanged" (fun () ->
      let replayed, changes = Decisions.replay (rbac old_policy) [ record "read" "allow"; record "write" "allow" ] in
      eq_int "replayed" replayed 2;
      check "no changes" (changes = []));
  test "decision_parts_covers_all_verdicts" (fun () ->
      check "allow" (Decisions.decision_parts Policy.Allow = ("allow", None));
      check "deny" (Decisions.decision_parts (Policy.Deny "nope") = ("deny", Some "nope"));
      let kind, reason = Decisions.decision_parts (Policy.delegate "rbac" "uncovered") in
      eq_str "delegate" kind "delegate";
      check "reason mentions uncovered" (contains ~sub:"uncovered" (opt reason)));
  test "records_round_trip_through_jsonl" (fun () ->
      let r =
        Decisions.make ~subject:"agent:analyst" ~action:"read" ~resource:"reports/q1" ~purpose:(Some "analytics") Policy.Allow
      in
      let parsed = get_ok "parses" (Decisions.of_line (Decisions.to_line r)) in
      eq_str "subject" parsed.subject "agent:analyst";
      eq_str "purpose" (opt parsed.purpose) "analytics";
      eq_str "decision" parsed.decision "allow");
  test "record_json_shape_matches_serde" (fun () ->
      let r = { (record "read" "deny") with reason = Some "x"; purpose = None } in
      eq_str "field order, skipped None"
        (Decisions.to_line r)
        {|{"ts":"2026-07-03T00:00:00.000Z","subject":"agent:analyst","action":"read","resource":"reports/q1","decision":"deny","reason":"x"}|};
      check "missing field fails" (Result.is_error (Decisions.of_line {|{"ts":"t"}|}));
      check "null purpose is none" ((get_ok "null" (Decisions.of_line {|{"ts":"t","subject":"s","action":"a","resource":"r","decision":"allow","purpose":null,"extra":1}|})).purpose = None))
