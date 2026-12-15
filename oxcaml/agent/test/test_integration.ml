(* crates/typesec-agent/tests/{combinators,odrl_constraints,rbac_lattice,
   tool_macro,typestate_audit}.rs. *)

open Typesec
open Typesec_agent
open Test_harness
open Fixtures

let compose strategy engines =
  List.fold_left (fun b e -> Combinator.add_engine e b) (Combinator.builder ()) engines
  |> Combinator.with_strategy strategy |> Combinator.build

let rfc3339 t =
  let tm = Unix.gmtime t in
  Printf.sprintf "%04d-%02d-%02dT%02d:%02d:%02dZ" (tm.tm_year + 1900) (tm.tm_mon + 1) tm.tm_mday tm.tm_hour tm.tm_min tm.tm_sec

let day = 86400.

let combinators () =
  test "combinator_deny_overrides" (fun () ->
      let e = compose Combinator.Deny_overrides [ rbac rbac_allow_read; odrl odrl_prohibit_read ] in
      check "deny" (is_deny (check_engine e "agent:combinator" "read" "shared/data")));
  test "combinator_allow_if_any" (fun () ->
      let e = compose Combinator.Allow_if_any [ rbac rbac_no_rules; odrl odrl_permit_read ] in
      check "allow" (check_engine e "agent:odrl-only" "read" "private/data" = Policy.Allow));
  test "deny_overrides_preserves_odrl_request_context" (fun () ->
      let e = compose Combinator.Deny_overrides [ rbac rbac_allow_read; odrl odrl_prohibit_training_read ] in
      let ctx = Policy.(with_purpose "training" empty_context) in
      check "deny" (is_deny (Policy.check e ~subject:"agent:combinator" ~action:"read" ~resource:"shared/data" ctx)));
  test "priority_order_delegates_to_rbac_allow" (fun () ->
      let e = compose Combinator.Priority_order [ odrl odrl_permit_read; rbac rbac_allow_read ] in
      check "allow" (check_engine e "agent:combinator" "read" "shared/data" = Policy.Allow));
  test "allow_if_all_requires_both_engines_to_allow" (fun () ->
      let both = compose Combinator.Allow_if_all [ rbac rbac_allow_read; odrl odrl_allow_shared_read ] in
      check "allow" (check_engine both "agent:combinator" "read" "shared/data" = Policy.Allow);
      let one = compose Combinator.Allow_if_all [ rbac rbac_no_rules; odrl odrl_permit_read ] in
      check "deny" (is_deny (check_engine one "agent:odrl-only" "read" "private/data")))

let odrl_constraints () =
  test "odrl_time_constraint" (fun () ->
      let now = Unix.gettimeofday () in
      let t = get_ok "odrl" (Odrl.of_yaml (odrl_with_expiry (rfc3339 (now +. (365. *. day))))) in
      let at time = Odrl.check_with_context t ~subject:"agent:reader" ~action:"read" ~resource:"reports/q1"
          { Odrl.purpose = None; now = Some time; custom = [] } in
      check "before expiry" (at (now -. day) = Policy.Allow);
      check "after expiry" (at (now +. (730. *. day)) <> Policy.Allow));
  test "odrl_purpose_constraint" (fun () ->
      let t = get_ok "odrl" (Odrl.of_yaml odrl_purpose) in
      let with_purpose p = Odrl.check_with_context t ~subject:"agent:analyst" ~action:"read" ~resource:"reports/q1"
          { Odrl.purpose = Some p; now = None; custom = [] } in
      check "analytics" (with_purpose "analytics" = Policy.Allow);
      check "billing" (with_purpose "billing" <> Policy.Allow))

let report = Resource.generic ~id:"reports/q1" ~kind:"report"

let rbac_lattice () =
  test "rbac_allow_analyst_reads_report" (fun () ->
      let agent = authed ~subject:"agent:analyst" (rbac rbac_analyst) in
      let cap = get_ok "read allowed" (Secure_agent.request_capability agent Perm.read report) in
      eq_str "subject" (Capability.subject cap) "agent:analyst";
      eq_str "resource" (Capability.resource_id cap) "reports/q1");
  test "rbac_deny_analyst_writes_report" (fun () ->
      let agent = authed ~subject:"agent:analyst" (rbac rbac_analyst) in
      check "denied" (Result.is_error (Secure_agent.request_capability agent Perm.write report)));
  test "lattice_promotes_write_to_read" (fun () ->
      let agent = authed ~subject:"agent:writer" (Lattice.engine (rbac rbac_writer_only)) in
      let cap = get_ok "promoted" (Secure_agent.request_capability agent Perm.read (Resource.generic ~id:"data/file.csv" ~kind:"data")) in
      eq_str "subject" (Capability.subject cap) "agent:writer";
      eq_str "permission" (Capability.permission_name cap) "read");
  test "lattice_wraps_composed_engine_and_promotes_rbac_grant" (fun () ->
      let e = Lattice.engine (compose Combinator.Priority_order [ odrl odrl_permit_read; rbac rbac_writer_only ]) in
      check "allow" (check_engine e "agent:writer" "read" "data/file.csv" = Policy.Allow))

(* `#[typesec_tool]` has no OCaml counterpart (no proc macros); the bindings
   it generates are written out with the same builders. *)
let read_report_binding () =
  Tool_guard.binding ~tool:"read_report" ~action:"read" ~resource:"reports/unspecified"
  |> Interop.resource_from_arg "report" |> Interop.require_args [ "report" ]

let tool_bindings () =
  test "generated_bindings_carry_the_declaration" (fun () ->
      let b = read_report_binding () in
      eq_str "name" b.tool "read_report";
      eq_str "action" b.action "read";
      check "resource_arg" (b.resource_arg = Some "report");
      check "required" (b.required_args = [ "report" ]));
  test "generated_binding_guards_calls_end_to_end" (fun () ->
      let g = Tool_guard.create (rbac rbac_analyst) in
      Tool_guard.bind g (read_report_binding ());
      let call args = Tool_guard.check g ~subject:"agent:analyst" (Interop.request "read_report" (Test_interop.j args)) Policy.empty_context in
      check "allowed" (Tool_guard.is_allowed (call {|{"report": "reports/q1"}|}));
      check "missing required" (not (Tool_guard.is_allowed (call "{}"))))

let typestate_audit () =
  test "audit_log_captures_decisions" (fun () ->
      let records = ref [] in
      Audit.set_sink (fun e -> records := Audit.to_string e :: !records);
      let engine = rbac rbac_analyst in
      ignore (Capability.mint_capability Perm.read engine ~subject:"agent:analyst" report);
      ignore (Capability.mint_capability Perm.write engine ~subject:"agent:analyst" report);
      Audit.clear_sinks ();
      let has sub = List.exists (contains ~sub) !records in
      check "captured" (!records <> []);
      check "allow" (has "verdict=allow");
      check "deny" (has "verdict=deny");
      check "subject" (has "agent:analyst");
      check "action" (has "read"))

let run () =
  combinators ();
  odrl_constraints ();
  rbac_lattice ();
  tool_bindings ();
  typestate_audit ()
