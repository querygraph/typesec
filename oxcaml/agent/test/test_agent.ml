(* crates/typesec-agent/src/agent/tests.rs (async tests run synchronously). *)

open Typesec
open Typesec_agent
open Test_harness
open Fixtures

let q1 = Resource.generic ~id:"reports/q1" ~kind:"report"
let ok_action _ = Ok ()
let is_mismatch = function Error (Executor.Capability_mismatch _) -> true | _ -> false

let run () =
  test "full_flow_allow" (fun () ->
      let cap : (Perm.read, Resource.generic) Capability.t = get_ok "cap" (Secure_agent.request_capability (authed allow_all) Perm.read q1) in
      eq_str "subject" (Capability.subject cap) "agent:test");
  test "denied_request_returns_error" (fun () ->
      check "error" (Result.is_error (Secure_agent.request_capability (authed (deny_all "DenyAll")) Perm.read q1)));
  test "execute_requires_capability" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.read q1) in
      let executed = ref false in
      get_ok "execute" (Secure_agent.execute agent cap q1 (fun _ -> executed := true; Ok ()));
      check "ran" !executed);
  test "execute_rejects_capability_for_other_resource" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.read q1) in
      let r = Secure_agent.execute agent cap (Resource.generic ~id:"reports/q2" ~kind:"report") ok_action in
      check "mismatch" (is_mismatch r);
      match r with
      | Error e -> eq_str "message" (Executor.task_error_to_string e) "capability mismatch: capability covers resource 'reports/q1', not 'reports/q2'"
      | Ok () -> ());
  test "execute_rejects_expired_capability" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability_with agent Perm.read q1 { Capability.default_options with ttl = 0. }) in
      check "expired" (match Secure_agent.execute agent cap q1 ok_action with Error (Executor.Capability_expired _) -> true | _ -> false));
  test "builder_requires_engine_and_builds_with_one" (fun () ->
      check "no engine" (Secure_agent.build (Secure_agent.builder ()) = Error "no policy engine configured");
      let agent = get_ok "build" (Secure_agent.build (Secure_agent.builder () |> Secure_agent.with_engine allow_all)) in
      let agent = get_ok "auth" (Secure_agent.authenticate_unverified agent (Typestate.credentials ~subject:"agent:test" ~token:"tok")) in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.read q1) in
      eq_str "subject" (Capability.subject cap) "agent:test");
  test "builder_composed_engine_falls_back_to_secondary" (fun () ->
      let b = Secure_agent.(builder () |> with_composed_engine ~primary:delegate_all ~fallback:allow_all) in
      let agent = get_ok "auth" (Secure_agent.authenticate_unverified (get_ok "build" (Secure_agent.build b)) (Typestate.credentials ~subject:"agent:test" ~token:"tok")) in
      let cap = get_ok "fallback allows" (Secure_agent.request_capability agent Perm.read q1) in
      eq_str "subject" (Capability.subject cap) "agent:test");
  test "execute_rejects_capability_for_other_subject" (fun () ->
      let other = authed ~subject:"agent:other" allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability other Perm.read q1) in
      let r = Secure_agent.execute (authed allow_all) cap q1 ok_action in
      check "mismatch" (is_mismatch r);
      match r with
      | Error e ->
          eq_str "message" (Executor.task_error_to_string e)
            "capability mismatch: capability was minted for subject 'agent:other', not 'agent:test'"
      | Ok () -> ());
  test "action_failure_propagates" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.read q1) in
      match Secure_agent.execute agent cap q1 (fun _ -> Error (Executor.Action_failed "boom")) with
      | Error e -> eq_str "message" (Executor.task_error_to_string e) "task error: boom"
      | Ok () -> fail "action error swallowed")
