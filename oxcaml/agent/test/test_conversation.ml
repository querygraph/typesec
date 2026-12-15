(* crates/typesec-agent/src/conversation/tests.rs. *)

open Typesec
open Typesec_agent
open Test_harness
module C = Conversation

let policy = {|
roles:
  - name: negotiator
    permissions: [delegate, read_report, summarize]
    resources: ["conversation/*"]
  - name: delegate_only
    permissions: [delegate]
    resources: ["conversation/*"]
assignments:
  - subject: "agent:planner"
    roles: [negotiator]
  - subject: "agent:broker"
    roles: [delegate_only]
|}

let run () =
  test "consent_flow_mints_a_real_capability" (fun () ->
      let engine = rbac policy in
      let c = C.(propose "agent:worker" |> with_purpose "quarterly report summarization" |> request_consent [ "read_report"; "summarize" ]) in
      eq_int "requested" (List.length (C.requested_scopes c)) 2;
      let consented = match C.grant_via c engine ~subject:"agent:planner" with Ok c -> c | Error (_, e) -> failwith (Capability.error_to_string e) in
      eq_str "peer" (C.peer consented) "agent:worker";
      check "covers summarize" (C.covers consented "summarize");
      check "not wipe_disk" (not (C.covers consented "wipe_disk"));
      let consent = C.consent consented in
      eq_str "subject" (Capability.subject consent) "agent:planner";
      eq_str "resource" (Capability.resource_id consent) "conversation/agent:worker";
      check "active" (Capability.ensure_active consent = Ok ()));
  test "denied_consent_returns_the_awaiting_conversation" (fun () ->
      let engine = rbac policy in
      let c = C.(propose "agent:worker" |> request_consent [ "read_report" ]) in
      match C.grant_via c engine ~subject:"agent:stranger" with
      | Ok _ -> fail "unknown subject granted"
      | Error (returned, err) ->
          check "scopes kept" (C.requested_scopes returned = [ "read_report" ]);
          check "message" (Capability.error_to_string err <> ""));
  test "every_requested_scope_must_be_allowed" (fun () ->
      let engine = rbac policy in
      match C.(propose "agent:worker" |> request_consent [ "summarize"; "wipe_disk" ]) |> fun c -> C.grant_via c engine ~subject:"agent:planner" with
      | Ok _ -> fail "wipe_disk granted"
      | Error (returned, err) -> (
          check "names wipe_disk" (contains ~sub:"wipe_disk" (Capability.error_to_string err));
          match C.grant_via returned engine ~subject:"agent:broker" with
          | Ok _ -> fail "delegate alone covered scopes"
          | Error (_, err) -> check "names summarize" (contains ~sub:"summarize" (Capability.error_to_string err))));
  test "declared_purpose_reaches_the_policy_engine" (fun () ->
      let seen = ref [] in
      let recorder = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ (ctx : Policy.context) -> seen := ctx.purpose :: !seen; Policy.Allow) in
      (match C.(propose "agent:worker" |> with_purpose "support" |> request_consent [ "summarize" ]) |> fun c -> C.grant_via c recorder ~subject:"agent:planner" with
      | Ok _ -> ()
      | Error _ -> fail "not allowed");
      check "checked" (!seen <> []);
      check "purpose everywhere" (List.for_all (fun p -> p = Some "support") !seen));
  test "refusal_message_shape" (fun () ->
      let engine = deny_all "nope" in
      match C.(propose "p" |> request_consent [ "summarize" ]) |> fun c -> C.grant_via c engine ~subject:"s" with
      | Error (_, e) -> eq_str "message" (Capability.error_to_string e) "access denied: consent scope 'summarize': nope"
      | Ok _ -> fail "granted");
  test "delegated_scope_is_refused" (fun () ->
      match C.(propose "p" |> request_consent [ "summarize" ]) |> fun c -> C.grant_via c delegate_all ~subject:"s" with
      | Error (_, e) -> eq_str "message" (Capability.error_to_string e) "access denied: consent scope 'summarize': no engine decided"
      | Ok _ -> fail "granted")
