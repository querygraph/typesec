(* crates/typesec-core/src/policy/tests.rs. The async tests run their sync
   counterparts: the port has no async policy surface (see policy.ml). *)

open Typesec
open Test_harness

let report = Resource.generic ~id:"reports/q1" ~kind:"report"
let mint_read ?(options = Capability.default_options) engine =
  (Capability.mint_capability_with Perm.read engine options ~subject:"agent:test" report
    : ((Perm.read, Resource.generic) Capability.t, _) result)

(* An engine whose sync path denies: Rust's AsyncAllowOnly. *)
let sync_denies = deny_all "sync path should not be used"

let run () =
  test "allow_all_mints_capability" (fun () ->
      let cap = get_ok "allow" (mint_read allow_all) in
      eq_str "subject" (Capability.subject cap) "agent:test");
  test "deny_all_returns_error" (fun () ->
      check "Denied" (match mint_read (deny_all "DenyAll engine") with Error (Capability.Denied _) -> true | _ -> false));
  test "async_mint_uses_async_policy_path (sync half)" (fun () ->
      check "sync path denies" (match mint_read sync_denies with Error (Capability.Denied _) -> true | _ -> false));
  test "audit_sink_receives_every_decision" (fun () ->
      let seen = ref [] in
      Audit.set_sink (fun e -> seen := e :: !seen);
      ignore (mint_read allow_all);
      ignore (mint_read (deny_all "no"));
      Audit.clear_sinks ();
      eq_int "two events" (List.length !seen) 2;
      check "allow then deny"
        (match List.rev_map (fun (e : Audit.event) -> e.result) !seen with
        | [ Policy.Allow; Policy.Deny "no" ] -> true
        | _ -> false));
  test "mint_with_revocation_epoch_supports_mid_lease_revocation" (fun () ->
      let epoch = Capability.Epoch.create () in
      let cap = get_ok "allow" (mint_read ~options:{ Capability.default_options with revocation = Some epoch } allow_all) in
      check "active" (Capability.ensure_active cap = Ok ());
      Capability.Epoch.revoke_all epoch;
      check "revoked" (Result.is_error (Capability.ensure_active cap)));
  test "mint_with_revocation_list_revokes_one_capability" (fun () ->
      let list = Capability.Revocation_list.create () in
      let options = Capability.with_revocation_list list Capability.default_options in
      let first = get_ok "allow" (mint_read ~options allow_all) in
      let second = get_ok "allow" (mint_read ~options allow_all) in
      Capability.Revocation_list.revoke list (Capability.id first);
      check "first RevokedById"
        (match Capability.ensure_active first with
        | Error (Capability.Revoked_by_id id) -> Capability.id_equal id (Capability.id first)
        | _ -> false);
      check "second active" (Capability.ensure_active second = Ok ()));
  test "mint_with_short_ttl_expires" (fun () ->
      let cap = get_ok "allow" (mint_read ~options:{ Capability.default_options with ttl = 0. } allow_all) in
      check "expired" (Capability.is_expired cap));
  test "audit_timestamp_is_typed_and_formats_as_rfc3339" (fun () ->
      let rendered = Audit.format_timestamp (Unix.gettimeofday ()) in
      check "ends with Z" (String.ends_with ~suffix:"Z" rendered);
      check "contains T" (String.contains rendered 'T');
      eq_str "epoch" (Audit.format_timestamp 0.) "1970-01-01T00:00:00.000Z";
      eq_str "millis truncate" (Audit.format_timestamp 1765700000.1239) "2025-12-14T08:13:20.123Z");
  test "engine_error_renders_message" (fun () ->
      eq_str "display" (Capability.error_to_string (Capability.Engine_error "join failed")) "policy engine error: join failed");
  test "mint_with_request_context_passes_context_to_engine" (fun () ->
      let purpose_engine =
        Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ (ctx : Policy.context) ->
            if ctx.purpose = Some "analytics" then Policy.Allow else Policy.Deny "wrong purpose")
      in
      let options = { Capability.default_options with context = Policy.(with_purpose "analytics" empty_context) } in
      let cap = get_ok "context allows" (mint_read ~options purpose_engine) in
      eq_str "resource" (Capability.resource_id cap) "reports/q1");
  test "composed_engine_falls_back (sync and async paths)" (fun () ->
      let engine = Policy.with_fallback delegate_all allow_all in
      check "allow" (Policy.check engine ~subject:"agent:x" ~action:"read" ~resource:"reports/q1" Policy.empty_context = Policy.Allow));
  test "fallback_keeps_primary_decisions" (fun () ->
      let engine = Policy.with_fallback (deny_all "primary") allow_all in
      check "deny is final"
        (Policy.check engine ~subject:"s" ~action:"read" ~resource:"r" Policy.empty_context = Policy.Deny "primary"));
  test "delegate_without_fallback_is_unhandled_delegation" (fun () ->
      check "UnhandledDelegation" (mint_read delegate_all = Error Capability.Unhandled_delegation));
  test "mint_capability_with_async_honors_short_ttl (sync)" (fun () ->
      let cap = get_ok "allow" (mint_read ~options:{ Capability.default_options with ttl = 0. } allow_all) in
      check "expired" (Capability.is_expired cap));
  test "mint_with_custom_context_reaches_engine" (fun () ->
      let tenant_engine =
        Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ ctx ->
            if Policy.custom "tenant" ctx = Some "acme" then Policy.Allow else Policy.Deny "wrong tenant")
      in
      let options = { Capability.default_options with context = Policy.(with_custom "tenant" "acme" empty_context) } in
      let cap = get_ok "custom context allows" (mint_read ~options tenant_engine) in
      eq_str "resource" (Capability.resource_id cap) "reports/q1");
  test "request_context_custom_key_replaces" (fun () ->
      let ctx = Policy.(empty_context |> with_custom "k" "1" |> with_custom "k" "2") in
      check "latest wins" (Policy.custom "k" ctx = Some "2");
      eq_int "one entry" (List.length ctx.custom) 1);
  test "delegation_reason_display_with_and_without_context" (fun () ->
      let plain = { Policy.engine = "rbac"; reason = "no matching role"; context = None } in
      eq_str "plain" (Policy.delegation_to_string plain) "rbac: no matching role";
      eq_str "with context"
        (Policy.delegation_to_string { plain with context = Some "tried 3 roles" })
        "rbac: no matching role (tried 3 roles)");
  test "error_display_texts" (fun () ->
      eq_str "denied" (Capability.error_to_string (Capability.Denied "x")) "access denied: x";
      eq_str "unhandled" (Capability.error_to_string Capability.Unhandled_delegation)
        "policy delegation without an upstream engine")
