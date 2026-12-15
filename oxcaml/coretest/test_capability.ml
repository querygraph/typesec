(* crates/typesec-core/src/capability/tests.rs. Rust builds capabilities with
   the test-only `new_unchecked` / `new_with_issued_at`; the port has no such
   backdoor, so these tests mint through an allow-all engine and use short
   leases or short sleeps where Rust back-dates the issue time. *)

open Typesec
open Test_harness

let mint ?(options = Capability.default_options) perm =
  get_ok "mint" (Capability.mint_for_id perm allow_all options ~subject:"agent:test" ~resource:"test://resource")

let run () =
  test "capability_fields_are_correct" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint Perm.read in
      eq_str "subject" (Capability.subject cap) "agent:test";
      eq_str "resource" (Capability.resource_id cap) "test://resource";
      eq_str "permission" (Capability.permission_name cap) "read");
  test "attenuated_lease_only_shrinks" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint Perm.read in
      let short = Capability.attenuated cap ~max_remaining:30. in
      check "never later" (Capability.expires_at short <= Capability.expires_at cap);
      check "capped" (Capability.expires_at short <= Unix.gettimeofday () +. 31.);
      eq_str "subject kept" (Capability.subject short) (Capability.subject cap);
      eq_str "resource kept" (Capability.resource_id short) (Capability.resource_id cap);
      let same = Capability.attenuated short ~max_remaining:3600. in
      check "cannot extend" (Capability.expires_at same <= Capability.expires_at short +. 1.));
  test "read_and_write_caps_are_different_types" (fun () ->
      let read : (Perm.read, unit) Capability.t = mint Perm.read in
      let write : (Perm.write, unit) Capability.t = mint Perm.write in
      check "read shown" (contains ~sub:"read" (Capability.to_string read));
      check "write shown" (contains ~sub:"write" (Capability.to_string write)));
  test "capability_expires_after_default_ttl" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint ~options:{ Capability.default_options with ttl = 0. } Perm.read in
      check "expired" (Capability.is_expired cap);
      check "ensure_active Expired" (Capability.ensure_active cap = Error Capability.Expired));
  test "revocation_epoch_invalidates_minted_capability" (fun () ->
      let epoch = Capability.Epoch.create () in
      let cap : (Perm.read, unit) Capability.t =
        mint ~options:{ Capability.default_options with revocation = Some epoch } Perm.read
      in
      check "active before" (Capability.ensure_active cap = Ok ());
      Capability.Epoch.revoke_all epoch;
      check "revoked" (Capability.is_revoked cap);
      check "Revoked error"
        (match Capability.ensure_active cap with Error (Capability.Revoked { minted_epoch = 0; current_epoch = 1 }) -> true | _ -> false));
  test "capability_without_revocation_binding_is_never_revoked" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint Perm.read in
      check "not revoked" (not (Capability.is_revoked cap)));
  test "custom_ttl_bounds_the_lease" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint ~options:{ Capability.default_options with ttl = 0.01 } Perm.read in
      Unix.sleepf 0.02;
      check "expired" (Capability.is_expired cap));
  test "revocation_list_invalidates_one_capability" (fun () ->
      let list = Capability.Revocation_list.create () in
      let options = Capability.with_revocation_list list Capability.default_options in
      let first : (Perm.read, unit) Capability.t = mint ~options Perm.read in
      let second : (Perm.read, unit) Capability.t = mint ~options Perm.read in
      Capability.Revocation_list.revoke list (Capability.id first);
      check "first revoked" (Capability.is_revoked first);
      check "second not revoked" (not (Capability.is_revoked second));
      check "RevokedById"
        (match Capability.ensure_active first with
        | Error (Capability.Revoked_by_id id) -> Capability.id_equal id (Capability.id first)
        | _ -> false);
      check "second active" (Capability.ensure_active second = Ok ()));
  test "new_capability_is_active" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint Perm.read in
      check "not expired" (not (Capability.is_expired cap));
      check "active" (Capability.ensure_active cap = Ok ()));
  test "is_fresh_bounds_the_toctou_window" (fun () ->
      let cap : (Perm.read, unit) Capability.t = mint Perm.read in
      check "fresh within 60s" (Capability.is_fresh cap ~max_age:60.);
      Unix.sleepf 0.01;
      check "never within a zero window" (not (Capability.is_fresh cap ~max_age:0.));
      Unix.sleepf 0.1;
      check "stale against a tight window" (not (Capability.is_fresh cap ~max_age:0.05));
      check "fresh against a wide window" (Capability.is_fresh cap ~max_age:600.));
  test "capability_ids_are_distinct_and_displayed" (fun () ->
      let a : (Perm.read, unit) Capability.t = mint Perm.read in
      let b : (Perm.read, unit) Capability.t = mint Perm.read in
      check "distinct" (not (Capability.id_equal (Capability.id a) (Capability.id b)));
      check "cap- prefix" (String.starts_with ~prefix:"cap-" (Capability.id_to_string (Capability.id a)));
      eq_str "display" (Capability.to_string a) "Capability(agent:test read on test://resource)");
  test "weaken_keeps_the_whole_lease" (fun () ->
      let epoch = Capability.Epoch.create () in
      let cap : (Perm.write, unit) Capability.t =
        mint ~options:{ Capability.default_options with revocation = Some epoch } Perm.write
      in
      let read = Capability.weaken Perm.write_read Perm.read cap in
      check "same id" (Capability.id_equal (Capability.id read) (Capability.id cap));
      check "same expiry" (Capability.expires_at read = Capability.expires_at cap);
      Capability.Epoch.revoke_all epoch;
      check "derived is revoked too" (Result.is_error (Capability.ensure_active read)))
