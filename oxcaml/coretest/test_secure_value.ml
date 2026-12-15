(* crates/typesec-core/src/secure_value/tests.rs. *)

open Typesec
open Test_harness
module SV = Secure_value

let cap perm ?(options = Capability.default_options) resource =
  get_ok "mint" (Capability.mint_for_id perm allow_all options ~subject:"agent:test" ~resource)

let expired perm resource = cap perm ~options:{ Capability.default_options with ttl = 0. } resource
let customer1 = Resource.generic ~id:"customer/1" ~kind:"customer"
let is_mismatch = function Error (SV.Wrong_resource _) -> true | _ -> false
let is_unusable = function Error (SV.Capability_unusable _) -> true | _ -> false

let run () =
  test "map_preserves_label_and_resource" (fun () ->
      let v = SV.protect SV.sensitive "alice@example.com" customer1 in
      let len = SV.map String.length v in
      eq_str "label" (SV.label_name (SV.label len)) "sensitive";
      eq_str "resource" (SV.resource_id len) "customer/1");
  test "zip_uses_more_restrictive_label" (fun () ->
      let public = SV.protect SV.public 7 customer1 in
      let secret = SV.protect SV.secret "token" customer1 in
      let combined : (SV.secret, int * string, Resource.generic) SV.t = get_ok "zip" (SV.zip SV.Public_secret public secret) in
      eq_str "label" (SV.label_name (SV.label combined)) "secret";
      eq_str "resource" (SV.resource_id combined) "customer/1");
  test "zip_rejects_different_resource_ids" (fun () ->
      let public = SV.protect SV.public 7 customer1 in
      let secret = SV.protect SV.secret "token" (Resource.generic ~id:"customer/2" ~kind:"customer") in
      match SV.zip SV.Public_secret public secret with
      | Error (SV.Resource_id_mismatch { left_resource = "customer/1"; right_resource = "customer/2" } as e) ->
          eq_str "message" (SV.zip_error_to_string e) "cannot combine protected values from resources 'customer/1' and 'customer/2'"
      | _ -> fail "expected Resource_id_mismatch");
  test "join_table_is_the_least_upper_bound" (fun () ->
      let name w = SV.label_name (SV.joined w) in
      eq_str "pp" (name SV.Public_public) "public";
      eq_str "is" (name SV.Internal_sensitive) "sensitive";
      eq_str "si" (name SV.Sensitive_internal) "sensitive";
      eq_str "ss" (name SV.Secret_public) "secret";
      eq_str "ii" (name SV.Internal_public) "internal");
  test "public_values_can_be_unwrapped_without_capability" (fun () ->
      eq_str "public" (SV.into_public (SV.protect SV.public "ok" (Resource.generic ~id:"report/1" ~kind:"report"))) "ok");
  test "sensitive_values_require_capability_to_reveal" (fun () ->
      let c : (Perm.read_sensitive, Resource.generic) Capability.t = cap Perm.read_sensitive "customer/1" in
      check "reveal" (SV.reveal SV.read_sensitive_sensitive c (SV.protect SV.sensitive "ssn" customer1) = Ok "ssn"));
  test "secret_values_reveal_only_with_read_secret" (fun () ->
      let vault = Resource.generic ~id:"vault/1" ~kind:"vault" in
      let c : (Perm.read_secret, Resource.generic) Capability.t = cap Perm.read_secret "vault/1" in
      check "secret" (SV.reveal SV.read_secret_secret c (SV.protect SV.secret "api-key" vault) = Ok "api-key");
      check "lower label" (SV.reveal SV.read_secret_sensitive c (SV.protect SV.sensitive "pii" vault) = Ok "pii"));
  test "declassify_secret_needs_both_capabilities_on_the_resource" (fun () ->
      let secret = SV.protect SV.secret 7 (Resource.generic ~id:"vault/1" ~kind:"vault") in
      let d : (Perm.declassify, Resource.generic) Capability.t = cap Perm.declassify "vault/1" in
      let r : (Perm.read_secret, Resource.generic) Capability.t = cap Perm.read_secret "vault/1" in
      let other : (Perm.read_secret, Resource.generic) Capability.t = cap Perm.read_secret "vault/2" in
      check "other read cap" (is_mismatch (SV.declassify_secret d other secret));
      eq_int "public" (SV.into_public (get_ok "declassify" (SV.declassify_secret d r secret))) 7);
  test "reveals_table_matches_the_lattice" (fun () ->
      let labels = [ SV.(label_name public, read_authority public); SV.(label_name internal, read_authority internal);
                     SV.(label_name sensitive, read_authority sensitive); SV.(label_name secret, read_authority secret) ] in
      let expected =
        List.concat_map
          (fun (label, authority) ->
            List.filter_map
              (fun p -> if p = authority || List.mem (p, authority) Lattice.implication_pairs then Some (label, p) else None)
              Perm.names)
          labels
      in
      let sort = List.sort_uniq compare in
      check "table = lattice" (sort SV.reveals_table = sort expected);
      eq_int "no duplicates" (List.length SV.reveals_table) (List.length (sort SV.reveals_table));
      eq_int "only read_secret reveals secrets" (List.length (List.filter (fun (l, _) -> l = "secret") SV.reveals_table)) 1);
  test "internal_values_reveal_with_internal_capability" (fun () ->
      let c : (Perm.read_internal, Resource.generic) Capability.t = cap Perm.read_internal "memo/1" in
      let v = SV.protect SV.internal "draft roadmap" (Resource.generic ~id:"memo/1" ~kind:"memo") in
      check "reveal_internal" (SV.reveal_internal c v = Ok "draft roadmap"));
  test "declassify_makes_public_value" (fun () ->
      let c : (Perm.declassify, Resource.generic) Capability.t = cap Perm.declassify "metric/1" in
      let v = SV.protect SV.sensitive 42 (Resource.generic ~id:"metric/1" ~kind:"metric") in
      eq_int "public" (SV.into_public (get_ok "declassify" (SV.declassify SV.sensitive_declassifiable c v))) 42);
  test "reveal_rejects_capability_for_other_resource_instance" (fun () ->
      let c : (Perm.read_sensitive, Resource.generic) Capability.t = cap Perm.read_sensitive "customer/2" in
      let r = SV.reveal SV.read_sensitive_sensitive c (SV.protect SV.sensitive "ssn" customer1) in
      check "mismatch" (is_mismatch r);
      match r with
      | Error e -> eq_str "message" (SV.error_to_string e) "capability for resource 'customer/2' does not cover protected value from 'customer/1'"
      | Ok _ -> ());
  test "reveal_internal_rejects_capability_for_other_resource_instance" (fun () ->
      let c : (Perm.read_internal, Resource.generic) Capability.t = cap Perm.read_internal "memo/2" in
      check "mismatch" (is_mismatch (SV.reveal_internal c (SV.protect SV.internal "x" (Resource.generic ~id:"memo/1" ~kind:"memo")))));
  test "declassify_rejects_capability_for_other_resource_instance" (fun () ->
      let c : (Perm.declassify, Resource.generic) Capability.t = cap Perm.declassify "metric/other" in
      let v = SV.protect SV.sensitive 42 (Resource.generic ~id:"metric/1" ~kind:"metric") in
      check "mismatch" (is_mismatch (SV.declassify SV.sensitive_declassifiable c v)));
  test "debug_redacts_protected_value" (fun () ->
      let rendered = SV.to_string (SV.protect SV.secret "ssn-123-45-6789" customer1) in
      check "no content" (not (contains ~sub:"ssn-123-45-6789" rendered));
      check "redacted" (contains ~sub:"<redacted>" rendered));
  test "reveal_rejects_expired_capability" (fun () ->
      let c : (Perm.read_sensitive, Resource.generic) Capability.t = expired Perm.read_sensitive "customer/1" in
      check "unusable" (is_unusable (SV.reveal SV.read_sensitive_sensitive c (SV.protect SV.sensitive "ssn" customer1))));
  test "reveal_internal_rejects_expired_capability" (fun () ->
      let c : (Perm.read_internal, Resource.generic) Capability.t = expired Perm.read_internal "memo/1" in
      check "unusable" (is_unusable (SV.reveal_internal c (SV.protect SV.internal "x" (Resource.generic ~id:"memo/1" ~kind:"memo")))));
  test "declassify_checks_the_lease_before_the_resource" (fun () ->
      let c : (Perm.declassify, Resource.generic) Capability.t = expired Perm.declassify "other" in
      check "unusable first" (is_unusable (SV.declassify SV.sensitive_declassifiable c (SV.protect SV.sensitive 1 customer1))))
