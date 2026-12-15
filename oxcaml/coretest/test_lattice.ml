(* crates/typesec-core/src/lattice/tests.rs and permissions/tests.rs. The
   proptest properties are checked exhaustively over every table index
   instead of on random samples. *)

open Typesec
open Test_harness

let grant_only ~subject ~action ~resource =
  Policy.of_fun (fun ~subject:s ~action:a ~resource:r _ ->
      if s = subject && a = action && r = resource then Policy.Allow
      else Policy.Deny (Printf.sprintf "GrantOnly: no match for %s/%s/%s" s a r))

let mint perm subject resource =
  get_ok "mint" (Capability.mint_for_id perm allow_all Capability.default_options ~subject ~resource)

let run () =
  test "coerce_write_to_read" (fun () ->
      let write_cap : (Perm.write, Resource.generic) Capability.t = mint Perm.write "agent:test" "data/file" in
      let read_cap = Capability.weaken Perm.write_read Perm.read write_cap in
      eq_str "subject" (Capability.subject read_cap) "agent:test";
      eq_str "resource" (Capability.resource_id read_cap) "data/file";
      eq_str "permission" (Capability.permission_name read_cap) "read");
  test "coerce_write_sensitive_to_write" (fun () ->
      let ws : (Perm.write_sensitive, Resource.generic) Capability.t = mint Perm.write_sensitive "agent:admin" "sensitive/data" in
      let w = Capability.weaken Perm.write_sensitive_write Perm.write ws in
      eq_str "permission" (Capability.permission_name w) "write";
      eq_str "subject" (Capability.subject w) "agent:admin");
  test "coerce_write_sensitive_to_read" (fun () ->
      let ws : (Perm.write_sensitive, Resource.generic) Capability.t = mint Perm.write_sensitive "agent:admin" "sensitive/data" in
      let r = Capability.weaken Perm.write_sensitive_read Perm.read ws in
      eq_str "permission" (Capability.permission_name r) "read";
      eq_str "subject" (Capability.subject r) "agent:admin");
  test "coerce_read_sensitive_to_read_internal" (fun () ->
      let s : (Perm.read_sensitive, Resource.generic) Capability.t = mint Perm.read_sensitive "agent:analyst" "internal/memo" in
      let i = Capability.weaken Perm.read_sensitive_read_internal Perm.read_internal s in
      eq_str "permission" (Capability.permission_name i) "read_internal";
      eq_str "resource" (Capability.resource_id i) "internal/memo");
  test "lattice_promotes_write_to_read" (fun () ->
      let e = Lattice.engine (grant_only ~subject:"agent:test" ~action:"write" ~resource:"reports/q1") in
      check "promoted" (Policy.check e ~subject:"agent:test" ~action:"read" ~resource:"reports/q1" Policy.empty_context = Policy.Allow));
  test "lattice_does_not_promote_upward" (fun () ->
      let e = Lattice.engine (grant_only ~subject:"agent:test" ~action:"read" ~resource:"reports/q1") in
      match Policy.check e ~subject:"agent:test" ~action:"write" ~resource:"reports/q1" Policy.empty_context with
      | Policy.Deny r -> eq_str "original verdict kept" r "GrantOnly: no match for agent:test/write/reports/q1"
      | _ -> fail "expected deny");
  test "lattice_passes_through_allow" (fun () ->
      let e = Lattice.engine (grant_only ~subject:"agent:test" ~action:"read" ~resource:"data") in
      check "allow" (Policy.check e ~subject:"agent:test" ~action:"read" ~resource:"data" Policy.empty_context = Policy.Allow));
  let pairs = Lattice.implication_pairs in
  test "implication_table_matches_implied_by_lookup" (fun () ->
      List.iter (fun (hi, lo) -> check (hi ^ " in implied_by " ^ lo) (List.mem hi (Lattice.implied_by lo))) pairs);
  test "implication_table_has_no_cycles" (fun () ->
      List.iter
        (fun (hi, lo) ->
          check "no self edge" (hi <> lo);
          check ("no cycle " ^ hi ^ "/" ^ lo) (not (List.mem (lo, hi) pairs)))
        pairs);
  test "implication_table_contains_transitive_closure (all index pairs)" (fun () ->
      List.iter
        (fun (a, b) ->
          List.iter (fun (b', c) -> if b = b' then check (Printf.sprintf "%s => %s via %s" a c b) (List.mem (a, c) pairs)) pairs)
        pairs);
  test "implies_by_name_is_reflexive_and_follows_the_table" (fun () ->
      check "refl" (Perm.implies_by_name "execute" "execute");
      check "edge" (Perm.implies_by_name "read_secret" "read");
      check "no upward" (not (Perm.implies_by_name "read" "write"));
      check "secret above sensitive only" (not (Perm.implies_by_name "write_sensitive" "read_secret")));
  test "permission_names_are_correct" (fun () ->
      eq_str "names" (String.concat "," Perm.names)
        "read,write,delete,execute,delegate,read_internal,read_sensitive,read_secret,write_sensitive,declassify,ai:infer,ai:train,ai:exfiltrate";
      check "of_name round trip" (List.for_all (fun n -> match Perm.of_name n with Some (Perm.Pack p) -> Perm.name p = n | None -> false) Perm.names);
      check "unknown" (Perm.of_name "root" = None));
  test "perm_equal_is_type_equality" (fun () ->
      check "same" (Perm.equal Perm.read Perm.read <> None);
      check "different" (Perm.equal Perm.read Perm.write = None))
