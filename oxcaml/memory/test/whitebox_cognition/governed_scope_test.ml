(* `cognition/tests/governed_scope.rs`. *)

open Check
open Fixture
module C = Cognition_types

let scope fill = Result.get_ok (Scope.of_digest ("sha256:" ^ String.make 64 fill))

let successful_governed_application_preserves_scope_everywhere () =
  let expected = scope 'a' in
  let f = create ~scope:expected () in
  let outcome = applied "apply" (apply f (proposal f)) in
  check "audit scope" (outcome.o_audit.governed_source_scope = Some expected);
  let derived =
    some "derived record"
      (Hashtbl.fold
         (fun _ (r : Record.stored) acc -> match r.provenance with Record.Cognition _ -> Some r | _ -> acc)
         f.store.records None)
  in
  check "derived scope" (Record.governed_source_scope derived = Some expected)

let authority_cannot_substitute_a_source_scope () =
  let f = create ~scope:(scope 'a') () in
  set f.authority { (authority_for f.binding) with a_governed_source_scope = Some (scope 'b') };
  expect_cognition "scope" (Error.Binding_mismatch "governed source scope") (apply f (proposal f))

let authoritative_reload_rejects_missing_or_wrong_scope () =
  let f = create ~scope:(scope 'a') () in
  Hashtbl.replace f.store.records f.source (with_scope_via_json (Some (scope 'b')) (record f.store f.source));
  expect_cognition "reload" Error.Source_scope_mismatch (apply f (proposal f))

let schema_v1_cannot_downgrade_a_bound_proposal () =
  List.iter
    (fun f ->
      let p = proposal f in
      eq_int "schema" ~expected:Proposal.schema_version p.schema_version;
      let p = { p with schema_version = Proposal.min_schema_version } in
      expect_apply_err "downgrade" (Error.Invalid_binding "bound proposals require schemaVersion 4") (canonical_digest p))
    [ create (); create ~scope:(scope 'a') () ]

let prior_governed_schemas_are_rejected_instead_of_reinterpreted () =
  let f = create ~scope:(scope 'a') () in
  List.iter
    (fun schema ->
      let p = { (proposal f) with schema_version = schema } in
      expect_apply_err "schema" (Error.Unsupported_schema schema) (canonical_digest p))
    [ 2; 3 ]

let local_and_governed_bound_proposals_share_one_current_schema () =
  let f = create () in
  eq_int "local" ~expected:Proposal.schema_version (proposal f).schema_version;
  eq_int "governed" ~expected:Proposal.schema_version (proposal (create ~scope:(scope 'a') ())).schema_version

let unbound_proposals_keep_v1_and_cannot_claim_v4_without_a_binding () =
  let p =
    Proposal.create ~job_id:"job-unbound" ~input_snapshot:(digest "snapshot") ~source_digest:(digest "source manifest")
      ~algorithm:"marciana.test" ~algorithm_version:"1" ~source_ids:[ "mem-source" ] ~joined_label:Label.Internal
  in
  eq_int "v1" ~expected:Proposal.min_schema_version p.schema_version;
  let p = { p with schema_version = Proposal.schema_version } in
  expect_apply_err "v4" (Error.Invalid_binding "schemaVersion 4 requires a binding") (canonical_digest p)

let scope_is_bound_into_binding_proposal_and_source_digests () =
  let local = create () in
  let governed = create ~scope:(scope 'a') () in
  let local_binding = { governed.binding with governed_source_scope = None } in
  let bd b = ok ~to_string:Error.apply_to_string "binding digest" (Apply.binding_canonical_digest b) in
  check "binding digests" (bd governed.binding <> bd local_binding);
  let gp = proposal governed in
  let local_proposal = { gp with binding = Some local_binding } in
  check "proposal digests" (digest_ok "governed" (proposal governed) <> digest_ok "local" local_proposal);
  let governed_record = some "record" (ok "store" (governed.cs.base.get governed.source)) in
  let local_record = with_scope_via_json None governed_record in
  check "record digests"
    ((Apply.source_precondition_for_record local_record).record_digest
    <> (Apply.source_precondition_for_record governed_record).record_digest);
  check "local source" (Option.is_some (ok "store" (local.cs.base.get local.source)))

let prepared_precondition_closes_scope_replacement_race () =
  let f = create ~scope:(scope 'a') () in
  f.store.replace_scope_before_precondition <- Some (scope 'b');
  expect_commit "stale" is_stale (apply f (proposal f));
  eq_int "applications" ~expected:0 (List.length f.store.applications)

let tests =
  [ ("successful_governed_application_preserves_scope_everywhere", successful_governed_application_preserves_scope_everywhere);
    ("authority_cannot_substitute_a_source_scope", authority_cannot_substitute_a_source_scope);
    ("authoritative_reload_rejects_missing_or_wrong_scope", authoritative_reload_rejects_missing_or_wrong_scope);
    ("schema_v1_cannot_downgrade_a_bound_proposal", schema_v1_cannot_downgrade_a_bound_proposal);
    ("prior_governed_schemas_are_rejected_instead_of_reinterpreted", prior_governed_schemas_are_rejected_instead_of_reinterpreted);
    ("local_and_governed_bound_proposals_share_one_current_schema", local_and_governed_bound_proposals_share_one_current_schema);
    ("unbound_proposals_keep_v1_and_cannot_claim_v4_without_a_binding", unbound_proposals_keep_v1_and_cannot_claim_v4_without_a_binding);
    ("scope_is_bound_into_binding_proposal_and_source_digests", scope_is_bound_into_binding_proposal_and_source_digests);
    ("prepared_precondition_closes_scope_replacement_race", prepared_precondition_closes_scope_replacement_race) ]
