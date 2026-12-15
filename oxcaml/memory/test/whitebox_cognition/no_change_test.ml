(* `cognition/tests/no_change.rs`. *)

open Typesec
open Check
open Fixture
module C = Cognition_types

let record_json st id = Json.to_string (Record.stored_to_json (record st id))

let no_change_commits_full_evidence_without_memory_or_outbox_mutations () =
  let f = create () in
  let p = no_change_proposal f in
  let before_source = record_json f.store f.source in
  let before_gets = f.store.get_calls in
  let outcome = applied "no-change cognition decision" (apply f p) in
  check "status" (outcome.status = C.Applied);
  check "effect" (outcome.o_effect = C.No_change);
  check "audit effect" (outcome.o_audit.effect_ = C.No_change);
  check "affected empty" (outcome.o_affected_ids = []);
  eq_str "versions" ~expected:outcome.prior_version outcome.resulting_version;
  eq_int "authority was freshly resolved" ~expected:1 (calls f.authority);
  let st = f.store in
  eq_int "sources were reloaded" ~expected:(before_gets + 1) st.get_calls;
  eq_int "records" ~expected:1 (record_count st);
  eq_str "source unchanged" ~expected:before_source (record_json st f.source);
  check "outbox" (st.outbox = []);
  check "audits" (st.audits = [ outcome.o_audit ]);
  eq_int "applications" ~expected:1 (List.length st.applications);
  check "prepared shape" (st.last_prepared_shape = Some (C.No_change, 1, 0, 0))

let no_change_recovery_is_stable_and_does_not_reapply () =
  let f = create () in
  let p = no_change_proposal f in
  let first = applied "initial no-change decision" (apply f p) in
  let gets_after_commit = f.store.get_calls in
  let recovered = applied "recover no-change decision" (apply f p) in
  check "status" (recovered.status = C.Already_applied);
  check "effect" (recovered.o_effect = C.No_change);
  eq_str "hash" ~expected:first.backend_commit_hash recovered.backend_commit_hash;
  check "audit" (recovered.o_audit = first.o_audit);
  let st = f.store in
  eq_int "gets" ~expected:gets_after_commit st.get_calls;
  eq_int "applications" ~expected:1 (List.length st.applications);
  eq_int "audits" ~expected:1 (List.length st.audits);
  check "outbox" (st.outbox = [])

let proposal_effect_and_operations_must_agree () =
  let f = create () in
  let no_change_with_mutations = { (proposal f) with effect_ = C.No_change } in
  expect_cognition "no-change" (Error.Invalid_plan "no-change proposal contains mutations") (apply f no_change_with_mutations);
  let mutation_without_operations = { (no_change_proposal f) with effect_ = C.Mutated } in
  expect_cognition "mutated" (Error.Invalid_plan "mutated proposal has no mutations") (apply f mutation_without_operations);
  eq_int "authority" ~expected:0 (calls f.authority);
  check "applications" (f.store.applications = [])

let no_change_still_fails_when_bound_sources_change () =
  let f = create () in
  let p = no_change_proposal f in
  let changed = record f.store f.source in
  ignore (ok "put" (f.cs.base.put { changed with label = Label.Secret }));
  expect_cognition "manifest" Error.Source_manifest_mismatch (apply f p);
  eq_int "authority" ~expected:1 (calls f.authority);
  check "applications" (f.store.applications = [])

let no_change_effect_is_part_of_deterministic_proposal_identity () =
  let f = create () in
  let unbound () =
    Proposal.create ~job_id:"job-unbound" ~input_snapshot:f.binding.snapshot_digest
      ~source_digest:f.binding.source_manifest_digest ~algorithm:"marciana.summarize.sail" ~algorithm_version:"1"
      ~source_ids:[ f.source ] ~joined_label:Label.Sensitive
  in
  let no_change = unbound () |> Proposal.with_effect C.No_change in
  let retry = { no_change with created_at = Time.add_minutes no_change.created_at 1 } in
  check "effect changes identity" (digest_ok "mutated" (unbound ()) <> digest_ok "no change" no_change);
  eq_str "retry" ~expected:(digest_ok "no change" no_change) (digest_ok "retry" retry)

let recovered_effect_tampering_fails_closed () =
  let mutations : (C.outcome -> C.outcome) list =
    [ (fun o -> { o with o_effect = C.Mutated });
      (fun o -> { o with o_audit = { o.o_audit with effect_ = C.Mutated } });
      (fun o -> { o with o_effect = C.Mutated; o_audit = { o.o_audit with effect_ = C.Mutated } }) ]
  in
  List.iteri
    (fun i mutate ->
      let f = create () in
      let p = no_change_proposal f in
      ignore (applied "initial" (apply f p));
      f.store.preflight_outcome_mutation <- Some mutate;
      expect_invalid_outcome (Printf.sprintf "mutation %d" i) (apply f p))
    mutations

let current_outcome_and_audit_wires_require_effect () =
  let f = create () in
  let outcome = applied "apply" (apply f (no_change_proposal f)) in
  let encoded = C.outcome_to_json outcome in
  List.iter
    (fun (path, missing_effect) ->
      check
        (Printf.sprintf "accepted current %s wire without effect" path)
        (Result.is_error (Serde.run C.outcome_of_json missing_effect)))
    [ ("outcome", remove_key "effect" encoded); ("audit", update_path [ K "audit" ] (remove_key "effect") encoded) ]

let outcome_wire_requires_its_own_effect () =
  let f = create () in
  let outcome = applied "apply" (apply f (no_change_proposal f)) in
  let encoded = remove_key "effect" (C.outcome_to_json outcome) in
  check "rejected" (Result.is_error (Serde.run C.outcome_of_json encoded))

let tests =
  [ ("no_change_commits_full_evidence_without_memory_or_outbox_mutations", no_change_commits_full_evidence_without_memory_or_outbox_mutations);
    ("no_change_recovery_is_stable_and_does_not_reapply", no_change_recovery_is_stable_and_does_not_reapply);
    ("proposal_effect_and_operations_must_agree", proposal_effect_and_operations_must_agree);
    ("no_change_still_fails_when_bound_sources_change", no_change_still_fails_when_bound_sources_change);
    ("no_change_effect_is_part_of_deterministic_proposal_identity", no_change_effect_is_part_of_deterministic_proposal_identity);
    ("recovered_effect_tampering_fails_closed", recovered_effect_tampering_fails_closed);
    ("current_outcome_and_audit_wires_require_effect", current_outcome_and_audit_wires_require_effect);
    ("outcome_wire_requires_its_own_effect", outcome_wire_requires_its_own_effect) ]
