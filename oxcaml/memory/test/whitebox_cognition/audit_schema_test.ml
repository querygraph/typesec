(* `cognition/tests/audit_schema.rs`. *)

open Check
open Fixture
module C = Cognition_types

let committed_audit_carries_versioned_grant_snapshot_and_phase_evidence () =
  let f = create () in
  let authority_revalidated_at = Time.ymd_hms 2026 8 5 12 0 0 in
  let prepared_at = Time.add_seconds authority_revalidated_at 1 in
  let clock = ref [ authority_revalidated_at; prepared_at ] in
  let next () = match !clock with t :: rest -> clock := rest; t | [] -> fail "expected cognition phase timestamp" in
  let outcome =
    applied "valid cognition commit" (Apply.apply_cognition_with_clock f.vault f.space f.write (proposal f) f.context next)
  in
  check "clock exhausted" (!clock = []);
  eq_int "schema" ~expected:C.audit_schema_version outcome.o_audit.schema_version;
  check "effect" (outcome.o_effect = C.Mutated);
  check "audit effect" (outcome.o_audit.effect_ = C.Mutated);
  eq_str "grant" ~expected:f.binding.governed_scan_digest outcome.o_audit.governed_scan_digest;
  eq_str "snapshot" ~expected:f.binding.snapshot_digest outcome.o_audit.snapshot_digest;
  check "distinct" (outcome.o_audit.governed_scan_digest <> outcome.o_audit.snapshot_digest);
  check "revalidated at" (outcome.o_audit.authority_revalidated_at = authority_revalidated_at);
  check "prepared at" (outcome.o_audit.prepared_at = prepared_at);
  check "committed at" (outcome.committed_at = prepared_at)

let with_audit (o : C.outcome) f = { o with o_audit = f o.o_audit }

let recovered_audit_rejects_schema_snapshot_and_phase_tampering () =
  let mutations =
    [ (fun o -> with_audit o (fun a -> { a with schema_version = C.audit_schema_version - 1 }));
      (fun o -> with_audit o (fun a -> { a with schema_version = a.schema_version + 1 }));
      (fun o -> with_audit o (fun a -> { a with snapshot_digest = digest "wrong snapshot" }));
      (fun o -> with_audit o (fun a -> { a with snapshot_digest = a.governed_scan_digest }));
      (fun o -> with_audit o (fun a -> { a with authority_revalidated_at = Time.add_nanos a.prepared_at 1 })) ]
  in
  List.iteri
    (fun i mutate ->
      let f = create () in
      let p = proposal f in
      ignore (applied "initial commit" (apply f p));
      f.store.preflight_outcome_mutation <- Some mutate;
      expect_invalid_outcome (Printf.sprintf "mutation %d" i) (apply f p))
    mutations

let newly_applied_outcome_must_return_the_exact_expanded_audit () =
  let mutations =
    [ (fun o -> with_audit o (fun a -> { a with schema_version = C.audit_schema_version - 1 }));
      (fun o -> with_audit o (fun a -> { a with schema_version = a.schema_version + 1 }));
      (fun o -> with_audit o (fun a -> { a with snapshot_digest = digest "wrong snapshot" }));
      (fun o -> with_audit o (fun a -> { a with authority_revalidated_at = Time.add_nanos a.prepared_at 1 })) ]
  in
  List.iteri
    (fun i mutate ->
      let f = create () in
      f.store.commit_outcome_mutation <- Some mutate;
      expect_invalid_outcome (Printf.sprintf "mutation %d" i) (apply f (proposal f)))
    mutations

let missing_audit_schema_fails_strict_wire_decoding () =
  let f = create () in
  let outcome = applied "valid cognition commit" (apply f (proposal f)) in
  let encoded = update_path [ K "audit" ] (remove_key "schemaVersion") (C.outcome_to_json outcome) in
  check "rejected" (Result.is_error (Serde.run C.outcome_of_json encoded))

let later_revalidation_recovers_the_original_historical_audit () =
  let f = create () in
  let p = proposal f in
  let first = applied "initial commit" (apply f p) in
  set f.authority { (authority_for f.binding) with policy_decision_id = "policy-decision-8" };
  let recovered = applied "idempotent retry with fresh authority evidence" (apply f p) in
  check "already applied" (recovered.status = C.Already_applied);
  check "historical audit" (recovered.o_audit = first.o_audit);
  eq_int "authority calls" ~expected:2 (calls f.authority)

let tests =
  [ ("committed_audit_carries_versioned_grant_snapshot_and_phase_evidence", committed_audit_carries_versioned_grant_snapshot_and_phase_evidence);
    ("recovered_audit_rejects_schema_snapshot_and_phase_tampering", recovered_audit_rejects_schema_snapshot_and_phase_tampering);
    ("newly_applied_outcome_must_return_the_exact_expanded_audit", newly_applied_outcome_must_return_the_exact_expanded_audit);
    ("missing_audit_schema_fails_strict_wire_decoding", missing_audit_schema_fails_strict_wire_decoding);
    ("later_revalidation_recovers_the_original_historical_audit", later_revalidation_recovers_the_original_historical_audit) ]
