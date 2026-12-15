(* `cognition/tests/application.rs`. *)

open Typesec
open Check
open Fixture
module C = Cognition_types
module VT = Vault_types

let valid_application_commits_joined_lineage_and_id_only_evidence () =
  let f = create () in
  let outcome = applied "apply cognition" (apply f (proposal f)) in
  check "status" (outcome.status = C.Applied);
  let st = f.store in
  eq_int "applications" ~expected:1 (List.length st.applications);
  eq_int "audits" ~expected:1 (List.length st.audits);
  eq_int "outbox" ~expected:2 (List.length st.outbox);
  let created = some "created id" (List.find_opt (fun id -> id <> f.source) outcome.o_affected_ids) in
  let r = some "derived record" (Hashtbl.find_opt st.records created) in
  check "worker cannot lower join" (r.label = Label.Sensitive);
  check "purposes" (r.purposes = [ "research" ]);
  (match r.provenance with
   | Record.Cognition { job_id; source_ids; _ } -> check "lineage" (job_id = "job-42" && source_ids = [ f.source ])
   | _ -> fail "provenance is not cognition");
  check "source invalidated" ((record st f.source).invalid_at <> None);
  check "outbox mutations"
    (List.for_all (function Index.Upsert _ | Index.Remove _ -> true) st.outbox);
  let audit_json = Json.to_string (Serde.list_enc C.audit_to_json st.audits) in
  check "no source text" (not (contains ~haystack:audit_json ~needle:"private source text"));
  check "no derived text" (not (contains ~haystack:audit_json ~needle:"derived summary"))

let retry_recovers_one_commit_and_conflicting_payload_is_rejected () =
  let f = create () in
  let p = proposal f in
  let first = applied "first apply" (apply f p) in
  let retry = applied "idempotent retry" (apply f p) in
  check "already applied" (retry.status = C.Already_applied);
  eq_str "hash" ~expected:first.backend_commit_hash retry.backend_commit_hash;
  check "affected" (retry.o_affected_ids = first.o_affected_ids);
  eq_int "audits" ~expected:1 (List.length f.store.audits);
  let conflicting = { p with evidence = p.evidence @ [ "different proposal bytes" ] } in
  expect_commit "conflict" (fun e -> e = Error.Idempotency_conflict) (apply f conflicting);
  eq_int "audits after conflict" ~expected:1 (List.length f.store.audits)

let policy_verifier_binding_and_plan_checks_fail_closed () =
  let f = create () in
  let p = proposal f in
  let no_policy = Vault.create_transactional f.cs |> Vault.with_cognition_authority (verifier f.authority) in
  expect_cognition "no policy" Error.Policy_unavailable (Apply.apply_cognition no_policy f.space f.write p f.context);
  let no_verifier = Vault.create_transactional f.cs |> Vault.with_policy f.policy in
  expect_cognition "no verifier" Error.Authority_verifier_unavailable
    (Apply.apply_cognition no_verifier f.space f.write p f.context);
  set f.authority { (authority_for f.binding) with a_snapshot_digest = digest "new snapshot" };
  expect_cognition "snapshot" (Error.Binding_mismatch "snapshot digest") (apply f p);
  set f.authority (authority_for f.binding);
  let outside = { (proposal f) with plan = VT.then_ (VT.Invalidate { ids = [ "other-source" ] }) VT.empty_plan } in
  (match apply f outside with
   | Error (Error.Cognition (Error.Invalid_plan _)) -> ()
   | r -> fail "outside plan: %s" (error_text r));
  check "no applications" (f.store.applications = []);
  check "no outbox" (f.store.outbox = [])

let source_change_and_transaction_race_leave_no_partial_cognition_state () =
  let f = create () in
  let p = proposal f in
  let changed = some "source" (ok "store" (f.cs.base.get f.source)) in
  ignore (ok "replace source revision" (f.cs.base.put { changed with label = Label.Secret }));
  expect_cognition "manifest" Error.Source_manifest_mismatch (apply f p);
  check "no applications" (f.store.applications = []);
  let fresh = create () in
  fresh.store.fail_precondition_once <- true;
  expect_commit "stale" is_stale (apply fresh (proposal fresh));
  let st = fresh.store in
  check "no applications" (st.applications = []);
  check "no outbox" (st.outbox = []);
  check "no audits" (st.audits = []);
  check "source untouched" ((record st fresh.source).invalid_at = None)

let proposal_and_plan_round_trip_for_durable_job_storage () =
  let f = create () in
  let p = proposal f in
  let encoded = Json.to_string (Proposal.to_json p) in
  let decoded = ok ~to_string:Fun.id "deserialize proposal" (Serde.of_string Proposal.of_json encoded) in
  eq_str "job" ~expected:p.job_id decoded.job_id;
  check "binding" (decoded.binding = p.binding);
  eq_int "steps" ~expected:1 (List.length decoded.plan.steps)

let proposal_digest_is_stable_across_worker_retry_time () =
  let f = create () in
  let first = proposal f in
  let retry = { first with created_at = Time.add_minutes first.created_at 5 } in
  eq_str "stable" ~expected:(digest_ok "first" first) (digest_ok "retry" retry);
  let retry = { retry with algorithm_version = retry.algorithm_version ^ "-changed" } in
  check "changed" (digest_ok "first" first <> digest_ok "retry" retry)

let tests =
  [ ("valid_application_commits_joined_lineage_and_id_only_evidence", valid_application_commits_joined_lineage_and_id_only_evidence);
    ("retry_recovers_one_commit_and_conflicting_payload_is_rejected", retry_recovers_one_commit_and_conflicting_payload_is_rejected);
    ("policy_verifier_binding_and_plan_checks_fail_closed", policy_verifier_binding_and_plan_checks_fail_closed);
    ("source_change_and_transaction_race_leave_no_partial_cognition_state", source_change_and_transaction_race_leave_no_partial_cognition_state);
    ("proposal_and_plan_round_trip_for_durable_job_storage", proposal_and_plan_round_trip_for_durable_job_storage);
    ("proposal_digest_is_stable_across_worker_retry_time", proposal_digest_is_stable_across_worker_retry_time) ]
