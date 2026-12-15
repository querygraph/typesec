(* `cognition/tests/hardening.rs`. *)

open Typesec
open Check
open Fixture
module C = Cognition_types

let authority_binds_job_algorithm_and_version_before_store_access () =
  let mutations : (Proposal.t -> Proposal.t) list =
    [ (fun p -> { p with job_id = "job-other" }); (fun p -> { p with algorithm = "other.algorithm" });
      (fun p -> { p with algorithm_version = "2" }) ]
  in
  List.iteri
    (fun i mutate ->
      let name = Printf.sprintf "mutation %d" i in
      let f = create () in
      let p = mutate (proposal f) in
      let before_gets = f.store.get_calls in
      (match apply f p with
       | Error (Error.Cognition (Error.Binding_mismatch _)) -> ()
       | r -> fail "%s: %s" name (error_text r));
      eq_int (name ^ " authority") ~expected:1 (calls f.authority);
      eq_int (name ^ " recovery") ~expected:0 f.store.recovery_calls;
      eq_int (name ^ " gets") ~expected:before_gets f.store.get_calls)
    mutations

let proposal_identity_rejects_control_characters_before_authority_or_store () =
  let mutations : (Proposal.t -> Proposal.t) list =
    [ (fun p -> { p with job_id = "job\nforged" }); (fun p -> { p with algorithm = "trusted\nforged" });
      (fun p -> { p with algorithm_version = "1\000forged" }) ]
  in
  List.iteri
    (fun i mutate ->
      let name = Printf.sprintf "mutation %d" i in
      let f = create () in
      let p = mutate (proposal f) in
      (match canonical_digest p with Error (Error.Invalid_plan _) -> () | r -> fail "%s digest: %s" name (apply_error_text r));
      let before_gets = f.store.get_calls in
      (match apply f p with
       | Error (Error.Cognition (Error.Invalid_plan _)) -> ()
       | r -> fail "%s: %s" name (error_text r));
      eq_int (name ^ " authority") ~expected:0 (calls f.authority);
      eq_int (name ^ " recovery") ~expected:0 f.store.recovery_calls;
      eq_int (name ^ " gets") ~expected:before_gets f.store.get_calls)
    mutations

let scoped_job_keys_are_canonical_and_hide_authority_principals () =
  let key subject purpose =
    ok ~to_string:Error.apply_to_string "key"
      (Identity.key_for_authority ~space_id:"memory/tenant/vault" ~subject ~purpose ~job_id:"job-1")
  in
  let first = key "did:key:first" "research" in
  check "other subject" (first <> key "did:key:second" "research");
  check "other purpose" (first <> key "did:key:first" "support");
  check "canonical" (Canonical.is_canonical_sha256 (C.key_authority_scope_digest first));
  let encoded = Json.to_string (C.key_to_json first) in
  check "hides subject" (not (contains ~haystack:encoded ~needle:"did:key:first"));
  check "hides purpose" (not (contains ~haystack:encoded ~needle:"research"))

let add_only_proposal (f : t) (b : C.binding) text =
  Proposal.create ~job_id:"job-42" ~input_snapshot:b.snapshot_digest ~source_digest:b.source_manifest_digest
    ~algorithm:"marciana.summarize.sail" ~algorithm_version:"1" ~source_ids:[ f.source ] ~joined_label:Label.Sensitive
  |> Proposal.with_drafts [ Record.draft Space.Semantic (Record.text text) Record.Operator ]
  |> Proposal.with_binding b

let same_space_and_job_are_isolated_by_verified_subject () =
  let f = create () in
  let first = add_only_proposal f f.binding "first result" in
  ignore (applied "first subject commit" (apply f first));
  let other_subject = "did:key:other" in
  let other_write : Perm.write Vault.cap = mint Perm.write ~subject:other_subject f.space f.context in
  let other_binding = { f.binding with subject = other_subject } in
  set f.authority (authority_for other_binding);
  let second = add_only_proposal f other_binding "second result" in
  ignore (applied "second subject commit" (apply ~write:other_write f second));
  let apps = f.store.applications in
  eq_int "applications" ~expected:2 (List.length apps);
  let scopes = List.sort_uniq compare (List.map (fun (k, _) -> C.key_authority_scope_digest k) apps) in
  eq_int "scopes" ~expected:2 (List.length scopes);
  check "job" (List.for_all (fun (k, _) -> C.key_job_id k = "job-42") apps)

type failure_kind = Binding_failure | Proposal_failure

let malformed_authority_digests_fail_before_commit () =
  let fields : ((C.binding -> string -> C.binding) * failure_kind) list =
    [ ((fun b v -> { b with governed_scan_digest = v }), Binding_failure);
      ((fun b v -> { b with plan_task_digest = v }), Binding_failure);
      ((fun b v -> { b with authorization_receipt_digest = v }), Binding_failure);
      ((fun b v -> { b with source_manifest_digest = v }), Proposal_failure);
      ((fun b v -> { b with typedid_request_digest = v }), Binding_failure) ]
  in
  let malformed =
    [ "sha256:short"; "sha256:" ^ String.make 64 'A'; "blake3:" ^ String.make 64 'a'; "sha256:" ^ String.make 63 'a' ]
  in
  List.iteri
    (fun i (mutate, kind) ->
      List.iter
        (fun value ->
          let name = Printf.sprintf "field %d value %S" i value in
          let f = create () in
          let b = mutate f.binding value in
          set f.authority (authority_for b);
          let p =
            { (proposal f) with input_snapshot = b.snapshot_digest; source_digest = b.source_manifest_digest; binding = Some b }
          in
          let before_gets = f.store.get_calls in
          (match (kind, apply f p) with
           | Binding_failure, Error (Error.Cognition (Error.Invalid_binding _)) -> ()
           | Proposal_failure, Error (Error.Cognition (Error.Invalid_plan "source digest is not canonical")) -> ()
           | _, r -> fail "%s: %s" name (error_text r));
          eq_int (name ^ " authority") ~expected:0 (calls f.authority);
          eq_int (name ^ " recovery") ~expected:0 f.store.recovery_calls;
          eq_int (name ^ " gets") ~expected:before_gets f.store.get_calls;
          check (name ^ " applications") (f.store.applications = []))
        malformed)
    fields

let snapshot_identity_requires_a_canonical_digest_before_authority_or_store () =
  let f = create () in
  let b = { f.binding with snapshot_digest = "lakecat:snapshot/42" } in
  set f.authority (authority_for b);
  let p = { (proposal f) with binding = Some b } in
  let before_gets = f.store.get_calls in
  expect_cognition "snapshot" (Error.Invalid_binding "snapshotDigest") (apply f p);
  eq_int "authority" ~expected:0 (calls f.authority);
  eq_int "gets" ~expected:before_gets f.store.get_calls

let governed_grant_cannot_be_substituted_for_the_input_snapshot () =
  let f = create () in
  let b = { f.binding with snapshot_digest = f.binding.governed_scan_digest } in
  set f.authority (authority_for b);
  let p = { (proposal f) with input_snapshot = b.snapshot_digest; binding = Some b } in
  let before_gets = f.store.get_calls in
  expect_cognition "distinct" (Error.Invalid_binding "governedScanDigest and snapshotDigest must be distinct") (apply f p);
  eq_int "authority" ~expected:0 (calls f.authority);
  eq_int "gets" ~expected:before_gets f.store.get_calls

let source_budget_fails_without_consuming_the_rejected_item () =
  let budget = Limits.new_budget () in
  let oversized = String.make (Limits.max_source_bytes + 1) 'x' in
  expect_apply_err "oversized" (Error.Limit_exceeded "source bytes") (Limits.try_add budget ~id:"mem-1" ~text:oversized);
  check "small" (Result.is_ok (Limits.try_add budget ~id:"mem-1" ~text:"small"))

let adapter_failures_have_one_fixed_public_error () =
  let f = create () in
  let failing : C.authority_verifier = { revalidate = (fun _ _ -> Error C.Authority_unavailable) } in
  let vault = Vault.create_transactional f.cs |> Vault.with_policy f.policy |> Vault.with_cognition_authority failing in
  let r = Apply.apply_cognition vault f.space f.write (proposal f) f.context in
  expect_cognition "authority" Error.Authority r;
  eq_str "display" ~expected:"cognition authority revalidation failed" (error_text r)

let oversized_adapter_projection_is_rejected_before_canonicalization () =
  let f = create () in
  set f.authority
    { (authority_for f.binding) with
      a_effective_projection = List.init (Limits.max_projection_fields + 1) (Printf.sprintf "field-%d") };
  expect_cognition "projection" (Error.Binding_mismatch "effective projection") (apply f (proposal f));
  eq_int "recovery" ~expected:0 f.store.recovery_calls

let tests =
  [ ("authority_binds_job_algorithm_and_version_before_store_access", authority_binds_job_algorithm_and_version_before_store_access);
    ("proposal_identity_rejects_control_characters_before_authority_or_store", proposal_identity_rejects_control_characters_before_authority_or_store);
    ("scoped_job_keys_are_canonical_and_hide_authority_principals", scoped_job_keys_are_canonical_and_hide_authority_principals);
    ("same_space_and_job_are_isolated_by_verified_subject", same_space_and_job_are_isolated_by_verified_subject);
    ("malformed_authority_digests_fail_before_commit", malformed_authority_digests_fail_before_commit);
    ("snapshot_identity_requires_a_canonical_digest_before_authority_or_store", snapshot_identity_requires_a_canonical_digest_before_authority_or_store);
    ("governed_grant_cannot_be_substituted_for_the_input_snapshot", governed_grant_cannot_be_substituted_for_the_input_snapshot);
    ("source_budget_fails_without_consuming_the_rejected_item", source_budget_fails_without_consuming_the_rejected_item);
    ("adapter_failures_have_one_fixed_public_error", adapter_failures_have_one_fixed_public_error);
    ("oversized_adapter_projection_is_rejected_before_canonicalization", oversized_adapter_projection_is_rejected_before_canonicalization) ]
