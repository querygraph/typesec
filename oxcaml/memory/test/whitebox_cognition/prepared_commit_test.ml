(* `cognition/tests/prepared_commit.rs`. *)

open Typesec
open Check
open Fixture
module C = Cognition_types
module VT = Vault_types

type prepared_fixture = {
  commit : Prepared.t;
  proposal : Proposal.t;
  binding : C.binding;
  sources : Record.stored list;
  manifest : C.manifest;
}

let prepared_at () = Time.ymd_hms 2026 8 5 12 34 56

let try_prepared_fixture_with_evidence now governed_source_scope governed_scan snapshot authority_revalidated_at =
  let ( let* ) = Result.bind in
  let space = Space.create "tenant:acme" "research" in
  let source_id = "mem-source-1" in
  let source_time = Time.add_hours (prepared_at ()) (-1) in
  let sources =
    [ Record.assemble ~id:source_id ~space_id:(Space.resource_id space) ~kind:Space.Semantic ~label:Label.Sensitive
        ~quarantined:false ~entities:[] ~provenance:Record.Operator ~governed_source_scope ~observed_at:source_time
        ~valid_from:source_time ~expires_at:None ~purposes:[ "research" ] ~content:(Record.text "private source text") ]
  in
  let manifest = Digest.source_manifest sources in
  let binding =
    { C.space_id = Space.resource_id space; subject = "did:key:researcher"; purpose = "research"; governed_source_scope;
      governed_scan_digest = digest governed_scan; snapshot_digest = digest snapshot; plan_task_digest = digest "plan token";
      authorization_receipt_digest = digest "authorization receipt"; effective_projection = [ "id"; "text"; "valid_from" ];
      source_manifest_digest = manifest.digest; typedid_request_digest = digest "TypeDID request" }
  in
  let proposal =
    Proposal.create ~job_id:"job-42" ~input_snapshot:binding.snapshot_digest ~source_digest:binding.source_manifest_digest
      ~algorithm:"marciana.summarize.sail" ~algorithm_version:"1" ~source_ids:[ source_id ] ~joined_label:Label.Sensitive
    |> Proposal.with_plan
         (VT.then_
            (VT.Supersede
               { superseded = [ source_id ];
                 replacement =
                   Record.draft Space.Semantic (Record.text "derived summary") Record.Operator |> Record.with_label Label.Public })
            VT.empty_plan)
    |> Proposal.with_binding binding
  in
  let proposal_digest =
    ok ~to_string:Error.apply_to_string "valid cognition proposal" (Validate.validate_proposal_for_application proposal)
  in
  let identity =
    ok ~to_string:Error.apply_to_string "commit identity" (Identity.from_validated space proposal binding proposal_digest)
  in
  let authority = authority_for binding in
  let* commit =
    Prepare.prepare_commit space proposal binding authority authority_revalidated_at sources manifest identity now
  in
  Ok { commit; proposal; binding; sources; manifest }

let prepared_fixture_with_evidence now scope governed_scan snapshot revalidated =
  ok ~to_string:Error.apply_to_string "prepare cognition commit"
    (try_prepared_fixture_with_evidence now scope governed_scan snapshot revalidated)

let prepared_fixture_with_scope now scope = prepared_fixture_with_evidence now scope "governed scan" "snapshot 42" Time.unix_epoch
let prepared_fixture now = prepared_fixture_with_scope now None
let commit_digest c = Prepared.canonical_digest c
let legacy_digest domain (v : Json.t) = Sha256.tagged [ domain; Json.to_string v ]

let created_record commit =
  some "prepared record write"
    (List.find_map (function Store.Put r -> Some r | Store.Invalidate _ -> None) (Prepared.operations commit))

let digest_is_canonical_repeatable_and_plaintext_opaque () =
  let commit = (prepared_fixture (prepared_at ())).commit in
  let d = commit_digest commit in
  check "canonical" (Scope.is_canonical_sha256 d);
  eq_str "golden" ~expected:"sha256:b59b0cb41ea413e6a581beef25886e14d9dbd8fcd2056352ea825ea05f993305" d;
  eq_str "repeatable" ~expected:d (commit_digest commit);
  check "not proposal digest" (d <> Prepared.proposal_digest commit);
  check "no source text" (not (contains ~haystack:d ~needle:"private source text"));
  check "no derived text" (not (contains ~haystack:d ~needle:"derived summary"));
  eq_str "job" ~expected:"job-42" (C.key_job_id (Prepared.idempotency_key commit));
  check "effect" (Prepared.effect_ commit = C.Mutated);
  eq_str "audit proposal digest" ~expected:(Prepared.audit commit).proposal_digest (Prepared.proposal_digest commit);
  eq_int "preconditions" ~expected:1 (List.length (Prepared.source_preconditions commit));
  check "operations" (Prepared.operations commit <> []);
  let created = created_record commit in
  check "observed at" (created.observed_at = prepared_at ());
  check "valid from" (created.valid_from = prepared_at ());
  check "outbox" (Prepared.index_outbox commit <> []);
  check "outbox mutations" (List.for_all (function Index.Upsert _ | Index.Remove _ -> true) (Prepared.index_outbox commit))

let digest_is_stable_for_identical_preparation_and_binds_prepared_at () =
  let at = prepared_at () in
  let first = (prepared_fixture at).commit in
  let identical = (prepared_fixture at).commit in
  let later = (prepared_fixture (Time.add_seconds at 1)).commit in
  eq_str "identical" ~expected:(commit_digest first) (commit_digest identical);
  check "later" (commit_digest first <> commit_digest later)

let digest_binds_distinct_grant_snapshot_and_revalidation_evidence () =
  let at = prepared_at () in
  let baseline = (prepared_fixture at).commit in
  let changed_grant = (prepared_fixture_with_evidence at None "other governed scan" "snapshot 42" Time.unix_epoch).commit in
  let changed_snapshot = (prepared_fixture_with_evidence at None "governed scan" "snapshot 43" Time.unix_epoch).commit in
  let changed_revalidation =
    (prepared_fixture_with_evidence at None "governed scan" "snapshot 42" (Time.add_seconds Time.unix_epoch 1)).commit
  in
  List.iteri
    (fun i changed -> check (Printf.sprintf "changed %d" i) (commit_digest baseline <> commit_digest changed))
    [ changed_grant; changed_snapshot; changed_revalidation ];
  eq_int "schema" ~expected:C.audit_schema_version (Prepared.audit baseline).schema_version;
  check "distinct" ((Prepared.audit baseline).governed_scan_digest <> (Prepared.audit baseline).snapshot_digest)

let preparation_rejects_a_type_sec_timestamp_after_preparation () =
  let prepared_at = prepared_at () in
  match try_prepared_fixture_with_evidence prepared_at None "governed scan" "snapshot 42" (Time.add_nanos prepared_at 1) with
  | Error Error.Authority -> ()
  | Error e -> fail "unexpected %s" (Error.apply_to_string e)
  | Ok _ -> fail "accepted a revalidation after preparation"

let streaming_hashing_matches_the_versioned_canonical_profiles () =
  let fx = prepared_fixture (prepared_at ()) in
  let binding = { fx.binding with effective_projection = List.rev fx.binding.effective_projection } in
  let canonical_binding = { binding with effective_projection = List.sort String.compare binding.effective_projection } in
  eq_str "binding"
    ~expected:(legacy_digest "typesec.marciana.binding.v1\000" (C.binding_to_json canonical_binding))
    (ok ~to_string:Error.apply_to_string "binding" (Apply.binding_canonical_digest binding));
  let bound = some "bound proposal" fx.proposal.binding in
  let proposal = { fx.proposal with binding = Some { bound with effective_projection = List.rev bound.effective_projection } } in
  let canonical_proposal =
    { proposal with
      created_at = Time.unix_epoch;
      binding = Some { bound with effective_projection = List.sort String.compare bound.effective_projection } }
  in
  eq_str "proposal"
    ~expected:(legacy_digest "typesec.marciana.proposal.v2\000" (Proposal.to_json canonical_proposal))
    (digest_ok "proposal" proposal);
  eq_int "manifest sources" ~expected:(List.length fx.sources) (List.length fx.manifest.sources);
  List.iter2
    (fun (pre : C.precondition) source ->
      eq_str "record" ~expected:(legacy_digest "typesec.marciana.source-record.v1\000" (Record.stored_to_json source))
        pre.record_digest)
    fx.manifest.sources fx.sources;
  eq_str "manifest"
    ~expected:
      (legacy_digest "typesec.marciana.source-manifest.v1\000" (Serde.list_enc C.precondition_to_json fx.manifest.sources))
    fx.manifest.digest;
  let evidence = [ "model=v1"; "temperature=0" ] in
  eq_str "evidence" ~expected:(legacy_digest "typesec.marciana.evidence.v1\000" (Serde.strings evidence))
    (Digest.evidence_digest evidence)

let governed_scope_is_bound_into_the_prepared_commit_and_outputs () =
  let at = prepared_at () in
  let scope = Result.get_ok (Scope.of_digest ("sha256:" ^ String.make 64 'a')) in
  let local = (prepared_fixture at).commit in
  let governed = (prepared_fixture_with_scope at (Some scope)).commit in
  check "digests" (commit_digest local <> commit_digest governed);
  check "audit scope" ((Prepared.audit governed).governed_source_scope = Some scope);
  check "output scope" (Record.governed_source_scope (created_record governed) = Some scope)

let tests =
  [ ("digest_is_canonical_repeatable_and_plaintext_opaque", digest_is_canonical_repeatable_and_plaintext_opaque);
    ("digest_is_stable_for_identical_preparation_and_binds_prepared_at", digest_is_stable_for_identical_preparation_and_binds_prepared_at);
    ("digest_binds_distinct_grant_snapshot_and_revalidation_evidence", digest_binds_distinct_grant_snapshot_and_revalidation_evidence);
    ("preparation_rejects_a_type_sec_timestamp_after_preparation", preparation_rejects_a_type_sec_timestamp_after_preparation);
    ("streaming_hashing_matches_the_versioned_canonical_profiles", streaming_hashing_matches_the_versioned_canonical_profiles);
    ("governed_scope_is_bound_into_the_prepared_commit_and_outputs", governed_scope_is_bound_into_the_prepared_commit_and_outputs) ]
