(* `extract/tests/proposal_debug.rs`: the redacted proposal [Debug] form. *)

open Typesec
open Check
open Fixture
module C = Cognition_types
module VT = Vault_types

(* `extract/tests.rs`'s [digest]: a fill-character digest. *)
let fill_digest c = "sha256:" ^ String.make 64 c


let cognition_proposal_debug_redacts_all_plaintext_payloads () =
  let source_secret = "secret-source-id" in
  let draft_secret = "draft plaintext must never be logged" in
  let replacement_secret = "replacement plaintext must never be logged" in
  let evidence_secret = "evidence plaintext must never be logged" in
  let binding_secret = "secret-binding-subject" in
  let job_secret = "secret-job-identity" in
  let algorithm_secret = "secret-algorithm-identity" in
  let algorithm_version_secret = "secret-algorithm-version" in
  let grant_digest = fill_digest 'a' and snapshot_digest = fill_digest 'b' and source_digest = fill_digest 'c' in
  let p =
    Proposal.create ~job_id:job_secret ~input_snapshot:snapshot_digest ~source_digest ~algorithm:algorithm_secret
      ~algorithm_version:algorithm_version_secret ~source_ids:[ source_secret ] ~joined_label:Label.Sensitive
    |> Proposal.with_drafts [ Record.draft Space.Semantic (Record.text draft_secret) Record.Operator ]
    |> Proposal.with_plan
         (VT.then_
            (VT.Supersede
               { superseded = [ source_secret ];
                 replacement = Record.draft Space.Semantic (Record.text replacement_secret) Record.Operator })
            VT.empty_plan)
  in
  let p =
    { p with
      evidence = [ evidence_secret ];
      binding =
        Some
          { C.space_id = "memory/secret-space"; subject = binding_secret; purpose = "secret-purpose";
            governed_source_scope = None; governed_scan_digest = grant_digest; snapshot_digest;
            plan_task_digest = grant_digest; authorization_receipt_digest = grant_digest;
            effective_projection = [ "secret-projection" ]; source_manifest_digest = source_digest;
            typedid_request_digest = grant_digest } }
  in
  let rendered = Proposal.debug p in
  List.iter
    (fun secret -> check ("debug leaked " ^ secret) (not (contains ~haystack:rendered ~needle:secret)))
    [ source_secret; draft_secret; replacement_secret; evidence_secret; binding_secret; job_secret; algorithm_secret;
      algorithm_version_secret; grant_digest; snapshot_digest; source_digest; "secret-purpose"; "secret-projection" ];
  List.iter
    (fun summary -> check (Printf.sprintf "missing %s: %s" summary rendered) (contains ~haystack:rendered ~needle:summary))
    [ "effect: Mutated"; "source_id_count: 1"; "draft_count: 1"; "plan_step_count: 1"; "evidence_count: 1";
      "has_binding: true" ]

let tests =
  [ ("cognition_proposal_debug_redacts_all_plaintext_payloads", cognition_proposal_debug_redacts_all_plaintext_payloads) ]
