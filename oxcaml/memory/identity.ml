(* Digest-safe identity for one validated cognition mutation
   (`cognition/identity.rs`) and the idempotency key constructor. *)

module C = Cognition_types

let ( let* ) = Result.bind

(* `CognitionIdempotencyKey::for_authority`. *)
let key_for_authority ~space_id ~subject ~purpose ~job_id : (C.key, Error.apply) result =
  if not (List.for_all Canonical.is_canonical_text [ space_id; subject; purpose; job_id ]) then
    Error (Error.Invalid_binding "idempotencyKey")
  else Ok { C.k_space_id = space_id; authority_scope_digest = Digest.authority_scope_digest ~subject ~purpose; k_job_id = job_id }

(* `mem-cog-<sha256>` over the length-prefixed space, job and proposal
   digest plus the output ordinal. *)
let deterministic_output_id (space : Space.t) (p : Proposal.t) proposal_digest ordinal : Space.id =
  let parts =
    List.concat_map (fun f -> [ Sha256.be64 (String.length f); f ]) [ Space.resource_id space; p.job_id; proposal_digest ]
  in
  let tag = Sha256.tagged (("typesec.marciana.output-id.v1\000" :: parts) @ [ Sha256.be64 ordinal ]) in
  Limits.output_id_prefix ^ String.sub tag 7 64

type t = {
  key : C.key;
  proposal_digest : string;
  binding_digest : string;
  evidence_digest : string;
  expected_affected_ids : Space.id list;
  effect_ : C.effect_;
  job_id : string;
  subject : string;
  space_id : string;
  purpose : string;
  governed_source_scope : Scope.t option;
  source_manifest_digest : string;
  typedid_request_digest : string;
  governed_scan_digest : string;
  snapshot_digest : string;
  authorization_receipt_digest : string;
}

let expected_affected_ids space (p : Proposal.t) proposal_digest =
  let targets = List.concat_map Vault_types.step_targets p.plan.steps in
  let outputs = List.init (Limits.output_count p) (fun i -> deterministic_output_id space p proposal_digest i) in
  List.sort_uniq String.compare (targets @ outputs)

let from_validated space (p : Proposal.t) (b : C.binding) proposal_digest : (t, Error.apply) result =
  let* key = key_for_authority ~space_id:b.space_id ~subject:b.subject ~purpose:b.purpose ~job_id:p.job_id in
  Ok
    { key; expected_affected_ids = expected_affected_ids space p proposal_digest; effect_ = p.effect_; proposal_digest;
      binding_digest = Digest.binding_digest b; evidence_digest = Digest.evidence_digest p.evidence; job_id = p.job_id;
      subject = b.subject; space_id = b.space_id; purpose = b.purpose; governed_source_scope = b.governed_source_scope;
      source_manifest_digest = b.source_manifest_digest; typedid_request_digest = b.typedid_request_digest;
      governed_scan_digest = b.governed_scan_digest; snapshot_digest = b.snapshot_digest;
      authorization_receipt_digest = b.authorization_receipt_digest }

let matches_audit (i : t) (a : C.audit) =
  a.schema_version = C.audit_schema_version && a.effect_ = i.effect_ && a.operation_id = i.job_id && a.subject = i.subject
  && a.space_id = i.space_id && a.purpose = i.purpose && a.governed_source_scope = i.governed_source_scope
  && a.proposal_digest = i.proposal_digest && a.binding_digest = i.binding_digest
  && a.source_manifest_digest = i.source_manifest_digest && a.typedid_request_digest = i.typedid_request_digest
  && a.governed_scan_digest = i.governed_scan_digest && a.snapshot_digest = i.snapshot_digest
  && a.authorization_receipt_digest = i.authorization_receipt_digest && a.evidence_digest = i.evidence_digest
  && a.affected_ids = i.expected_affected_ids
