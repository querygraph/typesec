(* The cognition receipt record, shared by the constructor, the validator
   and the wire decoder. Cognition (the public module) keeps it abstract. *)

type effect_ = Typesec.Cognition.t = Mutated | No_change

let effect_name = Typesec.Cognition.to_wire

type t = {
  schema_version : int;
  effect_ : effect_;
  subject : string;
  resource : string;
  job_id : string;
  governed_source_scope : string option;
  typedid_request_digest : string;
  proposal_digest : string;
  governed_scan_digest : string;
  input_snapshot_digest : string;
  policy_decision_digest : string;
  authorization_receipt_digest : string;
  prior_version : string;
  resulting_version : string;
  affected_ids : string list;
  backend_commit_id : string;
  authority_revalidated_at : Time.t;
  prepared_at : Time.t;
  committed_at : Time.t;
  issued_at : Time.t;
  expires_at : Time.t;
}

let schema_version = 3
