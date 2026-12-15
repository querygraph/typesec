include Cognition_types
module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

let max_identity_bytes = Cognition_validation.max_identity_bytes
let max_affected_id_count = Cognition_validation.max_affected_id_count
let max_affected_id_bytes = Cognition_validation.max_affected_id_bytes

type claims = {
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
}

let validate = Cognition_validation.validate

let make (c : claims) ~ttl =
  Result.bind (Cognition_validation.checked_expiry c.prepared_at ttl) (fun expires_at ->
      let r : t =
        {
          schema_version;
          effect_ = c.effect_;
          subject = c.subject;
          resource = c.resource;
          job_id = c.job_id;
          governed_source_scope = c.governed_source_scope;
          typedid_request_digest = c.typedid_request_digest;
          proposal_digest = c.proposal_digest;
          governed_scan_digest = c.governed_scan_digest;
          input_snapshot_digest = c.input_snapshot_digest;
          policy_decision_digest = c.policy_decision_digest;
          authorization_receipt_digest = c.authorization_receipt_digest;
          prior_version = c.prior_version;
          resulting_version = c.resulting_version;
          affected_ids = c.affected_ids;
          backend_commit_id = c.backend_commit_id;
          authority_revalidated_at = c.authority_revalidated_at;
          prepared_at = c.prepared_at;
          committed_at = c.committed_at;
          issued_at = c.issued_at;
          expires_at;
        }
      in
      Result.map (fun () -> r) (validate r))

let equal (a : t) (b : t) = a = b
let schema (r : t) = r.schema_version
let effect_ (r : t) = r.effect_
let subject (r : t) = r.subject
let resource (r : t) = r.resource
let job_id (r : t) = r.job_id
let governed_source_scope (r : t) = r.governed_source_scope
let typedid_request_digest (r : t) = r.typedid_request_digest
let proposal_digest (r : t) = r.proposal_digest
let governed_scan_digest (r : t) = r.governed_scan_digest
let input_snapshot_digest (r : t) = r.input_snapshot_digest
let policy_decision_digest (r : t) = r.policy_decision_digest
let authorization_receipt_digest (r : t) = r.authorization_receipt_digest
let prior_version (r : t) = r.prior_version
let resulting_version (r : t) = r.resulting_version
let affected_ids (r : t) = r.affected_ids
let backend_commit_id (r : t) = r.backend_commit_id
let authority_revalidated_at (r : t) = r.authority_revalidated_at
let prepared_at (r : t) = r.prepared_at
let committed_at (r : t) = r.committed_at
let issued_at (r : t) = r.issued_at
let expires_at (r : t) = r.expires_at

let to_json (r : t) =
  let s v = Some (Ser.str v) and time v = Some (Ser.str (Time.to_string v)) in
  Ser.obj
    [
      ("schemaVersion", Some (Ser.int r.schema_version));
      ("effect", s (effect_name r.effect_));
      ("subject", s r.subject);
      ("resource", s r.resource);
      ("jobId", s r.job_id);
      ("governedSourceScope", Option.map Ser.str r.governed_source_scope);
      ("typedidRequestDigest", s r.typedid_request_digest);
      ("proposalDigest", s r.proposal_digest);
      ("governedScanDigest", s r.governed_scan_digest);
      ("inputSnapshotDigest", s r.input_snapshot_digest);
      ("policyDecisionDigest", s r.policy_decision_digest);
      ("authorizationReceiptDigest", s r.authorization_receipt_digest);
      ("priorVersion", s r.prior_version);
      ("resultingVersion", s r.resulting_version);
      ("affectedIds", Some (Ser.list Ser.str r.affected_ids));
      ("backendCommitId", s r.backend_commit_id);
      ("authorityRevalidatedAt", time r.authority_revalidated_at);
      ("preparedAt", time r.prepared_at);
      ("committedAt", time r.committed_at);
      ("issuedAt", time r.issued_at);
      ("expiresAt", time r.expires_at);
    ]

let wire_fields =
  [
    "schemaVersion"; "effect"; "subject"; "resource"; "jobId"; "governedSourceScope"; "typedidRequestDigest";
    "proposalDigest"; "governedScanDigest"; "inputSnapshotDigest"; "policyDecisionDigest";
    "authorizationReceiptDigest"; "priorVersion"; "resultingVersion"; "affectedIds"; "backendCommitId";
    "authorityRevalidatedAt"; "preparedAt"; "committedAt"; "issuedAt"; "expiresAt";
  ]

let time_fields = [ "authorityRevalidatedAt"; "preparedAt"; "committedAt"; "issuedAt"; "expiresAt" ]

let decode r =
  let strs = Hashtbl.create 16 and times = Hashtbl.create 8 in
  let version = ref None and eff = ref None and scope = ref None and ids = ref None in
  let wire =
    De.struct_ ~name:"CognitionCommitReceiptWire" ~fields:wire_fields ~defaults:[ "governedSourceScope" ] ~deny_unknown:true
      (fun r -> function
        | "schemaVersion" -> version := Some (De.u32 r)
        | "effect" ->
            eff :=
              Some
                (match De.unit_enum ~name:"CognitionEffect" ~variants:[ "mutated"; "no_change" ] r with
                | "mutated" -> Mutated
                | _ -> No_change)
        | "governedSourceScope" -> scope := De.option De.string r
        | "affectedIds" -> ids := Some (De.seq De.string r)
        | k when List.mem k time_fields -> Hashtbl.replace times k (Wire_time.decode r)
        | k -> Hashtbl.replace strs k (De.string r))
      (fun () ->
        let s k = De.required k (Hashtbl.find_opt strs k) in
        let tm k = De.required k (Hashtbl.find_opt times k) in
        (* serde checks missing fields in declaration order. *)
        let schema_version = De.required "schemaVersion" !version in
        let effect_ = De.required "effect" !eff in
        let subject = s "subject" in
        let resource = s "resource" in
        let job_id = s "jobId" in
        let typedid_request_digest = s "typedidRequestDigest" in
        let proposal_digest = s "proposalDigest" in
        let governed_scan_digest = s "governedScanDigest" in
        let input_snapshot_digest = s "inputSnapshotDigest" in
        let policy_decision_digest = s "policyDecisionDigest" in
        let authorization_receipt_digest = s "authorizationReceiptDigest" in
        let prior_version = s "priorVersion" in
        let resulting_version = s "resultingVersion" in
        let affected_ids = De.required "affectedIds" !ids in
        let backend_commit_id = s "backendCommitId" in
        let authority_revalidated_at = tm "authorityRevalidatedAt" in
        let prepared_at = tm "preparedAt" in
        let committed_at = tm "committedAt" in
        let issued_at = tm "issuedAt" in
        let expires_at = tm "expiresAt" in
        ({
           schema_version;
           effect_;
           subject;
           resource;
           job_id;
           governed_source_scope = !scope;
           typedid_request_digest;
           proposal_digest;
           governed_scan_digest;
           input_snapshot_digest;
           policy_decision_digest;
           authorization_receipt_digest;
           prior_version;
           resulting_version;
           affected_ids;
           backend_commit_id;
           authority_revalidated_at;
           prepared_at;
           committed_at;
           issued_at;
           expires_at;
         }
          : t))
      r
  in
  match validate wire with Ok () -> wire | Error e -> raise (De.Deferred (Receipt_error.to_string e))
