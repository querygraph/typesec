(* Governed cognition: authority bindings, manifests, idempotency keys,
   audit evidence and commit outcomes (`cognition/types.rs`), with their
   serde JSON forms (camelCase fields). *)

open Typesec

let max_projection_fields = 256

(* `typesec_core::CognitionEffect`. *)
type effect_ = Mutated | No_change

let effect_name = function Mutated -> "mutated" | No_change -> "no_change"
let effect_to_json e = Json.String (effect_name e)
let effect_of_json = Serde.variant [ ("mutated", Mutated); ("no_change", No_change) ]

type binding = {
  space_id : string;
  subject : string;
  purpose : string;
  governed_source_scope : Scope.t option;
  governed_scan_digest : string;
  snapshot_digest : string;
  plan_task_digest : string;
  authorization_receipt_digest : string;
  effective_projection : string list;
  source_manifest_digest : string;
  typedid_request_digest : string;
}

(* Validate a binding and return its canonical (sorted) projection. *)
let validate_binding (b : binding) : (string list, Error.apply) result =
  let ( let* ) = Result.bind in
  let check_all test pairs =
    List.fold_left
      (fun acc (name, v) -> let* () = acc in if test v then Ok () else Error (Error.Invalid_binding name))
      (Ok ()) pairs
  in
  let* () = check_all Canonical.is_canonical_text [ ("spaceId", b.space_id); ("subject", b.subject); ("purpose", b.purpose) ] in
  let* () =
    check_all Canonical.is_canonical_sha256
      [ ("governedScanDigest", b.governed_scan_digest); ("snapshotDigest", b.snapshot_digest);
        ("planTaskDigest", b.plan_task_digest); ("authorizationReceiptDigest", b.authorization_receipt_digest);
        ("sourceManifestDigest", b.source_manifest_digest); ("typedidRequestDigest", b.typedid_request_digest) ]
  in
  if b.governed_scan_digest = b.snapshot_digest then
    Error (Error.Invalid_binding "governedScanDigest and snapshotDigest must be distinct")
  else if List.length b.effective_projection > max_projection_fields then Error (Error.Limit_exceeded "effective projection")
  else if b.effective_projection = [] || not (List.for_all Canonical.is_canonical_text b.effective_projection) then
    Error (Error.Invalid_binding "effectiveProjection")
  else
    let canonical = Canonical.projection b.effective_projection in
    if Canonical.has_adjacent_duplicate canonical then Error (Error.Invalid_binding "effectiveProjection contains duplicates")
    else Ok canonical

let scope_field = function None -> [] | Some s -> [ ("governedSourceScope", Json.String (Scope.to_string s)) ]

(* Struct field order of [CognitionBinding]; [projection] lets the digest
   substitute the canonical order. *)
let binding_fields ?projection (b : binding) =
  [ ("spaceId", Json.String b.space_id); ("subject", Json.String b.subject); ("purpose", Json.String b.purpose) ]
  @ scope_field b.governed_source_scope
  @ [ ("governedScanDigest", Json.String b.governed_scan_digest); ("snapshotDigest", Json.String b.snapshot_digest);
      ("planTaskDigest", Json.String b.plan_task_digest);
      ("authorizationReceiptDigest", Json.String b.authorization_receipt_digest);
      ("effectiveProjection", Serde.strings (Option.value projection ~default:b.effective_projection));
      ("sourceManifestDigest", Json.String b.source_manifest_digest);
      ("typedidRequestDigest", Json.String b.typedid_request_digest) ]

let binding_to_json ?projection b = Json.Object (binding_fields ?projection b)

let binding_of_json v : binding =
  let fs =
    Serde.fields ~deny_unknown:true
      ~known:
        [ "spaceId"; "subject"; "purpose"; "governedSourceScope"; "governedScanDigest"; "snapshotDigest"; "planTaskDigest";
          "authorizationReceiptDigest"; "effectiveProjection"; "sourceManifestDigest"; "typedidRequestDigest" ]
      "CognitionBinding" v
  in
  let s k = Serde.req fs k Serde.string in
  { space_id = s "spaceId"; subject = s "subject"; purpose = s "purpose";
    governed_source_scope = Serde.opt fs "governedSourceScope" Record.scope_of_json;
    governed_scan_digest = s "governedScanDigest"; snapshot_digest = s "snapshotDigest"; plan_task_digest = s "planTaskDigest";
    authorization_receipt_digest = s "authorizationReceiptDigest";
    effective_projection = Serde.req fs "effectiveProjection" (Serde.list Serde.string);
    source_manifest_digest = s "sourceManifestDigest"; typedid_request_digest = s "typedidRequestDigest" }

(* Fresh, independently resolved authority evidence. *)
type authority = {
  a_space_id : string;
  a_subject : string;
  a_purpose : string;
  a_governed_source_scope : Scope.t option;
  job_id : string;
  algorithm : string;
  algorithm_version : string;
  a_governed_scan_digest : string;
  a_snapshot_digest : string;
  a_plan_task_digest : string;
  a_authorization_receipt_digest : string;
  a_effective_projection : string list;
  a_typedid_request_digest : string;
  policy_decision_id : string;
}

type authority_error = Authority_unavailable

let authority_error_to_string Authority_unavailable = "cognition authority evidence is unavailable"

(* `CognitionAuthorityVerifier`. *)
type authority_verifier = { revalidate : binding -> Policy.context -> (authority, authority_error) result }

type precondition = { p_id : Space.id; record_digest : string }

let precondition_to_json p = Json.Object [ ("id", Json.String p.p_id); ("recordDigest", Json.String p.record_digest) ]

let precondition_of_json v =
  let fs = Serde.fields ~deny_unknown:true ~known:[ "id"; "recordDigest" ] "CognitionSourcePrecondition" v in
  { p_id = Serde.req fs "id" Serde.string; record_digest = Serde.req fs "recordDigest" Serde.string }

type manifest = { sources : precondition list; digest : string; joined_label : Label.t }

let manifest_to_json m =
  Json.Object
    [ ("sources", Serde.list_enc precondition_to_json m.sources); ("digest", Json.String m.digest);
      ("joinedLabel", Label.to_json m.joined_label) ]

(* Durable idempotency identity: the raw subject and purpose are folded into
   a digest so scheduler ids never carry them. *)
type key = { k_space_id : string; authority_scope_digest : string; k_job_id : string }

let key_to_json k =
  Json.Object
    [ ("spaceId", Json.String k.k_space_id); ("authorityScopeDigest", Json.String k.authority_scope_digest);
      ("jobId", Json.String k.k_job_id) ]

let key_of_json v =
  let fs = Serde.fields ~deny_unknown:true ~known:[ "spaceId"; "authorityScopeDigest"; "jobId" ] "CognitionIdempotencyKey" v in
  { k_space_id = Serde.req fs "spaceId" Serde.string; authority_scope_digest = Serde.req fs "authorityScopeDigest" Serde.string;
    k_job_id = Serde.req fs "jobId" Serde.string }

let key_space_id k = k.k_space_id
let key_authority_scope_digest k = k.authority_scope_digest
let key_job_id k = k.k_job_id

let validate_key k =
  if Canonical.is_canonical_text k.k_space_id && Canonical.is_canonical_sha256 k.authority_scope_digest
     && Canonical.is_canonical_text k.k_job_id
  then Ok ()
  else Error (Error.Invalid_binding "idempotencyKey")

type audit = {
  schema_version : int;
  effect_ : effect_;
  operation_id : string;
  subject : string;
  space_id : string;
  purpose : string;
  governed_source_scope : Scope.t option;
  proposal_digest : string;
  binding_digest : string;
  source_manifest_digest : string;
  typedid_request_digest : string;
  governed_scan_digest : string;
  snapshot_digest : string;
  authorization_receipt_digest : string;
  policy_decision_id : string;
  evidence_digest : string;
  affected_ids : Space.id list;
  authority_revalidated_at : Time.t;
  prepared_at : Time.t;
}

let audit_schema_version = 3

let audit_to_json (a : audit) =
  let s v = Json.String v in
  Json.Object
    ([ ("schemaVersion", Serde.uint_enc a.schema_version); ("effect", effect_to_json a.effect_);
       ("operationId", s a.operation_id); ("subject", s a.subject); ("spaceId", s a.space_id); ("purpose", s a.purpose) ]
    @ scope_field a.governed_source_scope
    @ [ ("proposalDigest", s a.proposal_digest); ("bindingDigest", s a.binding_digest);
        ("sourceManifestDigest", s a.source_manifest_digest); ("typedidRequestDigest", s a.typedid_request_digest);
        ("governedScanDigest", s a.governed_scan_digest); ("snapshotDigest", s a.snapshot_digest);
        ("authorizationReceiptDigest", s a.authorization_receipt_digest); ("policyDecisionId", s a.policy_decision_id);
        ("evidenceDigest", s a.evidence_digest); ("affectedIds", Serde.strings a.affected_ids);
        ("authorityRevalidatedAt", Time.to_json a.authority_revalidated_at); ("preparedAt", Time.to_json a.prepared_at) ])

let audit_fields =
  [ "schemaVersion"; "effect"; "operationId"; "subject"; "spaceId"; "purpose"; "governedSourceScope"; "proposalDigest";
    "bindingDigest"; "sourceManifestDigest"; "typedidRequestDigest"; "governedScanDigest"; "snapshotDigest";
    "authorizationReceiptDigest"; "policyDecisionId"; "evidenceDigest"; "affectedIds"; "authorityRevalidatedAt"; "preparedAt" ]

let audit_of_json v : audit =
  let fs = Serde.fields ~deny_unknown:true ~known:audit_fields "CognitionAuditEvidence" v in
  let s k = Serde.req fs k Serde.string in
  { schema_version = Serde.req fs "schemaVersion" Serde.u32; effect_ = Serde.req fs "effect" effect_of_json;
    operation_id = s "operationId"; subject = s "subject"; space_id = s "spaceId"; purpose = s "purpose";
    governed_source_scope = Serde.opt fs "governedSourceScope" Record.scope_of_json; proposal_digest = s "proposalDigest";
    binding_digest = s "bindingDigest"; source_manifest_digest = s "sourceManifestDigest";
    typedid_request_digest = s "typedidRequestDigest"; governed_scan_digest = s "governedScanDigest";
    snapshot_digest = s "snapshotDigest"; authorization_receipt_digest = s "authorizationReceiptDigest";
    policy_decision_id = s "policyDecisionId"; evidence_digest = s "evidenceDigest";
    affected_ids = Serde.req fs "affectedIds" (Serde.list Serde.string);
    authority_revalidated_at = Serde.req fs "authorityRevalidatedAt" Serde.time; prepared_at = Serde.req fs "preparedAt" Serde.time }

type status = Applied | Already_applied

let status_to_json = function Applied -> Json.String "applied" | Already_applied -> Json.String "already_applied"
let status_of_json = Serde.variant [ ("applied", Applied); ("already_applied", Already_applied) ]

type outcome = {
  status : status;
  o_effect : effect_;
  backend_commit_hash : string;
  prior_version : string;
  resulting_version : string;
  o_affected_ids : Space.id list;
  committed_at : Time.t;
  o_audit : audit;
}

let outcome_to_json o =
  Json.Object
    [ ("status", status_to_json o.status); ("effect", effect_to_json o.o_effect);
      ("backendCommitHash", Json.String o.backend_commit_hash); ("priorVersion", Json.String o.prior_version);
      ("resultingVersion", Json.String o.resulting_version); ("affectedIds", Serde.strings o.o_affected_ids);
      ("committedAt", Time.to_json o.committed_at); ("audit", audit_to_json o.o_audit) ]

let outcome_of_json v =
  let fs =
    Serde.fields ~deny_unknown:true
      ~known:[ "status"; "effect"; "backendCommitHash"; "priorVersion"; "resultingVersion"; "affectedIds"; "committedAt"; "audit" ]
      "CognitionCommitOutcome" v
  in
  { status = Serde.req fs "status" status_of_json; o_effect = Serde.req fs "effect" effect_of_json;
    backend_commit_hash = Serde.req fs "backendCommitHash" Serde.string; prior_version = Serde.req fs "priorVersion" Serde.string;
    resulting_version = Serde.req fs "resultingVersion" Serde.string;
    o_affected_ids = Serde.req fs "affectedIds" (Serde.list Serde.string); committed_at = Serde.req fs "committedAt" Serde.time;
    o_audit = Serde.req fs "audit" audit_of_json }
