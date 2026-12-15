(* Domain-separated SHA-256 digests over serde JSON (`cognition/digest.rs`).
   Each digest is `sha256:<hex>` of the domain tag followed by the exact
   bytes serde_json would write for the value. *)

open Typesec
module C = Cognition_types

let record_domain = "typesec.marciana.source-record.v1\000"
let manifest_domain = "typesec.marciana.source-manifest.v1\000"
let binding_domain = "typesec.marciana.binding.v1\000"
let proposal_domain = "typesec.marciana.proposal.v2\000"
let evidence_domain = "typesec.marciana.evidence.v1\000"
let prepared_commit_domain = "typesec.marciana.prepared-commit.v5\000"
let authority_scope_domain = "typesec.marciana.authority-scope.v1\000"

let tagged domain (v : Json.t) = Sha256.tagged [ domain; Json.to_string v ]

let source_precondition (r : Record.stored) : C.precondition =
  { p_id = r.id; record_digest = tagged record_domain (Record.stored_to_json r) }

let source_manifest (records : Record.stored list) : C.manifest =
  let sources = List.stable_sort (fun (a : C.precondition) b -> String.compare a.p_id b.p_id) (List.map source_precondition records) in
  let joined_label = List.fold_left (fun l (r : Record.stored) -> Label.join l r.label) Label.Public records in
  { digest = tagged manifest_domain (Serde.list_enc C.precondition_to_json sources); sources; joined_label }

let binding_digest_with_projection (b : C.binding) projection = tagged binding_domain (C.binding_to_json ~projection b)
let binding_digest (b : C.binding) = binding_digest_with_projection b (Canonical.projection b.effective_projection)

(* The canonical proposal: epoch [created_at], sorted binding projection.
   The wire limit is checked against the non-canonical length (projection
   sorting keeps length; only the timestamp text changes). *)
let proposal_digest_with_wire_limit (p : Proposal.t) max_wire_bytes : (string, Error.apply) result =
  let canonical_time = String.length (Time.to_string Time.unix_epoch) + 2 in
  let observed_time = String.length (Time.to_string p.created_at) + 2 in
  let canonical_limit = max_wire_bytes - observed_time + canonical_time in
  if max_wire_bytes < observed_time then Error (Error.Limit_exceeded "proposal bytes")
  else
    let body = Json.to_string (Json.Object (Proposal.fields ~created_at:Time.unix_epoch ~canonical_binding:true p)) in
    if String.length body > canonical_limit then Error (Error.Limit_exceeded "proposal bytes")
    else Ok (Sha256.tagged [ proposal_domain; body ])

let evidence_digest (evidence : string list) = tagged evidence_domain (Serde.strings evidence)

let authority_scope_digest ~subject ~purpose =
  tagged authority_scope_domain (Json.Object [ ("subject", Json.String subject); ("purpose", Json.String purpose) ])
