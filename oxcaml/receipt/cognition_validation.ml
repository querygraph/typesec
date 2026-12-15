(* Canonical wire-safety checks for cognition receipt claims
   (`receipt/cognition/validation.rs`). *)

open Cognition_types

let max_identity_bytes = 4 * 1024
let max_affected_id_count = 4_096
let max_affected_id_bytes = 4 * 1024 * 1024
let invalid_identity = "invalid cognition receipt identity"
let invalid_digest = "invalid cognition receipt digest"
let invalid_versions = "invalid cognition receipt versions"
let invalid_affected_ids = "invalid cognition receipt affected IDs"
let invalid_window = "invalid cognition receipt validity window"
let invalid_schema = "unsupported cognition receipt schema"
let invalid m = Error (Receipt_error.Invalid_claims m)

let checked_expiry prepared_at ttl =
  match Time.checked_add prepared_at ttl with
  | Some expires_at when Time.compare expires_at prepared_at > 0 -> Ok expires_at
  | _ -> invalid invalid_window

(* `!value.is_empty() && len <= MAX && value == value.trim() && no char::is_control`. *)
let is_canonical_identity value =
  value <> ""
  && String.length value <= max_identity_bytes
  && String.is_valid_utf_8 value
  && Typesec.Utf8.trim value = value
  && not (Array.exists Typesec.Utf8.is_control (Typesec.Utf8.decode value))

let is_canonical_sha256 = Receipt_error.is_canonical_sha256

let validate_identities r =
  if
    List.for_all is_canonical_identity
      [ r.subject; r.resource; r.job_id; r.backend_commit_id; r.prior_version; r.resulting_version ]
  then Ok ()
  else invalid invalid_identity

let validate_digests r =
  if
    List.for_all is_canonical_sha256
      [
        r.typedid_request_digest;
        r.proposal_digest;
        r.governed_scan_digest;
        r.input_snapshot_digest;
        r.policy_decision_digest;
        r.authorization_receipt_digest;
      ]
    && r.governed_scan_digest <> r.input_snapshot_digest
    && Option.fold ~none:true ~some:is_canonical_sha256 r.governed_source_scope
  then Ok ()
  else invalid invalid_digest

let rec strictly_sorted = function a :: (b :: _ as rest) -> String.compare a b < 0 && strictly_sorted rest | _ -> true

let validate_affected_ids ids eff =
  let count = List.length ids in
  let valid_cardinality = match eff with Mutated -> count > 0 | No_change -> count = 0 in
  if (not valid_cardinality) || count > max_affected_id_count then invalid invalid_affected_ids
  else if
    List.for_all is_canonical_identity ids
    && List.fold_left (fun acc id -> acc + String.length id) 0 ids <= max_affected_id_bytes
    && strictly_sorted ids
  then Ok ()
  else invalid invalid_affected_ids

let validate_effect r =
  match r.effect_ with
  | Mutated when r.prior_version = r.resulting_version -> invalid invalid_versions
  | No_change when r.prior_version <> r.resulting_version -> invalid invalid_versions
  | _ -> validate_affected_ids r.affected_ids r.effect_

let ( let* ) = Result.bind

let validate r =
  if r.schema_version <> schema_version then invalid invalid_schema
  else
    let* () = validate_identities r in
    let* () = validate_digests r in
    let* () = validate_effect r in
    if
      Time.compare r.authority_revalidated_at r.prepared_at > 0
      || Time.compare r.committed_at r.prepared_at < 0
      || Time.compare r.issued_at r.committed_at < 0
      || Time.compare r.issued_at r.expires_at >= 0
    then invalid invalid_window
    else Ok ()
