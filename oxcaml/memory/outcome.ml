(* Fail-closed validation of authoritative cognition results
   (`cognition/outcome.rs`). *)

module C = Cognition_types

let rec strictly_ascending = function a :: (b :: _ as rest) -> String.compare a b < 0 && strictly_ascending rest | _ -> true

let canonical_affected_ids ids =
  List.length ids <= Limits.max_mutations
  && Limits.affected_ids_within_byte_budget ids
  && List.for_all Canonical.is_canonical_text ids
  && strictly_ascending ids

let canonical_audit (a : C.audit) =
  a.schema_version = C.audit_schema_version
  && Time.le a.authority_revalidated_at a.prepared_at
  && a.governed_scan_digest <> a.snapshot_digest
  && List.for_all Canonical.is_canonical_text [ a.operation_id; a.subject; a.space_id; a.purpose; a.policy_decision_id ]
  && List.for_all Canonical.is_canonical_sha256
       [ a.proposal_digest; a.binding_digest; a.source_manifest_digest; a.typedid_request_digest; a.governed_scan_digest;
         a.snapshot_digest; a.authorization_receipt_digest; a.evidence_digest ]

let effect_shape_is_exact (o : C.outcome) =
  match o.o_effect with
  | C.Mutated -> o.o_affected_ids <> [] && o.prior_version <> o.resulting_version
  | C.No_change -> o.o_affected_ids = [] && o.prior_version = o.resulting_version

let validate_shape (o : C.outcome) =
  o.o_effect = o.o_audit.effect_ && effect_shape_is_exact o && canonical_affected_ids o.o_affected_ids
  && canonical_affected_ids o.o_audit.affected_ids && o.o_affected_ids = o.o_audit.affected_ids
  && Canonical.is_canonical_text o.backend_commit_hash && Canonical.is_canonical_text o.prior_version
  && Canonical.is_canonical_text o.resulting_version && canonical_audit o.o_audit
  && Time.le o.o_audit.prepared_at o.committed_at

let validate_preflight (o : C.outcome) (identity : Identity.t) : (unit, Error.commit) result =
  if o.status <> C.Already_applied || (not (validate_shape o)) || not (Identity.matches_audit identity o.o_audit) then
    Error Error.Invalid_outcome
  else Ok ()

let validate_commit (o : C.outcome) (identity : Identity.t) (prepared_audit : C.audit) : (unit, Error.commit) result =
  if (not (validate_shape o)) || not (Identity.matches_audit identity o.o_audit) then Error Error.Invalid_outcome
  else
    match o.status with
    | C.Applied when o.o_audit = prepared_audit -> Ok ()
    | C.Already_applied -> Ok ()
    | C.Applied -> Error Error.Invalid_outcome
