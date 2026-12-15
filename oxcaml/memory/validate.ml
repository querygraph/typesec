(* Trusted proposal, binding, authority and source validation
   (`cognition/validate.rs`). *)

open Typesec
module C = Cognition_types
module VT = Vault_types

let ( let* ) = Result.bind

let required_purpose (ctx : Policy.context) : (string, Error.apply) result =
  match ctx.purpose with Some p when Canonical.is_canonical_text p -> Ok p | _ -> Error Error.Missing_purpose

let validate_source_ids (ids : Space.id list) : (unit, Error.apply) result =
  if List.length ids > Limits.max_source_count then Error (Error.Limit_exceeded "source count")
  else if ids = [] then Error (Error.Invalid_source_set "at least one source is required")
  else if not (List.for_all Canonical.is_canonical_text ids) then Error (Error.Invalid_source_set "source ids are not canonical")
  else if List.length (List.sort_uniq String.compare ids) <> List.length ids then
    Error (Error.Invalid_source_set "source ids contain duplicates")
  else Ok ()

let validate_effect (p : Proposal.t) require_complete =
  let seen = Hashtbl.create 16 in
  let* () =
    List.fold_left
      (fun acc step ->
        let* () = acc in
        let ids = VT.step_targets step in
        if ids = [] then Error (Error.Invalid_plan "mutation step has no targets")
        else
          List.fold_left
            (fun acc id ->
              let* () = acc in
              if not (List.mem id p.source_ids) then Error (Error.Invalid_plan "mutation target is not a proposal source")
              else if Hashtbl.mem seen id then Error (Error.Invalid_plan "mutation target appears more than once")
              else (Hashtbl.add seen id (); Ok ()))
            (Ok ()) ids)
      (Ok ()) p.plan.steps
  in
  let has_mutations = p.drafts <> [] || Limits.replacements p > 0 || Hashtbl.length seen > 0 in
  match p.effect_ with
  | C.Mutated when require_complete && not has_mutations -> Error (Error.Invalid_plan "mutated proposal has no mutations")
  | C.No_change when has_mutations -> Error (Error.Invalid_plan "no-change proposal contains mutations")
  | C.Mutated | C.No_change -> Ok ()

let validate_proposal_structure (p : Proposal.t) require_mutation =
  let has_binding = p.binding <> None in
  if p.schema_version <> Proposal.min_schema_version && p.schema_version <> Proposal.schema_version then
    Error (Error.Unsupported_schema p.schema_version)
  else if p.schema_version = Proposal.min_schema_version && has_binding then
    Error (Error.Invalid_binding "bound proposals require schemaVersion 4")
  else if p.schema_version = Proposal.schema_version && not has_binding then
    Error (Error.Invalid_binding "schemaVersion 4 requires a binding")
  else if not (Canonical.is_canonical_text p.job_id) then Error (Error.Invalid_plan "job id is not canonical")
  else if not (Canonical.is_canonical_text p.algorithm && Canonical.is_canonical_text p.algorithm_version) then
    Error (Error.Invalid_plan "algorithm identity is not canonical")
  else if not (Canonical.is_canonical_sha256 p.input_snapshot) then Error (Error.Invalid_plan "input snapshot digest is not canonical")
  else if not (Canonical.is_canonical_sha256 p.source_digest) then Error (Error.Invalid_plan "source digest is not canonical")
  else
    let* () = validate_source_ids p.source_ids in
    validate_effect p (require_mutation || has_binding)

let validate_decoded_proposal p =
  let* () = Limits.validate_proposal_dimensions p in
  validate_proposal_structure p false

let validate_and_digest_proposal p require_mutation =
  let* () = Limits.validate_proposal_dimensions p in
  let* digest = Digest.proposal_digest_with_wire_limit p Limits.max_proposal_bytes in
  let* () = validate_proposal_structure p require_mutation in
  Ok digest

let validate_proposal_identity p = validate_and_digest_proposal p false
let validate_proposal_for_application p = validate_and_digest_proposal p true

let validate_request_binding space cap (p : Proposal.t) (b : C.binding) purpose =
  if b.space_id <> Space.resource_id space then Error (Error.Binding_mismatch "space")
  else if b.subject <> Capability.subject cap then Error (Error.Binding_mismatch "subject")
  else if b.purpose <> purpose then Error (Error.Binding_mismatch "purpose")
  else if b.snapshot_digest <> p.input_snapshot then Error (Error.Binding_mismatch "snapshot digest")
  else if b.source_manifest_digest <> p.source_digest then Error (Error.Binding_mismatch "source manifest digest")
  else Ok ()

let validate_authority (p : Proposal.t) (b : C.binding) (a : C.authority) =
  let checks =
    [ ("space", b.space_id = a.a_space_id); ("subject", b.subject = a.a_subject); ("purpose", b.purpose = a.a_purpose);
      ("governed source scope", b.governed_source_scope = a.a_governed_source_scope); ("job", p.job_id = a.job_id);
      ("algorithm", p.algorithm = a.algorithm); ("algorithm version", p.algorithm_version = a.algorithm_version);
      ("governed scan digest", b.governed_scan_digest = a.a_governed_scan_digest);
      ("snapshot digest", b.snapshot_digest = a.a_snapshot_digest);
      ("plan task digest", b.plan_task_digest = a.a_plan_task_digest);
      ("authorization receipt digest", b.authorization_receipt_digest = a.a_authorization_receipt_digest);
      ("TypeDID request digest", b.typedid_request_digest = a.a_typedid_request_digest) ]
  in
  match List.find_opt (fun (_, ok) -> not ok) checks with
  | Some (name, _) -> Error (Error.Binding_mismatch name)
  | None ->
      let ap = a.a_effective_projection in
      if List.length ap <> List.length b.effective_projection then Error (Error.Binding_mismatch "effective projection")
      else if (not (List.for_all Canonical.is_canonical_text ap)) || List.length (List.sort_uniq String.compare ap) <> List.length ap
      then Error Error.Authority
      else if Canonical.projection b.effective_projection <> Canonical.projection ap then
        Error (Error.Binding_mismatch "effective projection")
      else if not (Canonical.is_canonical_text a.policy_decision_id) then Error Error.Authority
      else Ok ()

(* Reload exact sources through the vault, checking visibility and the
   full-projection source budget. *)
let load_sources (v : 'k Vault.t) space (ids : Space.id list) purpose now : (Record.stored list, Error.t) result =
  let* () = Error.of_apply (validate_source_ids ids) in
  let vis =
    Visibility.create ~space_id:(Space.resource_id space) ~purpose:(Some purpose) ~valid_at:now ~retention_at:now
      ~include_quarantined:false
  in
  let budget = Limits.new_budget () in
  let* records =
    List.fold_left
      (fun acc id ->
        let* acc = acc in
        let* r =
          match Vault.fetch_in_space v space id with
          | Error (Error.Not_found _) -> Error (Error.Cognition (Error.Invalid_source { id; reason = "missing or outside target space" }))
          | other -> other
        in
        let* () =
          match Visibility.check vis r with
          | Ok () -> Ok ()
          | Error rej -> Error (Error.Cognition (Error.Invalid_source { id = r.id; reason = Visibility.reason rej }))
        in
        let* () = Error.of_apply (Limits.try_add_record budget r) in
        Ok (r :: acc))
      (Ok []) ids
  in
  Ok (List.rev records)

let validate_source_scope records expected =
  if Governed.records_match_source_scope records expected then Ok () else Error Error.Source_scope_mismatch
