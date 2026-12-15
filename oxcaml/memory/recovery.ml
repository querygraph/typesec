(* Authorized recovery of completed cognition results after response loss
   (`cognition/recovery.rs`). Absence, conflicts, corrupt evidence and
   backend failures all read [Unavailable], so this cannot probe another
   subject's jobs. Recovery discloses history; it never reapplies. *)

open Typesec
module C = Cognition_types

let ( let* ) = Result.bind

let validate_request space cap job_id proposal_digest (ctx : Policy.context) =
  match ctx.purpose with
  | None -> Error Error.Invalid_request
  | Some purpose ->
      if Canonical.is_canonical_text (Space.resource_id space)
         && Canonical.is_canonical_text (Capability.subject cap)
         && Canonical.is_canonical_text job_id && Canonical.is_canonical_sha256 proposal_digest
         && Canonical.is_canonical_text purpose
      then Ok purpose
      else Error Error.Invalid_request

let outcome_matches (o : C.outcome) space cap job_id proposal_digest purpose =
  let a = o.o_audit in
  o.status = C.Already_applied && a.operation_id = job_id && a.space_id = Space.resource_id space
  && a.proposal_digest = proposal_digest && a.subject = Capability.subject cap && a.purpose = purpose
  && Outcome.validate_shape o

let recover_cognition_outcome (v : Vault.transactional Vault.t) space (cap : Perm.write Vault.cap) ~job_id ~proposal_digest
    (ctx : Policy.context) : (C.outcome, Error.t) result =
  let cs = match v.commit with Some cs -> cs | None -> invalid_arg "transactional vault without a commit store" in
  let rec_err e = Error.Cognition_recovery e in
  let* () = if Vault.has_policy v then Ok () else Error (rec_err Error.Recovery_policy_unavailable) in
  let* purpose = Result.map_error rec_err (validate_request space cap job_id proposal_digest ctx) in
  let* () = Vault.authorize v space cap ctx in
  let* key =
    Result.map_error
      (fun _ -> rec_err Error.Invalid_request)
      (Identity.key_for_authority ~space_id:(Space.resource_id space) ~subject:(Capability.subject cap) ~purpose ~job_id)
  in
  match cs.recover_cognition key proposal_digest with
  | Ok (Some o) when outcome_matches o space cap job_id proposal_digest purpose ->
      Vault.audit "memory:cognition_recover" (Capability.subject cap) space
        (Printf.sprintf "affected=%d" (List.length o.o_affected_ids));
      Ok o
  | _ -> Error (rec_err Error.Unavailable)
