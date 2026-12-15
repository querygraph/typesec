(* Governed, transactional application of cognition proposals
   (`cognition/apply.rs`) and the source manifest a job must echo. *)

open Typesec
module C = Cognition_types

let ( let* ) = Result.bind

let source_manifest_for_scope (v : 'k Vault.t) space (cap : Perm.read Vault.cap) ids (ctx : Policy.context) scope =
  let* () = Vault.authorize v space cap ctx in
  let* purpose = Error.of_apply (Validate.required_purpose ctx) in
  let* records = Validate.load_sources v space ids purpose (Time.now ()) in
  let* () = Error.of_apply (Validate.validate_source_scope records scope) in
  Ok (Digest.source_manifest records)

(* Content is hashed inside the vault and never returned. *)
let cognition_source_manifest v space cap ids ctx = source_manifest_for_scope v space cap ids ctx None

let governed_cognition_source_manifest v space cap ids ctx scope = source_manifest_for_scope v space cap ids ctx (Some scope)

let apply_cognition_with_clock (v : Vault.transactional Vault.t) space (cap : Perm.write Vault.cap) (p : Proposal.t)
    (ctx : Policy.context) (clock : unit -> Time.t) : (C.outcome, Error.t) result =
  let cs = match v.commit with Some cs -> cs | None -> invalid_arg "transactional vault without a commit store" in
  let* () = if Vault.has_policy v then Ok () else Error (Error.Cognition Error.Policy_unavailable) in
  let* verifier = Option.to_result ~none:(Error.Cognition Error.Authority_verifier_unavailable) v.cognition_authority in
  let* proposal_digest = Error.of_apply (Validate.validate_proposal_for_application p) in
  let* binding = Option.to_result ~none:(Error.Cognition Error.Missing_binding) p.binding in
  let* _ = Error.of_apply (C.validate_binding binding) in
  let* purpose = Error.of_apply (Validate.required_purpose ctx) in
  let* () = Error.of_apply (Validate.validate_request_binding space cap p binding purpose) in
  let* () = Vault.authorize v space cap ctx in
  let* authority = Result.map_error (fun _ -> Error.Cognition Error.Authority) (verifier.revalidate binding ctx) in
  let* () = Error.of_apply (Validate.validate_authority p binding authority) in
  let authority_revalidated_at = clock () in
  let* identity = Error.of_apply (Identity.from_validated space p binding proposal_digest) in
  let* recovered = Error.of_commit (cs.recover_cognition identity.key identity.proposal_digest) in
  match recovered with
  | Some o ->
      let* () = Error.of_commit (Outcome.validate_preflight o identity) in
      Ok o
  | None ->
      let now = clock () in
      let* sources = Validate.load_sources v space p.source_ids purpose now in
      let* () = Error.of_apply (Validate.validate_source_scope sources binding.governed_source_scope) in
      let manifest = Digest.source_manifest sources in
      if manifest.digest <> binding.source_manifest_digest || manifest.digest <> p.source_digest then
        Error (Error.Cognition Error.Source_manifest_mismatch)
      else if manifest.joined_label <> p.joined_label then Error (Error.Cognition Error.Joined_label_mismatch)
      else
        let* prepared =
          Error.of_apply (Prepare.prepare_commit space p binding authority authority_revalidated_at sources manifest identity now)
        in
        let prepared_audit = Prepared.audit prepared in
        let* o = Error.of_commit (cs.commit_cognition prepared) in
        let* () = Error.of_commit (Outcome.validate_commit o identity prepared_audit) in
        Ok o

(* Revalidate and atomically commit one inert proposal. Policy and the
   authority verifier are mandatory; there is no sequential fallback. *)
let apply_cognition v space cap p ctx = apply_cognition_with_clock v space cap p ctx Time.now

(* ---- proposal ingress and identity ------------------------------------- *)

(* Decode one untrusted JSON proposal behind the raw-body budget; only the
   current bound epoch is accepted. *)
let proposal_of_json_string (bytes : string) : (Proposal.t, Error.apply) result =
  if String.length bytes > Limits.max_proposal_bytes then Error (Error.Limit_exceeded "proposal bytes")
  else
    match Serde.of_string Proposal.of_json bytes with
    | Error _ -> Error (Error.Serialization "invalid proposal JSON")
    | Ok (p : Proposal.t) ->
        if p.schema_version <> Proposal.schema_version then Error (Error.Unsupported_schema p.schema_version)
        else
          let* () = Validate.validate_decoded_proposal p in
          let* () = match p.binding with Some b -> Result.map ignore (C.validate_binding b) | None -> Ok () in
          Ok p

(* Domain-separated canonical digest used for durable proposal identity. *)
let proposal_canonical_digest (p : Proposal.t) =
  let* digest = Validate.validate_proposal_identity p in
  let* () = match p.binding with Some b -> Result.map ignore (C.validate_binding b) | None -> Ok () in
  Ok digest

let binding_canonical_digest (b : C.binding) =
  let* projection = C.validate_binding b in
  Ok (Digest.binding_digest_with_projection b projection)

let source_precondition_for_record (r : Record.stored) = Digest.source_precondition r
