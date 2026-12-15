(* One authorized, internally consistent cognition-read snapshot
   (`cognition/input.rs`). The memories and the manifest come from the same
   loaded record values. Abstract in the facade: only the vault builds one. *)

open Typesec

type t = { memories : Vault_types.recalled list; manifest : Cognition_types.manifest; governed_source_scope : Scope.t option }

let memories t = t.memories
let manifest t = t.manifest
let governed_source_scope t = t.governed_source_scope
let into_parts t = (t.memories, t.manifest)
let ( let* ) = Result.bind

let input_for_scope (v : 'k Vault.t) space (cap : Perm.read Vault.cap) ids (ctx : Policy.context) ceiling scope =
  let* () = Vault.authorize v space cap ctx in
  let* purpose = Error.of_apply (Validate.required_purpose ctx) in
  let* records = Validate.load_sources v space ids purpose (Time.now ()) in
  let* () = Error.of_apply (Validate.validate_source_scope records scope) in
  match List.find_opt (fun (r : Record.stored) -> not (Label.le r.label ceiling)) records with
  | Some r -> Error (Error.Above_ceiling { id = r.id; label = Label.name r.label; ceiling = Label.name ceiling })
  | None ->
      let manifest = Digest.source_manifest records in
      let memories = List.map Vault_types.recalled_of_record records in
      Vault.audit "memory:cognition_read" (Capability.subject cap) space
        (Printf.sprintf "ceiling=%s sources=%d governed=%b" (Label.name ceiling) (List.length records) (scope <> None));
      Ok { memories; manifest; governed_source_scope = scope }

(* Purpose, policy, validity, retention, quarantine, space and clearance are
   checked before any content leaves the vault. *)
let cognition_input_at v space cap ids ctx ceiling = input_for_scope v space cap ids ctx ceiling None
let governed_cognition_input_at v space cap ids ctx ceiling scope = input_for_scope v space cap ids ctx ceiling (Some scope)
