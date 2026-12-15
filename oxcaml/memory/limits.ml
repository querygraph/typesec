(* Fixed safety budgets for governed cognition (`cognition/limits.rs`). *)

open Typesec

let max_source_count = 4_096
let max_source_bytes = 4 * 1024 * 1024
let max_proposal_bytes = 16 * 1024 * 1024
let max_identity_bytes = Canonical.max_identity_bytes
let max_projection_fields = Cognition_types.max_projection_fields
let max_mutations = 4_096
let max_algorithm_bytes = 256
let max_evidence_items = 4_096

(* `mem-cog-` plus 64 hex digits. *)
let output_id_prefix = "mem-cog-"
let output_id_bytes = String.length output_id_prefix + 64

let enforce allowed limit = if allowed then Ok () else Error (Error.Limit_exceeded limit)
let ( let* ) = Result.bind
let id_bytes ids = List.fold_left (fun acc id -> acc + String.length id) 0 ids

let validate_projection_count n = enforce (n <= max_projection_fields) "effective projection"

let replacements (p : Proposal.t) =
  List.length (List.filter (function Vault_types.Supersede _ -> true | _ -> false) p.plan.steps)

let output_count (p : Proposal.t) = List.length p.drafts + replacements p

(* Rust's [checked_add]/[checked_mul] over non-negative [usize]: an
   overflowing product or sum is [None], never a wrapped (negative) value
   that would slip under a limit. *)
let checked_add a b = if a > max_int - b then None else Some (a + b)
let checked_mul a b = if a <> 0 && b > max_int / a then None else Some (a * b)
let within limit name = function Some n -> enforce (n <= limit) name | None -> Error (Error.Limit_exceeded name)

let validate_lineage_dimensions ~source_count ~source_id_bytes ~output_count =
  let* () = within max_mutations "lineage reference count" (checked_mul source_count output_count) in
  within max_source_bytes "lineage bytes" (checked_mul source_id_bytes output_count)

let validate_prepared_expansion (p : Proposal.t) outputs =
  let source_id_bytes = id_bytes p.source_ids in
  let* () = enforce (source_id_bytes <= max_source_bytes) "source id bytes" in
  let* () = validate_lineage_dimensions ~source_count:(List.length p.source_ids) ~source_id_bytes ~output_count:outputs in
  let target_bytes = id_bytes (List.concat_map Vault_types.step_targets p.plan.steps) in
  enforce (target_bytes + (outputs * output_id_bytes) <= max_source_bytes) "affected id bytes"

let validate_proposal_dimensions (p : Proposal.t) =
  let* () = enforce (List.length p.source_ids <= max_source_count) "source count" in
  let* () = enforce (String.length p.job_id <= max_identity_bytes) "job identity" in
  let* () =
    enforce
      (String.length p.algorithm <= max_algorithm_bytes && String.length p.algorithm_version <= max_algorithm_bytes)
      "algorithm identity"
  in
  let* () = enforce (List.length p.evidence <= max_evidence_items) "evidence count" in
  let* () = enforce (List.length p.plan.steps <= max_mutations) "plan step count" in
  let outputs = output_count p in
  let* () = enforce (outputs <= max_mutations) "mutation count" in
  let targets = List.fold_left (fun acc s -> acc + List.length (Vault_types.step_targets s)) 0 p.plan.steps in
  let* () = enforce (targets <= max_mutations) "mutation target count" in
  let* () = enforce (outputs + targets <= max_mutations) "mutation count" in
  validate_prepared_expansion p outputs

let affected_ids_within_byte_budget ids = id_bytes ids <= max_source_bytes
let validate_affected_id_budget ids = enforce (affected_ids_within_byte_budget ids) "affected id bytes"

(* The full record projection an authorized cognition read clones. *)
let authorized_source_projection (r : Record.stored) =
  Json.Object
    ([ ("id", Json.String r.id); ("kind", Record.kind_to_json r.kind); ("label", Label.to_json r.label);
       ("content", Record.content_to_json r.content); ("entities", Serde.list_enc Record.entity_to_json r.entities);
       ("provenance", Record.provenance_to_json r.provenance) ]
    @ (match r.governed_source_scope with
       | None -> []
       | Some s -> [ ("governedSourceScope", Json.String (Scope.to_string s)) ])
    @ [ ("validFrom", Time.to_json r.valid_from) ])

let authorized_source_projection_bytes r = String.length (Json.to_string (authorized_source_projection r))

(* `CognitionSourceBudget`: failed additions never advance the budget. *)
type budget = { mutable count : int; mutable bytes : int }

let new_budget () = { count = 0; bytes = 0 }
let budget_with_usage ~count ~bytes = { count; bytes }
let budget_usage b = (b.count, b.bytes)

let try_add b ~id ~text =
  let* count = Option.to_result ~none:(Error.Limit_exceeded "source count") (checked_add b.count 1) in
  let* () = enforce (count <= max_source_count) "source count" in
  let* bytes =
    Option.to_result ~none:(Error.Limit_exceeded "source bytes")
      (Option.bind (checked_add b.bytes (String.length id)) (fun n -> checked_add n (String.length text)))
  in
  let* () = enforce (bytes <= max_source_bytes) "source bytes" in
  b.count <- count;
  b.bytes <- bytes;
  Ok ()

let try_add_record b (r : Record.stored) =
  let* count = Option.to_result ~none:(Error.Limit_exceeded "source count") (checked_add b.count 1) in
  let* () = enforce (count <= max_source_count) "source count" in
  let* () = enforce (b.bytes <= max_source_bytes) "source bytes" in
  let written = authorized_source_projection_bytes r in
  let* () = enforce (written <= max_source_bytes - b.bytes) "source bytes" in
  b.count <- count;
  b.bytes <- b.bytes + written;
  Ok ()
