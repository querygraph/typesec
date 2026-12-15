(* `CognitionProposal` (`extract.rs`, `extract/proposal_debug.rs`): the
   versioned, inert output of an external cognition job. It has no store
   handle; a bound proposal enters memory only through
   [Vault.apply_cognition]. *)

open Typesec

type t = {
  schema_version : int;
  effect_ : Cognition_types.effect_;
  job_id : string;
  input_snapshot : string;
  source_digest : string;
  algorithm : string;
  algorithm_version : string;
  source_ids : Space.id list;
  joined_label : Label.t;
  drafts : Record.draft list;
  plan : Vault_types.plan;
  evidence : string list;
  created_at : Time.t;
  binding : Cognition_types.binding option;
}

(* Bound proposals use schema 4; 1 is a transient, unbound builder epoch. *)
let schema_version = 4
let min_schema_version = 1

let create ~job_id ~input_snapshot ~source_digest ~algorithm ~algorithm_version ~source_ids ~joined_label : t =
  { schema_version = min_schema_version; effect_ = Cognition_types.Mutated; job_id; input_snapshot; source_digest; algorithm;
    algorithm_version; source_ids; joined_label; drafts = []; plan = Vault_types.empty_plan; evidence = [];
    created_at = Time.now (); binding = None }

let with_drafts drafts p = { p with drafts }
let with_plan plan p = { p with plan }
let with_effect effect_ p = { p with effect_ }

let with_binding binding p =
  { p with binding = Some binding; schema_version = (if p.schema_version = min_schema_version then schema_version else p.schema_version) }

(* Struct field order; the canonical digest substitutes the epoch time and
   the sorted binding projection. *)
let fields ?(created_at : Time.t option) ?(canonical_binding = false) (p : t) =
  [ ("schema_version", Serde.uint_enc p.schema_version); ("effect", Cognition_types.effect_to_json p.effect_);
    ("job_id", Json.String p.job_id); ("input_snapshot", Json.String p.input_snapshot);
    ("source_digest", Json.String p.source_digest); ("algorithm", Json.String p.algorithm);
    ("algorithm_version", Json.String p.algorithm_version); ("source_ids", Serde.strings p.source_ids);
    ("joined_label", Label.to_json p.joined_label); ("drafts", Serde.list_enc Record.draft_to_json p.drafts);
    ("plan", Vault_types.plan_to_json p.plan); ("evidence", Serde.strings p.evidence);
    ("created_at", Time.to_json (Option.value created_at ~default:p.created_at)) ]
  @
  match p.binding with
  | None -> []
  | Some b ->
      let projection = if canonical_binding then Some (Canonical.projection b.effective_projection) else None in
      [ ("binding", Cognition_types.binding_to_json ?projection b) ]

let to_json p = Json.Object (fields p)

let known =
  [ "schema_version"; "effect"; "job_id"; "input_snapshot"; "source_digest"; "algorithm"; "algorithm_version"; "source_ids";
    "joined_label"; "drafts"; "plan"; "evidence"; "created_at"; "binding" ]

let of_json v : t =
  let fs = Serde.fields ~deny_unknown:true ~known "CognitionProposal" v in
  let s k = Serde.req fs k Serde.string in
  { schema_version = Serde.req fs "schema_version" Serde.u32; effect_ = Serde.req fs "effect" Cognition_types.effect_of_json;
    job_id = s "job_id"; input_snapshot = s "input_snapshot"; source_digest = s "source_digest"; algorithm = s "algorithm";
    algorithm_version = s "algorithm_version"; source_ids = Serde.req fs "source_ids" (Serde.list Serde.string);
    joined_label = Serde.req fs "joined_label" Record.label_of_json;
    drafts = Serde.req fs "drafts" (Serde.list Record.draft_of_json); plan = Serde.req fs "plan" Vault_types.plan_of_json;
    evidence = Serde.req fs "evidence" (Serde.list Serde.string); created_at = Serde.req fs "created_at" Serde.time;
    binding = Serde.opt fs "binding" Cognition_types.binding_of_json }

(* The redacted `Debug` form: schema, label, counts and binding presence,
   never proposal strings or plaintext. *)
let debug (p : t) =
  Printf.sprintf
    "CognitionProposal { schema_version: %d, effect: %s, source_id_count: %d, joined_label: %s, draft_count: %d, \
     plan_step_count: %d, evidence_count: %d, has_binding: %b }"
    p.schema_version
    (match p.effect_ with Cognition_types.Mutated -> "Mutated" | No_change -> "NoChange")
    (List.length p.source_ids)
    (String.capitalize_ascii (Label.name p.joined_label))
    (List.length p.drafts) (List.length p.plan.steps) (List.length p.evidence) (p.binding <> None)
