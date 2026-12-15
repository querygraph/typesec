(* Query, result and plan types for the vault (`vault/types.rs`). *)

open Typesec

type recall_query = {
  kind : Space.kind option;
  entity : string option;
  text_contains : string option;
  valid_at : Time.t option;
  include_quarantined : bool;
  limit : int option;
}

let all = { kind = None; entity = None; text_contains = None; valid_at = None; include_quarantined = false; limit = None }
let text needle = { all with text_contains = Some needle }

let to_store_query (q : recall_query) space_id purposes : Store.query =
  { space_id = Some space_id; kind = q.kind; max_label = None; valid_at = q.valid_at; entity = q.entity;
    text_contains = q.text_contains; any_purpose = purposes; include_quarantined = q.include_quarantined;
    include_invalidated = false; limit = q.limit }

type recalled = {
  id : Space.id;
  kind : Space.kind;
  label : Label.t;
  content : Record.content;
  entities : Record.entity list;
  provenance : Record.provenance;
  valid_from : Time.t;
}

let recalled_of_record (r : Record.stored) : recalled =
  { id = r.id; kind = r.kind; label = r.label; content = r.content; entities = r.entities; provenance = r.provenance;
    valid_from = r.valid_from }

type redacted = { r_id : Space.id; r_kind : Space.kind; r_label : Label.t; r_entities : Record.entity list }

let redacted_of_record (r : Record.stored) = { r_id = r.id; r_kind = r.kind; r_label = r.label; r_entities = r.entities }

(* A recall at clearance ['l]: the phantom keeps recalls at different
   ceilings apart, as Rust's [Recall<L>]. *)
type 'l recall = { hits : recalled list; redacted : redacted list; ceiling : Label.t }

let has_redactions r = r.redacted <> []

type forget_selector = Ids of Space.id list | Matching of recall_query
type tombstone = { forgotten : Space.id list; at : Time.t }

type step =
  | Supersede of { superseded : Space.id list; replacement : Record.draft }
  | Invalidate of { ids : Space.id list }

type plan = { steps : step list }

let empty_plan = { steps = [] }
let then_ step (p : plan) = { steps = p.steps @ [ step ] }

type report = { invalidated : Space.id list; created : Space.id list }

let step_to_json = function
  | Supersede { superseded; replacement } ->
      Json.Object
        [ ("Supersede", Json.Object [ ("superseded", Serde.strings superseded); ("replacement", Record.draft_to_json replacement) ]) ]
  | Invalidate { ids } -> Json.Object [ ("Invalidate", Json.Object [ ("ids", Serde.strings ids) ]) ]

let step_of_json v =
  match Serde.tagged v with
  | "Supersede", body ->
      let fs = Serde.fields ~deny_unknown:true ~known:[ "superseded"; "replacement" ] "Supersede" body in
      Supersede
        { superseded = Serde.req fs "superseded" (Serde.list Serde.string);
          replacement = Serde.req fs "replacement" Record.draft_of_json }
  | "Invalidate", body ->
      let fs = Serde.fields ~deny_unknown:true ~known:[ "ids" ] "Invalidate" body in
      Invalidate { ids = Serde.req fs "ids" (Serde.list Serde.string) }
  | other, _ -> Serde.fail "unknown variant `%s`" other

let plan_to_json p = Json.Object [ ("steps", Serde.list_enc step_to_json p.steps) ]

let plan_of_json v =
  let fs = Serde.fields ~deny_unknown:true ~known:[ "steps" ] "ConsolidationPlan" v in
  { steps = Serde.req fs "steps" (Serde.list step_of_json) }

let step_targets = function Supersede { superseded; _ } -> superseded | Invalidate { ids } -> ids
