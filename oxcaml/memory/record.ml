(* Memory content, provenance, drafts and the at-rest stored record
   (`record.rs`), with their serde JSON forms.

   The library facade ([typesec_memory.mli]) makes [stored] abstract, so
   ordinary callers cannot read [content] or set [governed_source_scope];
   the JSON codec below is the trusted persistence surface, exactly like the
   Rust record serde. *)

open Typesec

type content = { text : string; attributes : (string * Json.t) list (* a sorted serde_json map *) }

let text t = { text = t; attributes = [] }

type entity = { name : string; entity_kind : string }

let entity name kind = { name; entity_kind = kind }

type provenance =
  | Envelope of { envelope_id : string }
  | Operator
  | Guarded_tool of { tool : string; call_id : string option }
  | Conversation
  | Model_text
  | Cognition of {
      job_id : string;
      source_ids : Space.id list;
      source_digest : string;
      algorithm : string;
      algorithm_version : string;
    }

(* Every source is born [Internal]; callers may override per draft. *)
let default_label (_ : provenance) = Label.Internal

(* Raw model text is the poisoning vector: born quarantined. *)
let is_untrusted = function Model_text -> true | _ -> false

type draft = {
  kind : Space.kind;
  content : content;
  provenance : provenance;
  label : Label.t option;
  entities : entity list;
  valid_from : Time.t option;
  expires_at : Time.t option;
  purposes : string list;
}

let draft kind content provenance =
  { kind; content; provenance; label = None; entities = []; valid_from = None; expires_at = None; purposes = [] }

let with_label label d = { d with label = Some label }
let with_entities es d = { d with entities = d.entities @ es }
let valid_from at d = { d with valid_from = Some at }
let expires_at at d = { d with expires_at = Some at }
let for_purposes ps d = { d with purposes = d.purposes @ ps }
let content_text d = d.content.text

type stored = {
  id : Space.id;
  space_id : string;
  kind : Space.kind;
  label : Label.t;
  quarantined : bool;
  entities : entity list;
  provenance : provenance;
  governed_source_scope : Scope.t option;
  observed_at : Time.t;
  valid_from : Time.t;
  invalid_at : Time.t option;
  expires_at : Time.t option;
  purposes : string list;
  content : content;
}

(* Bi-temporal validity: it had become true and was not yet invalidated. *)
let is_valid_at (r : stored) at = Time.le r.valid_from at && match r.invalid_at with None -> true | Some e -> Time.lt at e
let is_expired_at (r : stored) at = match r.expires_at with Some d -> Time.le d at | None -> false

let assemble ~id ~space_id ~kind ~label ~quarantined ~entities ~provenance ~governed_source_scope ~observed_at
    ~valid_from ~expires_at ~purposes ~content : stored =
  { id; space_id; kind; label; quarantined; entities; provenance; governed_source_scope; observed_at; valid_from;
    invalid_at = None; expires_at; purposes; content }

(* Read-only views (the Rust [pub] fields); content stays private. *)
let id (r : stored) = r.id
let space_id (r : stored) = r.space_id
let kind (r : stored) = r.kind
let label (r : stored) = r.label
let quarantined (r : stored) = r.quarantined
let entities (r : stored) = r.entities
let provenance (r : stored) = r.provenance
let governed_source_scope (r : stored) = r.governed_source_scope
let observed_at (r : stored) = r.observed_at
let valid_from_of (r : stored) = r.valid_from
let invalid_at (r : stored) = r.invalid_at
let expires_at_of (r : stored) = r.expires_at
let purposes (r : stored) = r.purposes
let with_invalid_at at (r : stored) = { r with invalid_at = at }
let draft_kind (d : draft) = d.kind
let draft_provenance (d : draft) = d.provenance
let draft_label (d : draft) = d.label
let draft_entities (d : draft) = d.entities
let draft_purposes (d : draft) = d.purposes

(* ---- serde ------------------------------------------------------------- *)

let content_to_json c =
  Json.Object ((("text", Json.String c.text) :: if c.attributes = [] then [] else [ ("attributes", Json.Object c.attributes) ]))

let content_of_json v =
  let fs = Serde.fields ~deny_unknown:true ~known:[ "text"; "attributes" ] "MemoryContent" v in
  { text = Serde.req fs "text" Serde.string;
    attributes =
      Serde.with_default fs "attributes" [] (function Json.Object a -> a | _ -> Serde.fail "invalid type: expected a map") }

let entity_to_json e = Json.Object [ ("name", Json.String e.name); ("kind", Json.String e.entity_kind) ]

let entity_of_json v =
  let fs = Serde.fields ~deny_unknown:true ~known:[ "name"; "kind" ] "EntityRef" v in
  { name = Serde.req fs "name" Serde.string; entity_kind = Serde.req fs "kind" Serde.string }

let provenance_to_json p =
  let tag s rest = Json.Object (("source", Json.String s) :: rest) in
  match p with
  | Envelope { envelope_id } -> tag "envelope" [ ("envelope_id", Json.String envelope_id) ]
  | Operator -> tag "operator" []
  | Guarded_tool { tool; call_id } -> tag "guarded_tool" [ ("tool", Json.String tool); ("call_id", Json.opt_string call_id) ]
  | Conversation -> tag "conversation" []
  | Model_text -> tag "model_text" []
  | Cognition { job_id; source_ids; source_digest; algorithm; algorithm_version } ->
      tag "cognition"
        [ ("job_id", Json.String job_id); ("source_ids", Serde.strings source_ids);
          ("source_digest", Json.String source_digest); ("algorithm", Json.String algorithm);
          ("algorithm_version", Json.String algorithm_version) ]

let provenance_of_json v =
  let source = match v with Json.Object fs -> Serde.req fs "source" Serde.string | _ -> Serde.fail "invalid type: expected internally tagged enum Provenance" in
  let known extra = Serde.fields ~deny_unknown:true ~known:("source" :: extra) "Provenance" v in
  match source with
  | "envelope" -> let fs = known [ "envelope_id" ] in Envelope { envelope_id = Serde.req fs "envelope_id" Serde.string }
  | "operator" -> ignore (known []); Operator
  | "guarded_tool" ->
      let fs = known [ "tool"; "call_id" ] in
      Guarded_tool { tool = Serde.req fs "tool" Serde.string; call_id = Serde.opt fs "call_id" Serde.string }
  | "conversation" -> ignore (known []); Conversation
  | "model_text" -> ignore (known []); Model_text
  | "cognition" ->
      let fs = known [ "job_id"; "source_ids"; "source_digest"; "algorithm"; "algorithm_version" ] in
      Cognition
        { job_id = Serde.req fs "job_id" Serde.string; source_ids = Serde.req fs "source_ids" (Serde.list Serde.string);
          source_digest = Serde.req fs "source_digest" Serde.string; algorithm = Serde.req fs "algorithm" Serde.string;
          algorithm_version = Serde.req fs "algorithm_version" Serde.string }
  | other -> Serde.fail "unknown variant `%s`" other

let kind_to_json k = Json.String (Space.kind_name k)
let kind_of_json = Serde.variant Space.kinds
let label_of_json = Serde.variant [ ("public", Label.Public); ("internal", Label.Internal); ("sensitive", Label.Sensitive); ("secret", Label.Secret) ]
let time_opt = Serde.opt_enc Time.to_json

let draft_to_json (d : draft) =
  Json.Object
    [ ("kind", kind_to_json d.kind); ("content", content_to_json d.content); ("provenance", provenance_to_json d.provenance);
      ("label", Serde.opt_enc Label.to_json d.label); ("entities", Serde.list_enc entity_to_json d.entities);
      ("valid_from", time_opt d.valid_from); ("expires_at", time_opt d.expires_at); ("purposes", Serde.strings d.purposes) ]

let draft_of_json v : draft =
  let fs =
    Serde.fields ~deny_unknown:true
      ~known:[ "kind"; "content"; "provenance"; "label"; "entities"; "valid_from"; "expires_at"; "purposes" ] "MemoryDraft" v
  in
  { kind = Serde.req fs "kind" kind_of_json; content = Serde.req fs "content" content_of_json;
    provenance = Serde.req fs "provenance" provenance_of_json; label = Serde.opt fs "label" label_of_json;
    entities = Serde.req fs "entities" (Serde.list entity_of_json); valid_from = Serde.opt fs "valid_from" Serde.time;
    expires_at = Serde.opt fs "expires_at" Serde.time; purposes = Serde.req fs "purposes" (Serde.list Serde.string) }

let stored_to_json (r : stored) =
  Json.Object
    ([ ("id", Json.String r.id); ("space_id", Json.String r.space_id); ("kind", kind_to_json r.kind);
       ("label", Label.to_json r.label); ("quarantined", Json.Bool r.quarantined);
       ("entities", Serde.list_enc entity_to_json r.entities); ("provenance", provenance_to_json r.provenance) ]
    @ (match r.governed_source_scope with None -> [] | Some s -> [ ("governed_source_scope", Json.String (Scope.to_string s)) ])
    @ [ ("observed_at", Time.to_json r.observed_at); ("valid_from", Time.to_json r.valid_from);
        ("invalid_at", time_opt r.invalid_at); ("expires_at", time_opt r.expires_at);
        ("purposes", Serde.strings r.purposes); ("content", content_to_json r.content) ])

let scope_of_json v =
  match Scope.of_digest (Serde.string v) with Ok s -> s | Error e -> Serde.fail "%s" (Scope.error_to_string e)

let stored_of_json v : stored =
  let fs = Serde.fields ~known:[] "StoredRecord" v in
  { id = Serde.req fs "id" Serde.string; space_id = Serde.req fs "space_id" Serde.string;
    kind = Serde.req fs "kind" kind_of_json; label = Serde.req fs "label" label_of_json;
    quarantined = Serde.req fs "quarantined" Serde.bool; entities = Serde.req fs "entities" (Serde.list entity_of_json);
    provenance = Serde.req fs "provenance" provenance_of_json;
    governed_source_scope = Serde.opt fs "governed_source_scope" scope_of_json;
    observed_at = Serde.req fs "observed_at" Serde.time; valid_from = Serde.req fs "valid_from" Serde.time;
    invalid_at = Serde.opt fs "invalid_at" Serde.time; expires_at = Serde.opt fs "expires_at" Serde.time;
    purposes = Serde.req fs "purposes" (Serde.list Serde.string); content = Serde.req fs "content" content_of_json }
