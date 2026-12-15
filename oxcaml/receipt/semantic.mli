(** [SemanticDecisionReceipt]: positive-only signed claims bound to one
    immutable semantic model version. The type is private: a value is
    validated by {!make} or by verification, never assembled by hand. *)

type action =
  | Publish_model
  | Consume_model
  | Access_field
  | Execute_metric
  | Execute_semantic_query
  | Access_ai_context

val all_actions : action list
val action_name : action -> string
(** The kebab-case wire name, e.g. ["execute-semantic-query"]. *)

type t = private {
  subject : string;
  action : action;
  resource : string;
  model_id : string;
  model_version : Int64.t;  (** a [u64], read as unsigned *)
  artifact_hash : string;
  policy_hash : string;
  physical_binding_hash : string option;
  issued_at : Time.t;
  expires_at : Time.t;
}

val make :
  subject:string ->
  action:action ->
  resource:string ->
  model_id:string ->
  model_version:Int64.t ->
  artifact_hash:string ->
  policy_hash:string ->
  physical_binding_hash:string option ->
  now:Time.t ->
  ttl:Time.span ->
  (t, Receipt_error.t) result

val validate : t -> (unit, Receipt_error.t) result
(** Non-blank identities, a positive version, lowercase [sha256:] hashes,
    expiry after issuance. *)

val to_json : t -> string
val decode : Typesec_serde.Serde_de.reader -> t
(** Strict ([deny_unknown_fields]); does not validate. *)
