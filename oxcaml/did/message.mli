(** Policy-visible message metadata and envelope references
    ([DidMessageBody], [DidMessageReference]). *)

type reference = { ref_id : string; digest : string }
(** [digest] is the canonical lowercase [sha256:<64 hex>] of the referenced
    signed envelope transcript. *)

type body = {
  action : string;  (** e.g. [ai:infer] *)
  resource : string;
  privacy : string;  (** e.g. [secret] *)
  claims : (string * string) list;  (** a map: sorted by name, unique *)
  reply_to : reference option;
}

val infer_prompt : string -> body
(** [ai:infer] on [resource], privacy [secret]. *)

val agent_message : string -> privacy:string -> body
val agent_delegate : string -> privacy:string -> body

val with_claim : string -> string -> body -> body
(** Insert or replace one claim (a [BTreeMap] insert). *)

val claim : string -> body -> string option

val reference_to_json : reference -> string
val decode_reference : Typesec_serde.Serde_de.reader -> reference
val body_to_json : body -> string
val decode_body : Typesec_serde.Serde_de.reader -> body
