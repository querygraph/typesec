(** [DecisionReceipt]: the signed claims for one allowed decision, bounded
    in time. Positive-only: only allowed decisions are worth carrying. *)

type t = {
  subject : string;
  action : string;
  resource : string;
  tool_name : string option;  (** the tool the call came through *)
  call_id : string option;  (** binds the receipt to one invocation *)
  issued_at : Time.t;
  expires_at : Time.t;
}

val make : subject:string -> action:string -> resource:string -> now:Time.t -> ttl:Time.span -> t
(** [DecisionReceipt::new]: valid for [ttl] from [now]. Raises
    [Invalid_argument] where chrono's [now + ttl] panics (overflow). *)

val for_tool_call : string -> string option -> t -> t
(** Bind the receipt to the tool call it authorizes. *)

val to_json : t -> string
(** serde_json: [subject, action, resource, tool_name?, call_id?, issued_at,
    expires_at]. *)

val decode : Typesec_serde.Serde_de.reader -> t
