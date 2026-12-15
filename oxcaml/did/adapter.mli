(** TypeDID secure-envelope transport adapters ([SecureEnvelopeAdapter]). *)

type t = { protocol : string }

val a2a : t
val acp : t
val band : t
val https : t
val content_type : t -> string
(** ["application/vnd.typedid.envelope+json"]. *)

(** [TypeDidWrapRequest]. *)
type wrap_request = {
  id : string;
  from : Did.t;
  to_ : Did.t;
  conversation_id : string;
  mode : Typedid.mode;
  body : Message.body;
  payload : string;
  local_profiles : Typedid.profile list;
  remote_profiles : Typedid.profile list;
}

val wrap : t -> wrap_request -> Document.resolver -> Keystore.t -> (Envelope.t, Did_error.t) result
(** Negotiate a profile over this protocol, then enforce its obligations
    (action, required claims, payload cap) before sealing. *)
