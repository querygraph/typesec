(** Building envelopes: resolve the recipient's key-agreement key and the
    sender's authentication [kid], bind the AEAD to the authenticated header,
    encrypt, then sign ([DidEnvelope::prompt] / [reply] / [typedid] /
    [typedid_reply]). Envelopes live {!Envelope.lifetime_secs} from now. *)

val prompt :
  string -> from:Did.t -> to_:Did.t -> Message.body -> string -> Document.resolver -> Keystore.t ->
  (Envelope.t, Did_error.t) result
(** [prompt id ~from ~to_ body plaintext resolver keys]. *)

val typedid :
  string -> from:Did.t -> to_:Did.t -> Message.body -> Typedid.conversation -> string -> Document.resolver ->
  Keystore.t -> (Envelope.t, Did_error.t) result

(** [DidReplyBinding]: the prompt context a reply is bound to. *)
type reply_binding = { prompt_body : Message.body; prompt_ref : Message.reference }

val binding_for_prompt : Gateway.verified_prompt -> reply_binding
val reply_body : Gateway.verified_prompt -> Message.body
(** [DidMessageBody::reply_to_prompt]. *)

val reply :
  Did.t -> from:Did.t -> to_:Did.t -> reply_binding -> string -> Document.resolver -> Keystore.t ->
  (Envelope.t, Did_error.t) result
(** [reply reply_did ...]: the envelope id is [reply_did]; the body copies
    the prompt's metadata and references the prompt. *)

val typedid_reply :
  string -> from:Did.t -> to_:Did.t -> Gateway.verified_message -> string -> Document.resolver -> Keystore.t ->
  (Envelope.t, Did_error.t) result
(** A [request_reply] TypeDID envelope bound to a verified request. *)

(** Deterministic sealing for fixtures and cross-implementation tests: the
    caller supplies the clock and the 12-byte nonce. Never reuse a nonce
    with the same key pair in real traffic. *)
module Testing : sig
  val seal_at :
    now:Int64.t -> nonce:string -> id:string -> message_type:string -> from:Did.t -> to_:Did.t ->
    Message.body -> Typedid.conversation option -> string -> Document.resolver -> Keystore.t ->
    (Envelope.t, Did_error.t) result
end
