(** Envelope-verifying gateways and the verified-message types they alone
    construct ([did/gateway.rs], [did/context.rs]).

    [open_prompt] / [open_message] check, in order: the auth version, that
    the gateway's DID is a recipient, canonical lowercase hex for the
    signature, nonce and ciphertext (a re-cased signature would otherwise
    verify under a fresh replay key), a lifetime of at most
    {!Envelope.lifetime_secs}, expiry, future dating beyond 300 s of clock
    skew, the signature over the v2 transcript with the sender's [kid], the
    message type (and, with {!with_profiles}, the offered profile's mode,
    transport, action and required claims) — all before key agreement or
    replay-store use — then decryption with each advertised sender
    agreement key, and finally the replay claim (keyed by the signature). *)

type verified_prompt
(** [VerifiedDidPrompt]: abstract; only {!open_prompt} makes one. *)

val prompt_subject : verified_prompt -> Did.t
val prompt_ref : verified_prompt -> Message.reference
val prompt_body : verified_prompt -> Message.body
val prompt_resource : verified_prompt -> Typesec.Resource.generic Typesec.Resource.t

val prompt :
  verified_prompt -> (Typesec.Secure_value.sensitive, string, Typesec.Resource.generic) Typesec.Secure_value.t
(** The decrypted prompt, labeled [Sensitive]. *)

val prompt_expires_at : verified_prompt -> Int64.t

type verified_message
(** [VerifiedTypeDidMessage]: abstract; only {!open_message} makes one. *)

val subject : verified_message -> Did.t
val message_ref : verified_message -> Message.reference
val body : verified_message -> Message.body
val conversation : verified_message -> Typedid.conversation
val resource : verified_message -> Typesec.Resource.generic Typesec.Resource.t

val payload :
  verified_message -> (Typesec.Secure_value.sensitive, string, Typesec.Resource.generic) Typesec.Secure_value.t

val effective_expires_at : verified_message -> Int64.t

(** [TypeDidAttestation]: audit-safe evidence (no plaintext, no signature). *)
type attestation = {
  a_subject : Did.t;
  envelope_id : string;
  envelope_digest : string;
  a_action : string;
  a_resource : string;
  a_privacy : string;
  a_claims : (string * string) list;
  conversation_id : string;
  protocol : string;
  mode : Typedid.mode;
  profile : string;
  expires_at : Int64.t option;
}

val attestation : verified_message -> attestation
val attestation_to_json : attestation -> string

(** [VerifiedTypeDidContext]: policy context readable only from a verified
    message. *)
module Context : sig
  type t

  val subject : t -> Did.t
  val claims : t -> (string * string) list
  val claim : t -> string -> string option
  val purpose : t -> string option
  val request_digest : t -> string
  val action : t -> string
  val resource : t -> string
  val privacy : t -> string
  val effective_expires_at : t -> Int64.t
  val attestation : t -> attestation
end

val verified_context : verified_message -> Context.t

(** {1 Gateways} *)

type did_gateway

val did_gateway : Document.resolver -> Keystore.t -> Did.t -> did_gateway
(** With a fresh {!Replay.in_memory} store. *)

val with_replay_store : Replay.t -> did_gateway -> did_gateway
val open_prompt : did_gateway -> Envelope.t -> (verified_prompt, Did_error.t) result
(** Prompt and reply envelopes; the plaintext must be UTF-8. *)

type typedid_gateway

val typedid_gateway : Document.resolver -> Keystore.t -> Did.t -> typedid_gateway
val typedid_with_replay_store : Replay.t -> typedid_gateway -> typedid_gateway

val with_profiles : Typedid.profile list -> typedid_gateway -> typedid_gateway
(** Hold every received message to one of these offered profiles. *)

val open_message : typedid_gateway -> Envelope.t -> (verified_message, Did_error.t) result
