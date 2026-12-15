(** The encrypted, signed DID envelope ([DidEnvelope]) and its canonical v2
    authentication transcripts ([did/auth.rs]).

    The AEAD associated data is the length-framed authenticated header: the
    auth version, id, message type, sender, every recipient, both
    timestamps, the policy-visible body with all claims, the reply binding,
    the TypeDID conversation, the [kid] and the nonce. The signature covers
    that exact header plus the ciphertext. Every framed field is
    [u64 big-endian length || bytes]. *)

val auth_v2 : string
(** ["typesec.did-envelope-auth.v2"], the only accepted version. *)

val prompt_message_type : string
val reply_message_type : string
val typedid_message_type : string

val lifetime_secs : Int64.t
(** [ENVELOPE_LIFETIME_SECS] = 300: senders stamp exactly this; gateways
    reject envelopes that claim longer. *)

type t = {
  auth_version : string;  (** wire ["authVersion"]; [""] when absent *)
  id : string;
  message_type : string;  (** wire ["type"] *)
  from : Did.t;
  to_ : Did.t list;  (** wire ["to"] *)
  created_time : Int64.t;
  expires_time : Int64.t;
  body : Message.body;
  typedid : Typedid.conversation option;
  kid : string;
  nonce : string;  (** hex *)
  ciphertext : string;  (** hex *)
  signature : string;  (** hex *)
}

val associated_data : t -> string
(** The authenticated header (AEAD associated data). *)

val signing_input_from_header : t -> string -> string
val signing_input : t -> string
(** The signature transcript. *)

val reference : t -> Message.reference
(** Stable reference for reply binding: the envelope id and
    [sha256:<hex>] of the reference transcript (which nests the signature
    transcript and adds the signature string). *)

val effective_expires_at : t -> Int64.t
(** The earlier of [expires_time] and the conversation expiry. *)

val to_json : t -> string
(** serde_json, field order as Rust. *)

val decode : Typesec_serde.Serde_de.reader -> t
val of_json : string -> (t, string) result
