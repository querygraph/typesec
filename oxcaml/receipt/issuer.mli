(** [ReceiptIssuer]: mints [base64url(claims).base64url(signature)] tokens
    for allowed decisions with an Ed25519 key. Positive-only: these are the
    only mint paths. *)

type t

val create : Typesec_crypto.Ed25519.secret_key -> t
val of_seed : string -> t option
(** [SigningKey::from_bytes]: [None] unless the seed is 32 bytes. *)

val verifying_key : t -> Typesec_crypto.Ed25519.public_key
(** The key downstream services pin. *)

val issue : t -> Decision.t -> string

val issue_cognition : t -> Cognition.t -> now:Time.t -> (string, Receipt_error.t) result
(** Sign a currently valid cognition receipt. [now] is checked, not
    embedded: re-signing the same receipt gives byte-identical output. *)

val issue_semantic : t -> Semantic.t -> string
