(** [ReceiptVerifier]: checks tokens against one pinned issuer key, offline.
    The signature is verified over the exact claim bytes before they are
    parsed. [now] is explicit so callers control the clock. *)

type t

val create : Typesec_crypto.Ed25519.public_key -> t
val verify : t -> string -> now:Time.t -> (Decision.t, Receipt_error.t) result
val verify_cognition : t -> string -> now:Time.t -> (Cognition.t, Receipt_error.t) result
val verify_semantic : t -> string -> now:Time.t -> (Semantic.t, Receipt_error.t) result
