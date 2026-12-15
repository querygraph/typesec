(** [Ed25519DidKey]: an Ed25519 signing key (the DID document's
    authentication key) and an independent X25519 static secret (its
    key-agreement key). Abstract, never printed. *)

type t

val generate : unit -> (t, Did_error.t) result
(** Fresh seeds from the OS RNG. *)

val from_seed : string -> t
(** Deterministic: [SHA-256("typesec-ed25519-signing" || 0 || seed)] and
    [SHA-256("typesec-x25519-agreement" || 0 || seed)]. Only as strong as the
    seed; use {!generate} outside tests and fixtures. *)

val signing_public : t -> string
val agreement_public : t -> string
val document : t -> Did.t -> Document.t
val to_string : t -> string
(** The Rust [Debug]: public halves only. *)

val sign : t -> string -> string
(** Raw 64-byte signature. *)

val shared_secret : t -> string -> string option
(** X25519 with a 32-byte peer public key. *)
