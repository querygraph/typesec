(** A decentralized identifier ([did::Did]). The representation is private:
    a string becomes a [t] only through {!parse}, {!key} or {!web}. *)

type t = private string

val parse : string -> (t, Did_error.t) result
(** At least three [:]-separated parts, the first ["did"], the method
    non-empty. *)

val key : string -> t
(** [did:key:z<hex of public key>]. *)

val web : string -> (t, Did_error.t) result
(** [did:web:<host>]; the host is trimmed and must be non-empty, no ['/']. *)

val as_str : t -> string
val equal : t -> t -> bool
val compare : t -> t -> int
val decode : Typesec_serde.Serde_de.reader -> t
(** serde [try_from = "String"]: a parse failure is a custom error. *)
