(** Conversions between byte strings and Zarith integers (internal helper). *)

val of_le : string -> Z.t
(** Little-endian unsigned decoding. *)

val of_be : string -> Z.t
(** Big-endian unsigned decoding. *)

val to_le : Z.t -> int -> string
(** [to_le n len]: little-endian encoding of [0 <= n < 2^(8*len)] in exactly
    [len] bytes. Raises [Invalid_argument] if [n] does not fit. *)

val to_be : Z.t -> int -> string
(** Big-endian counterpart of {!to_le}. *)

val byte_length : Z.t -> int
(** Number of bytes in the minimal big-endian encoding ([0] for zero). *)
