(** Constant-time comparison of byte strings. *)

val equal : string -> string -> bool
(** [equal a b] is [true] iff [a] and [b] are byte-for-byte identical. The
    running time depends only on the lengths, never on where the strings
    differ (the length itself is not secret). Use it for MACs and tags. *)
