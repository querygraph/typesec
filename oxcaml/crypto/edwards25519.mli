(** The twisted Edwards curve -x^2 + y^2 = 1 + d x^2 y^2 over GF(2^255-19)
    (internal; variable time). *)

type point

val identity : point
val base : point
val add : point -> point -> point
val neg : point -> point
val scalar_mul : Z.t -> point -> point
(** [scalar_mul k p] for [k >= 0]. *)

val decompress : string -> point option
(** curve25519-dalek [CompressedEdwardsY::decompress] (identical to
    BoringSSL/ring [x25519_ge_frombytes_vartime]): y is read with the top bit
    masked and reduced mod p (non-canonical y accepted); [None] iff no x
    exists; the sign bit is applied even when x = 0. No small-order or
    torsion check — exactly the non-strict rules. *)

val compress : point -> string
(** Canonical 32-byte encoding. *)

val order : Z.t
(** The prime order L of the base point. *)
