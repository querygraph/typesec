(** Arithmetic in GF(2^255 - 19) on Zarith integers (internal; variable
    time). Every value returned is fully reduced into [0, p). *)

val p : Z.t
val reduce : Z.t -> Z.t
val add : Z.t -> Z.t -> Z.t
val sub : Z.t -> Z.t -> Z.t
val mul : Z.t -> Z.t -> Z.t
val sq : Z.t -> Z.t
val neg : Z.t -> Z.t
val inv : Z.t -> Z.t
(** [inv 0 = 0] (computed as [x^(p-2)]), as in the reference ladders. *)

val sqrt_m1 : Z.t
(** A square root of -1. *)

val is_negative : Z.t -> bool
(** The low bit of the canonical encoding. *)

val of_bytes : string -> Z.t
(** 32 little-endian bytes, top bit ignored, reduced mod p — the
    non-canonical-tolerant decoding curve25519-dalek and BoringSSL use. *)

val to_bytes : Z.t -> string
(** Canonical 32-byte little-endian encoding. *)

val sqrt_ratio_i : Z.t -> Z.t -> bool * Z.t
(** curve25519-dalek's [FieldElement::sqrt_ratio_i]: [(true, sqrt(u/v))] if
    [u/v] is square, [(true, 0)] if [u = 0], [(false, 0)] if [v = 0] and
    [u <> 0], otherwise [(false, sqrt(i*u/v))]; the root is non-negative. *)
