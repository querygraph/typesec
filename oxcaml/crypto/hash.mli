(** Hash-algorithm selection, HMAC (RFC 2104), and MGF1 (RFC 8017 B.2.1). *)

type alg = SHA256 | SHA384 | SHA512

val digest : alg -> string -> string
val digest_size : alg -> int
(** 32, 48 or 64 bytes. *)

val sha256 : string -> string
val sha384 : string -> string
val sha512 : string -> string

val hmac : alg -> key:string -> string -> string
(** [hmac alg ~key msg] is HMAC-[alg]; any key length is accepted (keys
    longer than the block size are hashed first, per RFC 2104). *)

val hmac_verify : alg -> key:string -> string -> tag:string -> bool
(** Recomputes the HMAC and compares it with [tag] in constant time. *)

val mgf1 : alg -> seed:string -> int -> string
(** [mgf1 alg ~seed len]: the RFC 8017 mask-generation function. *)
