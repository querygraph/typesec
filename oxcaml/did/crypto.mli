(** Encoding and crypto helpers shared by the DID modules
    ([did/crypto.rs]). Times are unix seconds held in an [Int64.t] read as
    unsigned ([u64] in Rust). *)

val unix_time : unit -> Int64.t
val sha256_tagged : string -> string -> string
(** [SHA-256(domain || 0x00 || data)]. *)

val random_nonce : unit -> (string, Did_error.t) result
(** 12 fresh bytes from the OS RNG. *)

val hex_encode : string -> string
(** Lowercase hex. *)

val hex_decode : string -> (string, Did_error.t) result
(** Case-insensitive; odd length or a non-hex byte is [Invalid_hex]. *)

val is_canonical_hex : string -> bool
(** Even length, lowercase hex only (what {!hex_encode} emits). *)

(** Unsigned [u64] arithmetic on [Int64.t]. *)

val u64_compare : Int64.t -> Int64.t -> int
val saturating_sub : Int64.t -> Int64.t -> Int64.t
val saturating_add : Int64.t -> Int64.t -> Int64.t
val u64_min : Int64.t -> Int64.t -> Int64.t
val u64_to_string : Int64.t -> string
