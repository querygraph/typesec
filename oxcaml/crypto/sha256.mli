(** SHA-256 (FIPS 180-4). *)

type ctx
(** An incremental hashing context. A context is single-use: [finish]
    invalidates it, and feeding or finishing it again raises
    [Invalid_argument]. *)

val init : unit -> ctx
val feed : ctx -> string -> unit
val finish : ctx -> string
(** The 32-byte digest. *)

val digest : string -> string
(** One-shot [SHA-256(msg)]. *)

val block_size : int
(** 64 bytes. *)
