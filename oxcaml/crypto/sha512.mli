(** SHA-512 and SHA-384 (FIPS 180-4). *)

type ctx
(** Single-use incremental context, as in {!Sha256.ctx}. *)

val init : unit -> ctx
(** A SHA-512 context. *)

val init384 : unit -> ctx
(** A SHA-384 context (different IV, output truncated to 48 bytes). *)

val feed : ctx -> string -> unit
val finish : ctx -> string
(** 64-byte SHA-512 or 48-byte SHA-384 digest, per the initializer. *)

val digest : string -> string
(** One-shot SHA-512. *)

val digest384 : string -> string
(** One-shot SHA-384. *)

val block_size : int
(** 128 bytes. *)
