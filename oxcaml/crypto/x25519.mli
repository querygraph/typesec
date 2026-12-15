(** X25519 Diffie-Hellman (RFC 7748), matching x25519-dalek 2.0
    [StaticSecret] / [PublicKey] / [diffie_hellman]:

    - the scalar is clamped at use (the stored secret is the raw 32 bytes);
    - the peer u-coordinate has its top bit masked and is reduced mod p
      (non-canonical u accepted), as RFC 7748 requires;
    - NO all-zero / contributory check: a low-order peer key yields the
      all-zero shared secret, exactly as [diffie_hellman] does. The Rust
      TypeSec code never calls [was_contributory]; {!is_all_zero} is offered
      for callers that want to fail closed.

    Not constant time (Zarith); see the README. *)

type secret

val secret_of_bytes : string -> secret option
(** [None] unless exactly 32 bytes ([StaticSecret::from]). *)

val secret_bytes : secret -> string
val generate : unit -> (secret, string) result

val public_of_secret : secret -> string
(** [PublicKey::from(&secret)]: 32 bytes. *)

val diffie_hellman : secret -> string -> string option
(** [diffie_hellman s peer_public]: the 32-byte shared secret; [None] only if
    [peer_public] is not 32 bytes. *)

val scalar_mult : scalar:string -> u:string -> string
(** The raw RFC 7748 [X25519(k, u)] function on 32-byte strings (raises
    [Invalid_argument] on other lengths). *)

val is_all_zero : string -> bool
