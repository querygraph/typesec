(** [DemoDidKeyStore]: deterministic, NOT cryptographic. Signatures are
    forgeable by anyone holding the public key and "encryption" is a
    repeating-key XOR. For tests and demos only (the Rust [demo-crypto]
    feature); use {!Ed25519_store} in real code. *)

type key_pair

val from_seed : string -> key_pair
(** The "public" key equals the private key (FNV/xorshift expansion). *)

val public_key : key_pair -> string
val as_key_store : (Did.t * key_pair) list -> Keystore.t
