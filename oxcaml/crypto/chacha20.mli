(** The ChaCha20 stream cipher (RFC 8439 section 2.4): 32-byte key, 12-byte
    nonce, 32-bit block counter. *)

val block : key:string -> nonce:string -> counter:int -> string
(** One 64-byte keystream block. *)

val xor : key:string -> nonce:string -> counter:int -> string -> string
(** Encrypt/decrypt by XOR with the keystream starting at [counter].
    Raises [Invalid_argument] on bad key/nonce lengths or if the 32-bit
    counter would wrap. *)
