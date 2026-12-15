(** ChaCha20-Poly1305 AEAD (RFC 8439 section 2.8), matching the
    [chacha20poly1305] 0.10 crate's [Aead::encrypt]/[decrypt] with a
    [Payload { msg; aad }]: the output is [ciphertext || 16-byte tag]. *)

val key_size : int
(** 32 *)

val nonce_size : int
(** 12 *)

val tag_size : int
(** 16 *)

val encrypt : key:string -> nonce:string -> ?aad:string -> string -> string
(** Raises [Invalid_argument] on a wrong key/nonce length (the Rust types
    make those unrepresentable). *)

val decrypt : key:string -> nonce:string -> ?aad:string -> string -> string option
(** [None] if the input is shorter than a tag or the tag does not verify
    (compared in constant time); no plaintext is released on failure. *)
