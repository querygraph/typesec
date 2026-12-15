(** [Ed25519DidKeyStore]: the production key store. Ed25519 signatures,
    X25519 key agreement, ChaCha20-Poly1305 payloads keyed by
    [SHA-256("typesec-did-aead" || 0 || shared)], with key rotation and
    retirement.

    The store is mutable ({!rotate_key}, {!retire_key}); {!as_key_store}
    reads its current state. Rust code that clones the store before
    rotating takes a {!copy} here. *)

type t

val create : unit -> t
val with_key : Did.t -> Ed25519_key.t -> t -> t
(** Install version 1 for [did] (replacing any keys it had); returns the
    store, builder-style. *)

val copy : t -> t
val rotate_key : t -> Did.t -> Ed25519_key.t -> (Int64.t, Did_error.t) result
(** Add the next version and make it active. Older versions stay
    advertised for in-flight envelopes until retired. *)

val retire_key : t -> Did.t -> Int64.t -> (unit, Did_error.t) result
(** Retired methods leave new documents and fail verification. The active
    version cannot be retired. *)

val active_key_version : t -> Did.t -> (Int64.t, Did_error.t) result
val document : t -> Did.t -> (Document.t, Did_error.t) result
(** Rotation-aware: active keys first ([#key-1]/[#key-2] for version 1,
    [#key-signing-v<n>]/[#key-agreement-v<n>] after), previous ones after. *)

val as_key_store : t -> Keystore.t
