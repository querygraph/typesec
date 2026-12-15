(** Ed25519 (RFC 8032, pure EdDSA) with ed25519-dalek 2.2 [Verifier::verify]
    acceptance rules — which are also ring 0.17's [signature::ED25519] rules
    (used by jsonwebtoken for [EdDSA]):

    - the public key must decompress (non-canonical y and "negative zero" x
      are accepted; small-order keys are NOT rejected);
    - [S] must be canonical ([S < L]), else reject;
    - the challenge hashes the signature's [R] bytes and the public key bytes
      {e as given};
    - cofactorless check: the canonical encoding of [\[S\]B - \[k\]A] must equal
      [R] byte for byte (so a non-canonical [R] never verifies).

    This is NOT [verify_strict] (which additionally rejects small-order [A]
    and [R]); the Rust code calls plain [verify].

    Signing and key derivation use Zarith and are not constant time; see the
    crate README. *)

type secret_key
(** A 32-byte seed (dalek [SigningKey]). Abstract so it is not printed or
    compared by accident. *)

type public_key
(** A decompressed, validated verifying key (dalek [VerifyingKey]). *)

val secret_key_of_seed : string -> secret_key option
(** [None] unless the seed is exactly 32 bytes. *)

val seed : secret_key -> string
(** The raw seed. Handle with care. *)

val generate : unit -> (secret_key, string) result
(** A fresh key from {!Random.bytes}. *)

val public_key_bytes : secret_key -> string
(** The 32-byte encoded public key. *)

val public_key : secret_key -> public_key

val public_key_of_bytes : string -> (public_key, string) result
(** dalek [VerifyingKey::from_bytes]. The error string is the Rust
    [SignatureError]'s [to_string()]:
    ["signature error: Cannot decompress Edwards point"]. A length other than
    32 bytes gives ["signature error: PublicKey must be 32 bytes in length"]
    (Rust callers check the length before this point). *)

val public_key_to_bytes : public_key -> string
(** The bytes the key was parsed from. *)

val sign : secret_key -> string -> string
(** The 64-byte deterministic signature [R || S]. *)

val verify : public_key -> msg:string -> signature:string -> bool
(** [false] for any signature that is not exactly 64 bytes. *)
