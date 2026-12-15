(** ECDSA verification over NIST P-256 / P-384 with the acceptance rules of
    ring 0.17's [ECDSA_P256_SHA256_FIXED] / [ECDSA_P384_SHA384_FIXED] — what
    jsonwebtoken 9 uses for ES256 / ES384 (key = [0x04 || x || y] built from
    the JWK [x]/[y]).

    - public key: exactly [1 + 2*len] bytes, first byte [0x04], [x, y < p],
      on the curve (the point at infinity cannot be encoded);
    - signature: exactly [r || s], each [len] bytes big-endian, with
      [1 <= r, s < n];
    - the digest (SHA-256 / SHA-384, as long as the order) is reduced mod n;
    - accept iff [u1*G + u2*Q] is finite and its x-coordinate is [r] mod n.
    Verification only; variable time (only public data is involved). *)

type curve = P256 | P384

val coordinate_size : curve -> int
(** 32 or 48. *)

val hash_of : curve -> Hash.alg
(** SHA-256 for P-256, SHA-384 for P-384 (ring's fixed pairing). *)

val verify : curve -> public_key:string -> msg:string -> signature:string -> bool

(**/**)

val on_curve_base : curve -> bool
(** Self-check of the curve constants (tests). *)
