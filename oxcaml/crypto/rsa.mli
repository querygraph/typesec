(** RSA signature verification (RFC 8017) with the acceptance rules of
    ring 0.17's [RSA_PKCS1_2048_8192_SHA*] and [RSA_PSS_2048_8192_SHA*]
    [RsaPublicKeyComponents::verify] — what jsonwebtoken 9 uses for
    RS256/384/512 and PS256/384/512 keys built from JWK [n]/[e].

    Key rules (rejection = [false]):
    - [n]: big-endian, non-empty, no leading zero byte, odd; byte length
      rounded up to bits must be >= 2048, and bit length <= 8192;
    - [e]: 1..5 bytes, no leading zero byte, odd, 3 <= e <= 2^33 - 1;
    - signature: exactly [len n] bytes, as an integer [0 < s < n].
    PKCS#1 v1.5: the decoded block must equal the DER DigestInfo encoding
    exactly. PSS: MGF1 with the same hash, salt length = hash length,
    trailer 0xbc. Verification only. *)

type padding = Pkcs1_v1_5 | Pss

val verify :
  padding:padding -> hash:Hash.alg -> n:string -> e:string -> msg:string -> signature:string -> bool
