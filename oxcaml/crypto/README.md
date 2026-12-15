# typesec_crypto — pure-OCaml cryptography for the TypeSec OxCaml port

The dune library `typesec_crypto` (depends only on `zarith`) provides the
primitives that `crates/typesec-integrations` gets from Rust crates, for the
OxCaml ports of DID/TypeDID envelopes (`src/did/`), signed decision receipts
(`src/receipt*`) and JWT/OIDC verification (`src/jwt/`).

Build and test on the OxCaml switch (from `oxcaml/`):

```sh
opam exec --switch 5.4.0+ox -- dune build --build-dir _build_crypto @crypto/all @crypto/runtest
```

## Security warning: NOT constant time

**This library has timing side channels that the Rust crates do not have.**
All big-number arithmetic uses Zarith (GMP), and GMP's `powm`, `invert`,
multiplication and reduction take time that depends on the operand values.
The code branches on secret bits too (double-and-add, a branching Montgomery
ladder swap). In particular:

| Operation | Secret data involved | Rust (dalek etc.) | This library |
|---|---|---|---|
| Ed25519 key derivation and `sign` | signing scalar, nonce | constant time | **variable time** |
| X25519 `public_of_secret` and `diffie_hellman` | static secret | constant time | **variable time** |
| Poly1305 (in ChaCha20-Poly1305) | one-time key `r`, `s` | constant time | **variable time** |
| ChaCha20 | key | constant time | constant time (fixed-width int ops) |
| SHA-2 and HMAC | key, message | constant time | constant time on the data (no data-dependent branches or lookups) |
| Tag and MAC comparison | expected tag | constant time | constant time (`Ct.equal`) |
| Ed25519, RSA and ECDSA verification | none (public inputs) | variable time | variable time |
| Base64 | data | table lookups | table lookups |

Secret keys are also not zeroized: the OCaml GC may copy them and leaves the
copies in memory, while dalek zeroizes on drop. Until these primitives are
replaced by a constant-time implementation, do not use this library where an
attacker can measure the timing of signing or key agreement on a shared host
or over a low-noise network.

## Modules and the Rust behaviour they reproduce

| Module | Rust counterpart (version from `Cargo.lock`) | Notes |
|---|---|---|
| `Sha256`, `Sha512` (SHA-512 and SHA-384), `Hash` | `sha2` 0.10.9; ring digests | incremental and one-shot; `Hash.hmac` (RFC 2104), `Hash.mgf1` |
| `Ct` | `ring::constant_time` | constant-time equality |
| `Base64` | `base64` 0.22.1 `general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}` | strict: canonical padding or none, no trailing bits, no whitespace; `error_to_string` gives `DecodeError`'s exact `Display`, with the same offsets |
| `Ed25519` | `ed25519-dalek` 2.2.0 `SigningKey::sign` and `VerifyingKey::verify` (**not** `verify_strict`); ring 0.17.14 `ED25519` | rejects `S >= L`; cofactorless check that compares the canonical `R'` bytes; non-canonical `y` and small-order keys are accepted, as dalek does; key-decode error strings are dalek's `to_string()` |
| `X25519` | `x25519-dalek` 2.0.1 `StaticSecret`, `PublicKey`, `diffie_hellman` | RFC 7748 clamping; masks the top bit of `u`; **no** all-zero check (the Rust code never calls `was_contributory`); `is_all_zero` is available for callers that want to fail closed |
| `Chacha20`, `Poly1305`, `Chacha20poly1305` | `chacha20poly1305` 0.10.1 | output `ciphertext ‖ tag`; `decrypt` returns `None` on a short input or a bad tag |
| `Rsa` | ring 0.17.14 `RSA_PKCS1_2048_8192_SHA*` and `RSA_PSS_2048_8192_SHA*` (via `jsonwebtoken` 9.3.1) | verification only; enforces ring's key-shape rules (2048–8192 bits, no leading zeros, odd `e` with 3 ≤ `e` ≤ 2^33−1, signature length = modulus length, 0 < `s` < `n`); PSS salt length = hash length |
| `Ecdsa` | ring `ECDSA_P256_SHA256_FIXED` and `ECDSA_P384_SHA384_FIXED` | verification only; key is `0x04 ‖ x ‖ y`, signature is fixed `r ‖ s`; no low-S rule (as in ring) |
| `Random` | `getrandom` 0.2 | reads `/dev/urandom` (same kernel CSPRNG as the `getrandom` syscall) |

The JWT porter still has to reproduce some `jsonwebtoken` behaviour that sits
above these primitives. The differential test shows how (see
`test/differential.ml`, `jwt_verify`):

- HS256/384/512 compare the base64url (no-pad) string of the recomputed MAC
  with the token's signature string. They never decode the signature.
- RS/PS/ES/EdDSA decode the signature with `Base64.url_safe_no_pad`. On a
  decode failure the Rust error is `"Base64 error: " ^ Base64.error_to_string e`.
- `DecodingKey::from_ec_components` concatenates `0x04 ‖ x ‖ y` without
  checking lengths. A wrong length just fails `Ecdsa.verify`.
- EdDSA keys go to ring, which needs exactly 32 bytes and a key that
  decompresses. Anything else gives `false`.

## Tests (`test/`)

- `vectors.exe`, known-answer tests from the specifications:
  - FIPS 180-2 SHA-256/384/512, including one million `a`s; also checks that
    incremental feeding matches one-shot hashing at every split point.
  - RFC 4231 HMAC (all seven cases, case 5 truncated).
  - RFC 4648 base64, plus strictness and error-message cases.
  - RFC 8439 ChaCha20 block and cipher (§2.3.2, §2.4.2, A.1, A.2), Poly1305
    (§2.5.2, all eleven A.3 vectors), key generation (A.4) and AEAD (§2.8.2,
    A.5).
  - RFC 7748 X25519: §5.2 vectors, 1 and 1,000 iterations, and the §6.1 DH
    example. The 1,000,000-iteration vector runs only when
    `TYPESEC_CRYPTO_SLOW=1` is set.
  - RFC 8032 §7.1 Ed25519: all five vectors.
  - RFC 7515 appendix A JWS: HS256, RS256 and ES256.
  - RFC 8037 A.4 EdDSA JWS.
  - RFC 6979 A.2.5 and A.2.6: P-256 and P-384, messages "sample" and "test".
  - Negative cases: tampered signature, message, ciphertext, tag, AAD and
    nonce; truncated input; non-canonical `S` and `R`; the trivially-signing
    small-order key that dalek's non-strict `verify` accepts; RSA key-shape
    rejections; ECDSA `r = 0`, compressed key, and the high-S signature that
    is accepted.
- `differential.exe` replays `test/data/differential.jsonl`. Each line holds a
  query and the answer the exact Rust crates gave for it. The OCaml answer
  must match exactly: the same bytes, the same accept or reject decision, and
  the same error string. The corpus covers SHA-2, HMAC, base64 encoding and
  strict decoding, Ed25519 keygen, signing and verification, X25519, the AEAD,
  and `jsonwebtoken::crypto::verify` for HS*, RS*, PS*, ES256, ES384 and
  EdDSA. Most cases are mutated: bit flips, `S + L`, small-order and
  non-canonical keys, high-S, `r` or `s` set to 0 or offset by `n`, swapped
  coordinates, off-curve points, `e` values of 1, 3, 2^33−1, 2^33+1 or even,
  1024-bit keys, leading-zero `n` and `e`, odd modulus sizes (2049, 2057 and
  3073 bits exercise PSS's `emLen = k−1` path), and padded or non-canonical
  base64.

  Set `TYPESEC_CRYPTO_DIFF=/path/corpus.jsonl` to replay a larger corpus. The
  oracle that produced the corpus is a small throwaway Rust program, not part
  of the repository. It depends on `ed25519-dalek =2.2.0`, `x25519-dalek
  =2.0.1`, `chacha20poly1305 =0.10.1`, `sha2 =0.10.9`, `base64 =0.22.1` and
  `jsonwebtoken =9.3.1`, built against the workspace `Cargo.lock`. A Python
  driver generated the queries and signed the RSA, ECDSA and EdDSA cases with
  OpenSSL 3 or with a reference PSS and PKCS#1 encoder.
