(** Base64 (RFC 4648) with the exact decoding rules of the Rust [base64]
    0.22 [general_purpose] engines used by the Rust code.

    - [standard] / [url_safe]: encode with [=] padding, decode
      [RequireCanonical] (padding mandatory and exact).
    - [standard_no_pad] / [url_safe_no_pad]: encode without padding, decode
      [RequireNone] (any [=] is an error).

    Decoding is strict: no whitespace, no mixed alphabets, and non-zero
    trailing bits in the last symbol are rejected ([decode_allow_trailing_bits
    = false]), so every accepted input is the unique canonical encoding of its
    output. Errors carry the same variants and offsets as Rust's
    [base64::DecodeError] and {!error_to_string} renders Rust's [Display]. *)

type config

val standard : config
val standard_no_pad : config
val url_safe : config
val url_safe_no_pad : config

type error =
  | Invalid_byte of int * char  (** offset, byte *)
  | Invalid_length of int
  | Invalid_last_symbol of int * char
  | Invalid_padding

val error_to_string : error -> string
(** Exactly Rust's [DecodeError] [Display], e.g.
    ["Invalid symbol 61, offset 2."]. *)

val encode : config -> string -> string
val decode : config -> string -> (string, error) result

val encoded_len : config -> int -> int
(** Length of the encoding of [n] input bytes ([base64::encoded_len]). *)
