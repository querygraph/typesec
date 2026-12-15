(** [ReceiptError]: why a receipt was refused. *)

type t =
  | Invalid_claims of string  (** claims incomplete or inconsistent *)
  | Malformed of string  (** not [base64url(claims).base64url(signature)] or bad JSON *)
  | Bad_signature  (** does not verify against the trusted key *)
  | Expired of { expires_at : Time.t; now : Time.t }
  | Not_yet_valid of { issued_at : Time.t; now : Time.t }

val to_string : t -> string
(** The Rust [Display] text, e.g. ["receipt signature is invalid"]. *)

val validate_window : issued_at:Time.t -> expires_at:Time.t -> now:Time.t -> (unit, t) result
(** Not issued after [now], not expired at [now] (expiry is exclusive). *)

val is_canonical_sha256 : string -> bool
(** ["sha256:"] followed by exactly 64 lowercase hex digits. *)
