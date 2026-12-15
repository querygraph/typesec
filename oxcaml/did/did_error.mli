(** [DidError]. {!to_string} is the Rust [Display] text. *)

type t =
  | Missing_envelope_auth_version
  | Unsupported_envelope_auth_version of string
  | Unexpected_message_type of { expected : string; actual : string }
  | Invalid_did of string
  | Unresolved of string
  | Missing_private_key of string
  | Missing_authentication
  | Missing_key_agreement
  | Missing_verification_method of string
  | Missing_key_version of { did : string; version : Int64.t }
  | Cannot_retire_active_key of { did : string; version : Int64.t }
  | Retired_key of string
  | Invalid_signature
  | Wrong_recipient of string
  | Expired
  | Lifetime_too_long of { created : Int64.t; expires : Int64.t }
  | Not_yet_valid of { created : Int64.t; now : Int64.t }
  | Replayed of string
  | Payload_too_large of { size : int; max : int }
  | Invalid_key of string
  | Invalid_nonce
  | Encryption_failed
  | Decryption_failed
  | Key_gen of string
  | Capability of Typesec.Secure_value.error
  | Invalid_hex
  | Invalid_utf8
  | Http of string
  | Missing_ollama_reply
  | Missing_typedid_metadata
  | No_compatible_typedid_profile
  | Action_not_negotiated of string
  | Missing_required_claim of string
  | Profile_not_offered of string
  | Replay_store of string

val to_string : t -> string
