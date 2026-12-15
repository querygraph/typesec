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

let u = Printf.sprintf "%Lu"

let to_string = function
  | Missing_envelope_auth_version -> "DID envelope is missing its authentication version"
  | Unsupported_envelope_auth_version v -> "unsupported DID envelope authentication version: " ^ v
  | Unexpected_message_type { expected; actual } ->
      Printf.sprintf "unexpected DID envelope type: expected %s, got %s" expected actual
  | Invalid_did d -> "invalid DID: " ^ d
  | Unresolved d -> "unresolved DID: " ^ d
  | Missing_private_key d -> "missing private key for DID: " ^ d
  | Missing_authentication -> "DID document has no authentication key"
  | Missing_key_agreement -> "DID document has no key agreement key"
  | Missing_verification_method m -> "missing verification method: " ^ m
  | Missing_key_version { did; version } -> Printf.sprintf "missing key version %s for DID %s" (u version) did
  | Cannot_retire_active_key { did; version } ->
      Printf.sprintf "cannot retire active key version %s for DID %s" (u version) did
  | Retired_key m -> "retired verification method: " ^ m
  | Invalid_signature -> "invalid DID envelope signature"
  | Wrong_recipient d -> "DID envelope was not addressed to " ^ d
  | Expired -> "DID envelope has expired"
  | Lifetime_too_long { created; expires } ->
      Printf.sprintf "DID envelope lifetime %s..%s exceeds the allowed maximum" (u created) (u expires)
  | Not_yet_valid { created; now } ->
      Printf.sprintf "DID envelope is not yet valid (created %s, now %s)" (u created) (u now)
  | Replayed id -> "DID envelope replay detected for message " ^ id
  | Payload_too_large { size; max } -> Printf.sprintf "DID payload too large: %d bytes exceeds limit of %d" size max
  | Invalid_key m -> "invalid key material: " ^ m
  | Invalid_nonce -> "invalid nonce: expected 12 bytes"
  | Encryption_failed -> "DID payload encryption failed"
  | Decryption_failed -> "DID payload decryption failed"
  | Key_gen m -> "key generation failed: " ^ m
  | Capability e -> "capability does not cover this payload: " ^ Typesec.Secure_value.error_to_string e
  | Invalid_hex -> "invalid hex encoding"
  | Invalid_utf8 -> "decrypted DID payload is not valid UTF-8"
  | Http m -> "DID HTTP integration failed: " ^ m
  | Missing_ollama_reply -> "Ollama response did not contain message.content"
  | Missing_typedid_metadata -> "DID envelope is missing TypeDID metadata"
  | No_compatible_typedid_profile -> "no compatible TypeDID profile"
  | Action_not_negotiated a -> "TypeDID action is not allowed by the negotiated profile: " ^ a
  | Missing_required_claim c -> "TypeDID required claim is missing: " ^ c
  | Profile_not_offered p -> "TypeDID profile is not offered by this gateway: " ^ p
  | Replay_store m -> "TypeDID replay authority failed: " ^ m
