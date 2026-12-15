type t =
  | Invalid_claims of string
  | Malformed of string
  | Bad_signature
  | Expired of { expires_at : Time.t; now : Time.t }
  | Not_yet_valid of { issued_at : Time.t; now : Time.t }

let to_string = function
  | Invalid_claims m -> "invalid receipt claims: " ^ m
  | Malformed m -> "malformed receipt token: " ^ m
  | Bad_signature -> "receipt signature is invalid"
  | Expired { expires_at; now } ->
      Printf.sprintf "receipt expired at %s (now %s)" (Time.to_display expires_at) (Time.to_display now)
  | Not_yet_valid { issued_at; now } ->
      Printf.sprintf "receipt issued in the future (%s, now %s)" (Time.to_display issued_at) (Time.to_display now)

let validate_window ~issued_at ~expires_at ~now =
  if Time.compare issued_at now > 0 then Error (Not_yet_valid { issued_at; now })
  else if Time.compare expires_at now <= 0 then Error (Expired { expires_at; now })
  else Ok ()

let is_canonical_sha256 value =
  let p = "sha256:" in
  String.length value = String.length p + 64
  && String.sub value 0 (String.length p) = p
  && String.for_all
       (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
       (String.sub value (String.length p) 64)
