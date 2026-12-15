module Ed25519 = Typesec_crypto.Ed25519
module B64 = Typesec_crypto.Base64

type t = { key : Ed25519.public_key }

let create key = { key }
let malformed m = Error (Receipt_error.Malformed m)
let ( let* ) = Result.bind

(* Rust signature length check: the base64 of 64 bytes, unpadded. *)
let signature_b64_len = B64.encoded_len B64.url_safe_no_pad 64

let verify_claims t token decode =
  match String.index_opt token '.' with
  | None -> malformed "missing '.' separator"
  | Some i -> (
      let claims_b64 = String.sub token 0 i in
      let signature_b64 = String.sub token (i + 1) (String.length token - i - 1) in
      match B64.decode B64.url_safe_no_pad claims_b64 with
      | Error e -> malformed ("claims are not base64url: " ^ B64.error_to_string e)
      | Ok claims -> (
          if String.length signature_b64 <> signature_b64_len then malformed "signature is not 64 bytes"
          else
            match B64.decode B64.url_safe_no_pad signature_b64 with
            | Error e -> malformed ("signature is not base64url: DecodeError: " ^ B64.error_to_string e)
            | Ok signature when String.length signature <> 64 -> malformed "signature is not 64 bytes"
            | Ok signature ->
                if not (Ed25519.verify t.key ~msg:claims ~signature) then Error Receipt_error.Bad_signature
                else
                  (* Only parse after the signature is trusted. *)
                  match Typesec_serde.Serde_de.from_string claims decode with
                  | Ok v -> Ok v
                  | Error m -> malformed ("claims are not valid JSON: " ^ m)))

let verify t token ~now =
  let* r = verify_claims t token Decision.decode in
  let* () = Receipt_error.validate_window ~issued_at:r.issued_at ~expires_at:r.expires_at ~now in
  Ok r

let verify_cognition t token ~now =
  let* r = verify_claims t token Cognition.decode in
  let* () =
    Receipt_error.validate_window ~issued_at:(Cognition.issued_at r) ~expires_at:(Cognition.expires_at r) ~now
  in
  Ok r

let verify_semantic t token ~now =
  let* r = verify_claims t token Semantic.decode in
  let* () = Semantic.validate r in
  let* () = Receipt_error.validate_window ~issued_at:r.issued_at ~expires_at:r.expires_at ~now in
  Ok r
