(* jsonwebtoken 9.3.1 [decode] / [decode_header] / [DecodingKey::from_jwk] /
   [crypto::verify], over typesec_crypto. The error kinds and their
   [Display] text are jsonwebtoken's, so messages that embed them match. *)

open Typesec_crypto
module H = Jws_header
module V = Jws_validation

type error =
  | Invalid_token
  | Invalid_signature
  | Missing_required_claim of string
  | Expired_signature
  | Invalid_issuer
  | Invalid_audience
  | Invalid_subject
  | Immature_signature
  | Invalid_algorithm
  | Missing_algorithm
  | Base64 of Base64.error
  | Json of Serde_read.error

(* [impl Display for jsonwebtoken::errors::Error]. *)
let error_to_string = function
  | Invalid_token -> "InvalidToken"
  | Invalid_signature -> "InvalidSignature"
  | Missing_required_claim c -> "Missing required claim: " ^ c
  | Expired_signature -> "ExpiredSignature"
  | Invalid_issuer -> "InvalidIssuer"
  | Invalid_audience -> "InvalidAudience"
  | Invalid_subject -> "InvalidSubject"
  | Immature_signature -> "ImmatureSignature"
  | Invalid_algorithm -> "InvalidAlgorithm"
  | Missing_algorithm -> "MissingAlgorithm"
  | Base64 e -> "Base64 error: " ^ Base64.error_to_string e
  | Json e -> "JSON error: " ^ Serde_read.to_string e

let ( let* ) = Result.bind
let b64_decode s = Result.map_error (fun e -> Base64 e) (Base64.decode Base64.url_safe_no_pad s)

(* [serde_json::from_slice]: deserialize, then only whitespace may follow. *)
let from_slice de bytes =
  let r = Serde_read.create bytes in
  match let v = de r in Serde_read.end_ r; v with v -> Ok v | exception Serde_read.Error e -> Error (Json e)

(* ---- keys --------------------------------------------------------------- *)

type key_kind = Secret_or_der of string | Rsa_components of { n : string; e : string }
type key = { family : H.family; kind : key_kind }

let key_of_jwk (jwk : Jwk.t) : (key, error) result =
  match jwk.algorithm with
  | Jwk.Rsa { n; e } ->
      let* n = b64_decode n in
      let* e = b64_decode e in
      Ok { family = H.Rsa; kind = Rsa_components { n; e } }
  | Jwk.Elliptic_curve { x; y; _ } ->
      let* x = b64_decode x in
      let* y = b64_decode y in
      Ok { family = H.Ec; kind = Secret_or_der ("\004" ^ x ^ y) }
  | Jwk.Octet_key_pair { x; _ } ->
      let* x = b64_decode x in
      Ok { family = H.Ed; kind = Secret_or_der x }
  | Jwk.Octet_key { value } ->
      let* k = b64_decode value in
      Ok { family = H.Hmac; kind = Secret_or_der k }

let hash_of = function
  | H.HS256 | RS256 | PS256 | ES256 -> Hash.SHA256
  | HS384 | RS384 | PS384 | ES384 -> Hash.SHA384
  | HS512 | RS512 | PS512 | EdDSA -> Hash.SHA512

(* [crypto::verify]: HMAC compares the base64url of the recomputed MAC with
   the signature text (never decoding it); the others decode it first. *)
let verify ~signature ~message (key : key) (alg : H.alg) : (bool, error) result =
  let raw = match key.kind with Secret_or_der b -> b | Rsa_components _ -> "" in
  match alg with
  | H.HS256 | HS384 | HS512 ->
      Ok (Ct.equal signature (Base64.encode Base64.url_safe_no_pad (Hash.hmac (hash_of alg) ~key:raw message)))
  | ES256 | ES384 ->
      let* s = b64_decode signature in
      Ok (Ecdsa.verify (if alg = ES256 then Ecdsa.P256 else Ecdsa.P384) ~public_key:raw ~msg:message ~signature:s)
  | EdDSA ->
      let* s = b64_decode signature in
      Ok (match Ed25519.public_key_of_bytes raw with Ok pk -> Ed25519.verify pk ~msg:message ~signature:s | Error _ -> false)
  | RS256 | RS384 | RS512 | PS256 | PS384 | PS512 -> (
      let* s = b64_decode signature in
      match key.kind with
      | Rsa_components { n; e } ->
          let padding = match alg with PS256 | PS384 | PS512 -> Rsa.Pss | _ -> Rsa.Pkcs1_v1_5 in
          Ok (Rsa.verify ~padding ~hash:(hash_of alg) ~n ~e ~msg:message ~signature:s)
      | Secret_or_der _ -> Ok false (* unreachable: the family check runs first *))

(* ---- token shape -------------------------------------------------------- *)

(* [expect_two!(s.rsplitn(2, '.'))]: (after the last dot, before it). *)
let rsplit_two s = match String.rindex_opt s '.' with Some i -> Ok (String.sub s (i + 1) (String.length s - i - 1), String.sub s 0 i) | None -> Error Invalid_token

let header_from_encoded part =
  let* bytes = b64_decode part in
  from_slice H.deserialize bytes

let decode_header token =
  let* _, message = rsplit_two token in
  let* _, header = rsplit_two message in
  header_from_encoded header

let verify_signature token (key : key) (v : V.t) =
  if v.algorithms = [] then Error Missing_algorithm
  else if List.exists (fun a -> H.family a <> key.family) v.algorithms then Error Invalid_algorithm
  else
    let* signature, message = rsplit_two token in
    let* payload, header = rsplit_two message in
    let* header = header_from_encoded header in
    if not (List.mem header.H.alg v.algorithms) then Error Invalid_algorithm
    else
      let* ok = verify ~signature ~message key header.alg in
      if ok then Ok (header, payload) else Error Invalid_signature

let now_seconds () = Int64.of_float (Unix.gettimeofday ())

let failure_to_error = function
  | V.Missing_required_claim c -> Missing_required_claim c
  | Expired_signature -> Expired_signature
  | Immature_signature -> Immature_signature
  | Invalid_subject -> Invalid_subject
  | Invalid_issuer -> Invalid_issuer
  | Invalid_audience -> Invalid_audience

(* [decode::<T>]: signature, then the claims as [T], then the lenient
   validation view and [validate]. *)
let decode ?(now = now_seconds) ~(claims : Serde_read.t -> 'a) token (key : key) (v : V.t) : (H.t * 'a, error) result =
  let* header, payload = verify_signature token key v in
  let* bytes = b64_decode payload in
  let* c = from_slice claims bytes in
  let* lenient = from_slice V.deserialize bytes in
  let* () = Result.map_error failure_to_error (V.validate lenient v ~now:(now ())) in
  Ok (header, c)
