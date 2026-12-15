(* JWT authenticator verifying tokens against a JWKS endpoint
   ([typesec_integrations::jwt::JwtAuthenticator]). *)

open Typesec

let min_forced_refresh = 30.0

type error = Jwt of Jws.error | Http of string | Json of string | Missing_key | Missing_kid | Invalid_audience

let error_to_string = function
  | Jwt e -> "jwt validation failed: " ^ Jws.error_to_string e
  | Http e -> "jwks fetch failed: " ^ e
  | Json e -> "jwks parse failed: " ^ e
  | Missing_key -> "no matching signing key found in JWKS"
  | Missing_kid -> "token has no kid but JWKS is ambiguous (multiple keys)"
  | Invalid_audience -> "token audience did not match expected audience"

type cached = { keys : Jwk.t list; fetched_at : float }

type t = {
  config : Jwt_config.t;
  http : Typesec_http.client;
  clock : unit -> float;
  lock : Mutex.t;
  mutable cache : cached option;
}

let create ?http ?(clock = Unix.gettimeofday) (config : Jwt_config.t) =
  let http = match http with Some h -> h | None -> Typesec_http.curl_client () in
  { config; http; clock; lock = Mutex.create (); cache = None }

let ( let* ) = Result.bind

(* The cached JWKS, refetched when older than the TTL. A forced refresh (an
   unknown, attacker-chosen [kid]) is honoured at most once per
   [min_forced_refresh], so forged tokens cannot each cause a fetch. *)
let jwks t ~force_refresh =
  let fresh_for = if force_refresh then Float.min min_forced_refresh t.config.jwks_ttl else t.config.jwks_ttl in
  let cached = Mutex.protect t.lock (fun () -> t.cache) in
  match cached with
  | Some c when t.clock () -. c.fetched_at < fresh_for -> Ok c.keys
  | _ ->
      let* value = Result.map_error (fun e -> Http e) (t.http.get_json ~url:t.config.jwks_url ~headers:[]) in
      let* keys = Result.map_error (fun e -> Json e) (Jwk.set_of_json value) in
      let c = { keys; fetched_at = t.clock () } in
      Mutex.protect t.lock (fun () -> t.cache <- Some c);
      Ok keys

(* With a [kid]: the cached key, else one refetch (key rotation) before
   failing. Without: only an unambiguous, single-key set is accepted. *)
let resolve_key t (kid : string option) =
  let* keys = jwks t ~force_refresh:false in
  match kid with
  | Some kid -> (
      match Jwk.find keys kid with
      | Some k -> Ok k
      | None ->
          let* keys = jwks t ~force_refresh:true in
          Option.to_result ~none:Missing_key (Jwk.find keys kid))
  | None -> (match keys with [ only ] -> Ok only | [] -> Error Missing_key | _ -> Error Missing_kid)

(* The validator starts from jsonwebtoken's default and takes its algorithms
   from the trusted config only, never from the token header. *)
let decode_claims ?now t token =
  let jwt r = Result.map_error (fun e -> Jwt e) r in
  let* header = jwt (Jws.decode_header token) in
  let* jwk = resolve_key t header.Jws_header.kid in
  let validation =
    { Jws_validation.default with
      algorithms = t.config.algorithms;
      iss = Some [ t.config.issuer ];
      aud = Some [ t.config.audience ] }
  in
  let* key = jwt (Jws.key_of_jwk jwk) in
  jwt (Jws.decode ?now ~claims:Jwt_claims.deserialize token key validation)

let verify ?now t token =
  let* _, claims = decode_claims ?now t token in
  if not (Jwt_claims.audience_contains claims.Jwt_claims.aud t.config.audience) then Error Invalid_audience
  else Ok (Jwt_claims.verified_of_claims claims)

(* The [Authenticator] impl: the verified subject, which must equal a
   non-empty claimed one. *)
let authenticator ?now t : Typestate.authenticator =
 fun (creds : Typestate.credentials) ->
  match verify ?now t (Typestate.Token.expose creds.token) with
  | Error e -> Error (Typestate.Auth_failed ("jwt verification failed: " ^ error_to_string e))
  | Ok v ->
      if creds.subject <> "" && creds.subject <> v.subject then
        Error
          (Typestate.Auth_failed
             (Printf.sprintf "claimed subject '%s' does not match verified token subject '%s'" creds.subject v.subject))
      else Ok v.subject
