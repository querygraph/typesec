(** JWT/OIDC authentication against a JWKS endpoint
    ([typesec_integrations::jwt::JwtAuthenticator]), with jsonwebtoken
    9.3.1's validation as the Rust code configures it: the accepted
    algorithms come from the trusted config (never the token header),
    [exp] is required and checked with 60 s leeway, [nbf] is not checked,
    and [iss] / [aud] must match the config. *)

val min_forced_refresh : float
(** 30 seconds: the minimum age of the cached JWKS before an unknown [kid]
    may force a refetch. *)

type error =
  | Jwt of Jws.error  (** token validation failed *)
  | Http of string  (** JWKS fetch failed *)
  | Json of string  (** JWKS JSON could not be parsed *)
  | Missing_key  (** no matching signing key *)
  | Missing_kid  (** no [kid] and the JWKS holds several keys *)
  | Invalid_audience  (** the audience did not match *)

val error_to_string : error -> string
(** The Rust [JwtAuthError] display text. *)

type t

val create : ?http:Typesec_http.client -> ?clock:(unit -> float) -> Jwt_config.t -> t
(** Defaults: [Typesec_http.curl_client ()] and [Unix.gettimeofday] for the
    cache age. *)

val verify : ?now:(unit -> int64) -> t -> string -> (Jwt_claims.Verified.t, error) result
(** Verify a bearer token. [now] (seconds since the epoch) is for tests. *)

val authenticator : ?now:(unit -> int64) -> t -> Typesec.Typestate.authenticator
(** The [Authenticator] trait: verifies the credential token and returns
    the verified subject; a non-empty claimed subject must equal it. *)
