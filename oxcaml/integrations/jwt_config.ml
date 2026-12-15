(* OIDC validation settings ([typesec_integrations::jwt::OidcConfig]). *)

type t = {
  issuer : string;  (** expected [iss] *)
  audience : string;  (** expected [aud] *)
  jwks_url : string;  (** JWKS endpoint used to resolve signing keys *)
  algorithms : Jws_header.alg list;  (** accepted signing algorithms *)
  jwks_ttl : float;
      (** seconds fetched JWKS keys are cached. An unknown [kid] also
          refreshes the cache, at most once per
          {!Jwt_authenticator.min_forced_refresh}. *)
}

(** RS256 and a 300-second JWKS cache, the common AuthKit/OIDC default. *)
let create ~issuer ~audience ~jwks_url = { issuer; audience; jwks_url; algorithms = [ Jws_header.RS256 ]; jwks_ttl = 300.0 }
