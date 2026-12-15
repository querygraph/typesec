(* Provider integrations for using TypeSec behind external identity systems
   ([typesec_integrations] lib.rs, without the DID and receipt modules,
   which are ported separately). Provider decisions still become
   capabilities only through [Capability.mint*]. *)

module Http = Typesec_http

module Jwt = struct
  module Alg = Jws_header
  (** [jsonwebtoken::Algorithm] and [Header]. *)

  module Jwk = Jwk
  (** [jsonwebtoken::jwk]. *)

  module Jws = Jws
  (** [jsonwebtoken::decode] and its error kinds. *)

  module Validation = Jws_validation
  module Config = Jwt_config
  module Claims = Jwt_claims
  module Authenticator = Jwt_authenticator
  module Claims_engine = Jwt_engine
end

module Workos = Workos
module Arcade = Arcade
module Pydantic_ai = Pydantic_ai
module Otel = Otel

(**/**)

(* The serde_json emulation, exposed for the differential tests. *)
module Serde_read = Serde_read
module Serde_de = Serde_de
