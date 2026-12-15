(** Agent typestate ([typesec_core::typestate]).

    An agent's state is a phantom parameter restricted to exactly two
    states: the constraint on ['s agent] is the sealed [AgentState] trait, so
    a third state such as [[`Super_authorized] agent] is ill-formed, and the
    functions that need an authenticated agent do not accept an
    unauthenticated one. *)

type unauthenticated = [ `Unauthenticated ]
type authenticated = [ `Authenticated ]
type 's agent constraint 's = [< `Unauthenticated | `Authenticated ]

(** {1 Credentials} *)

module Token : sig
  type t
  (** A bearer secret. No equality and no printer that shows it. *)

  val create : string -> t
  val expose : t -> string
  (** The raw secret, for handing to a verifier (a copy). *)

  val is_empty : t -> bool
  val to_string : t -> string
  (** Always ["Token(<redacted>)"]. *)

  val zeroize : t -> unit
  (** Overwrite the secret's bytes with zeros and empty it. *)
end

type credentials = { mutable subject : string; token : Token.t }

val credentials : subject:string -> token:string -> credentials
val credentials_to_string : credentials -> string
(** [Credentials { subject: "...", token: Token(<redacted>) }]. *)

val zeroize_credentials : credentials -> unit

(** {1 Errors} *)

type error = Auth_failed of string | Capability of Capability.error

val error_to_string : error -> string
(** [AgentError] display text. *)

type authenticator = credentials -> (string, error) result
(** Verifies credentials and returns the verified subject: the trust root of
    the typestate machine. *)

(** {1 The agent} *)

val create : Policy.engine -> unauthenticated agent

val authenticate_with : unauthenticated agent -> credentials -> authenticator -> (authenticated agent, error) result
(** The subject becomes the authenticator's verified identity, not the
    claimed one. An empty verified subject is refused. *)

val authenticate_unverified : unauthenticated agent -> credentials -> (authenticated agent, error) result
(** Trust the claimed subject as-is; only the shape (non-empty subject and
    token) is checked. For tests, examples, and identity established out of
    band. *)

val subject : authenticated agent -> string
val engine : authenticated agent -> Policy.engine

val to_string : 's agent -> string
(** [Agent { subject: ..., state: ... }] (the Rust [Debug] shape). *)
