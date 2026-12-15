(** [SecureAgent<S>]: the core typestate agent plus capability requests and
    capability-gated execution ([typesec_agent::agent]).

    Rust's [request_capability] and [execute] are [async]; here they are
    synchronous (the port has no async runtime). Rust's default async policy
    path runs the sync check, so the decisions are the same. *)

open Typesec

type 's t = 's Typestate.agent

val create : Policy.engine -> Typestate.unauthenticated t

val authenticate_with :
  Typestate.unauthenticated t ->
  Typestate.credentials ->
  Typestate.authenticator ->
  (Typestate.authenticated t, Typestate.error) result

val authenticate_unverified :
  Typestate.unauthenticated t -> Typestate.credentials -> (Typestate.authenticated t, Typestate.error) result

val subject : Typestate.authenticated t -> string
val engine : Typestate.authenticated t -> Policy.engine

val request_capability :
  Typestate.authenticated t -> 'p Perm.t -> 'r Resource.t -> (('p, 'r) Capability.t, Capability.error) result
(** Mint ['p] on [resource] for this agent's subject (audited). *)

val request_capability_with :
  Typestate.authenticated t ->
  'p Perm.t ->
  'r Resource.t ->
  Capability.options ->
  (('p, 'r) Capability.t, Capability.error) result

val execute :
  Typestate.authenticated t ->
  ('p, 'r) Capability.t ->
  'r Resource.t ->
  ('r Resource.t -> (unit, Executor.task_error) result) ->
  (unit, Executor.task_error) result
(** Run [action] only with a capability minted for this agent's subject, for
    this exact resource instance, and still active. *)

val to_string : 's t -> string

(** {1 Builder} *)

type builder

val builder : unit -> builder
val with_engine : Policy.engine -> builder -> builder

val with_composed_engine : primary:Policy.engine -> fallback:Policy.engine -> builder -> builder
(** PriorityOrder over [primary; fallback]. *)

val with_composed_engine_strategy :
  primary:Policy.engine -> fallback:Policy.engine -> Combinator.strategy -> builder -> builder

val build : builder -> (Typestate.unauthenticated t, string) result
(** Fails with ["no policy engine configured"] when no engine was set. *)
