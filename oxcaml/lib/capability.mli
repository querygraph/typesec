(** Unforgeable capabilities ([typesec_core::Capability<P, R>]).

    A [('p, 'r) t] proves that a policy engine allowed permission ['p] on one
    resource of kind ['r] for one subject. The type is abstract and [mint] is
    its only constructor: there is no way to build one without running an
    engine, and every mint is audited. *)

type ('p, 'r) t

type error = Denied of string | Unhandled_delegation

val error_to_string : error -> string
(** The Rust [CapabilityError] display text. *)

val default_ttl : float
(** Seconds a capability stays usable (300, as [DEFAULT_CAPABILITY_TTL]). *)

val mint :
  'p Perm.t ->
  Policy.engine ->
  ?context:Policy.context ->
  ?ttl:float ->
  subject:string ->
  resource:string ->
  unit ->
  (('p, 'r) t, error) result

val subject : ('p, 'r) t -> string
val resource_id : ('p, 'r) t -> string
val permission_name : ('p, 'r) t -> string
val expires_at : ('p, 'r) t -> float

type use_error = Expired

val use_error_to_string : use_error -> string
val ensure_active : ('p, 'r) t -> (unit, use_error) result

val weaken : ('hi, 'lo) Perm.implies -> 'lo Perm.t -> ('hi, 'r) t -> ('lo, 'r) t
(** Use a stronger capability where a weaker one is required, along a lattice
    edge (the [Implies] coercion). *)
