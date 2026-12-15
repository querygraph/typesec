(** Unforgeable capabilities ([typesec_core::Capability<P, R>]).

    A [('p, 'r) t] proves that a policy engine allowed permission ['p] on one
    resource of kind ['r] for one subject. The type is abstract and the mint
    functions are its only constructors: there is no way to build one without
    running an engine, and every mint is audited.

    Unlike Rust, OCaml cannot make a value non-[Clone]: a capability can be
    shared freely once held. Leases, revocation and the use-time resource and
    subject comparisons are what bound its use. *)

type ('p, 'r) t

(** {1 Identity} *)

type id
(** Names one minted proof ([CapabilityId]), unique within the process. *)

val id : ('p, 'r) t -> id
val id_to_string : id -> string
(** ["cap-<n>"], the Rust [Display]. *)

val id_equal : id -> id -> bool

(** {1 Revocation} *)

module Epoch : sig
  type t
  (** [RevocationEpoch]: a shared counter. Bumping it revokes every
      capability minted against it before the bump. *)

  val create : unit -> t
  val revoke_all : t -> unit
  val current : t -> int
end

module Revocation_list : sig
  type t
  (** [CapabilityRevocationList]: revoke individual minted proofs. *)

  val create : unit -> t
  val revoke : t -> id -> unit
  val is_revoked : t -> id -> bool
end

(** {1 Minting} *)

type error = Denied of string | Unhandled_delegation | Engine_error of string

val error_to_string : error -> string
(** The Rust [CapabilityError] display text. *)

val default_ttl : float
(** Seconds a capability stays usable (300, as [DEFAULT_CAPABILITY_TTL]). *)

type options = {
  ttl : float;  (** lease length in seconds *)
  revocation : Epoch.t option;
  revocation_list : Revocation_list.t option;
  context : Policy.context;  (** passed to the engine while minting *)
}
(** [MintOptions]. *)

val default_options : options
val with_revocation_list : Revocation_list.t -> options -> options

val mint :
  'p Perm.t ->
  Policy.engine ->
  ?context:Policy.context ->
  ?ttl:float ->
  subject:string ->
  resource:string ->
  unit ->
  (('p, 'r) t, error) result
(** Mint for a resource id with the default options, optionally overriding
    the context and the lease. *)

val mint_for_id :
  'p Perm.t -> Policy.engine -> options -> subject:string -> resource:string -> (('p, 'r) t, error) result
(** [mint_capability_for_id]: the engine is asked
    [check_with_context subject (Perm.name p) resource options.context], the
    decision is audited, and only [Allow] yields a capability. *)

val mint_capability : 'p Perm.t -> Policy.engine -> subject:string -> 'r Resource.t -> (('p, 'r) t, error) result
(** [mint_capability]: for a typed resource instance, default options. *)

val mint_capability_with :
  'p Perm.t -> Policy.engine -> options -> subject:string -> 'r Resource.t -> (('p, 'r) t, error) result
(** [mint_capability_with]. *)

(** {1 Inspection} *)

val subject : ('p, 'r) t -> string
val resource_id : ('p, 'r) t -> string
val permission : ('p, 'r) t -> 'p Perm.t
val permission_name : ('p, 'r) t -> string
val issued_at : ('p, 'r) t -> float
val expires_at : ('p, 'r) t -> float

val is_fresh : ('p, 'r) t -> max_age:float -> bool
(** Minted within the last [max_age] seconds (bounds the TOCTOU window). *)

val is_expired : ('p, 'r) t -> bool
val is_revoked : ('p, 'r) t -> bool

type use_error =
  | Expired
  | Revoked of { minted_epoch : int; current_epoch : int }
  | Revoked_by_id of id

val use_error_to_string : use_error -> string

val ensure_active : ('p, 'r) t -> (unit, use_error) result
(** Not expired, not revoked by epoch, not revoked by id (checked in that
    order). *)

val to_string : ('p, 'r) t -> string
(** [Display]: ["Capability(<subject> <permission> on <resource>)"]. *)

(** {1 Attenuation} *)

val weaken : ('hi, 'lo) Perm.implies -> 'lo Perm.t -> ('hi, 'r) t -> ('lo, 'r) t
(** Use a stronger capability where a weaker one is required, along a lattice
    edge (the [Implies] coercion, Rust [coerce] / [coerce_ref]). The derived
    capability keeps the full lease: same id, issue time, expiry and
    revocation binding. *)

val attenuated : ('p, 'r) t -> max_remaining:float -> ('p, 'r) t
(** A capability whose lease is capped at [max_remaining] seconds from now.
    The expiry only moves earlier. *)
