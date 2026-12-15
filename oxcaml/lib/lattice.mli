(** Runtime lattice promotion ([typesec_core::lattice::LatticeEngine],
    [implied_by], [implication_pairs]). The compile-time half of the lattice
    is [Perm.implies] and [Capability.weaken]; both halves read the one
    table in {!Perm.edges}. *)

val implication_pairs : (string * string) list
(** Every explicit [(higher, lower)] pair, in table order. *)

val implied_by : string -> string list
(** The permissions strictly above [permission] (table order). *)

val engine : Policy.engine -> Policy.engine
(** Wrap [inner]: an Allow passes through; otherwise each permission that
    implies the requested one is tried in table order and the first Allow
    promotes the request. If none allows, the inner engine's original
    verdict is returned. *)
