(** The [Role] trait of [typesec_core::role]: what [[@@deriving typesec_role]],
    [[%%typesec_policy]] and the RBAC code generator produce for a role. *)

module type S = sig
  val name : string
  (** The role's snake_case name, as policy files spell it. *)

  val permission_names : string list
  (** Permission names ([Typesec.Perm.name] values), inherited ones first. *)

  val resource_patterns : string list
  (** Resource glob patterns, inherited ones first. *)
end

type t = (module S)

val name : t -> string
val permission_names : t -> string list
val resource_patterns : t -> string list

val to_rbac_role : t -> Typesec.Rbac.role
(** The role as an RBAC role definition (already flattened: no [inherits]). *)
