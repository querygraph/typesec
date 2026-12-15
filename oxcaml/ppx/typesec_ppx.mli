(** ppx counterparts of the typesec-macro proc macros (see dune). Linking
    this library registers the rewriters; the values are for tests. *)

val pascal_to_snake : string -> string
(** The role-name rule shared by [@@deriving typesec_role] and
    [%%typesec_policy] (typesec-macro [shared::pascal_to_snake]). *)

val known_permissions : string list

val policy_roles :
  string -> ((string * string * string list * string list) list, string * int * int) result
(** Expand a [%%typesec_policy] source to (module, name, permissions,
    resources) per role, or the compile error with byte offsets. *)
