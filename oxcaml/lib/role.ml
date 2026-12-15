(* Roles ([typesec_core::Role]): a named collection of permissions over
   resource patterns. Implemented by hand-written modules; the Rust
   [#[derive(TypesecRole)]] macro has no OCaml counterpart. *)

module type S = sig
  val name : string
  (** Canonical role name, e.g. ["analyst"]. *)

  val permission_names : string list
  (** Permission names this role grants; they must match [Perm.name]. *)

  val resource_patterns : string list
  (** Resource glob patterns this role applies to. *)
end
