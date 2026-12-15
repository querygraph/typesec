(* The ppx counterparts of typesec-macro, registered with ppxlib:
   [@@deriving typesec_role], [%%typesec_policy], let%typesec_tool. *)

open Ppxlib

let pascal_to_snake = Shared.pascal_to_snake
let known_permissions = Shared.known_permissions

(* For tests: expand a policy DSL source; Error (message, start, stop) with
   byte offsets into it, as Rust's unit tests call `policy_impl`. *)
let policy_roles (src : string) : ((string * string * string list * string list) list, string * int * int) result =
  match Policy_dsl.roles_of_string src with
  | roles -> Ok (List.map (fun (r : Policy_dsl.role) -> (r.module_name, r.name, r.permissions, r.resources)) roles)
  | exception Policy_dsl.Dsl_error (m, a, b) -> Error (m, a, b)

let policy_extension =
  Extension.V3.declare "typesec_policy" Extension.Context.structure_item
    Ast_pattern.(pstr __)
    (fun ~ctxt payload ->
      let loc = Expansion_context.Extension.extension_point_loc ctxt in
      let open Ast_builder.Default in
      pstr_include ~loc (include_infos ~loc (pmod_structure ~loc (Policy_dsl.expand ~loc payload))))

let () =
  Role_derive.register ();
  Driver.register_transformation "typesec_ppx"
    ~rules:[ Context_free.Rule.extension policy_extension; Context_free.Rule.extension Tool_attr.extension ]
