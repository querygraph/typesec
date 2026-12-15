(* `[@@deriving typesec_role]` (typesec-macro/src/role_derive.rs).

     type analyst_read_only = AnalystReadOnly
     [@@deriving typesec_role]
     [@@role permissions = "read, read_sensitive", resources = "reports/*, metrics/*"]

   generates [module AnalystReadOnly : Typesec_role.S] whose [name] is
   [pascal_to_snake "AnalystReadOnly"] = "analyst_read_only". The Rust derive
   names the role after the struct; here the unit-struct analogue is a type
   with one constant constructor, whose name is used. Any other type uses its
   own name, capitalised for the module ([pascal_to_snake] leaves a
   snake_case name as it is). *)

open Ppxlib

let role_attr =
  Attribute.declare "typesec.role" Attribute.Context.type_declaration Ast_pattern.(__) (fun p -> p)

let source_name (td : type_declaration) : string =
  match td.ptype_kind with
  | Ptype_variant [ { pcd_name = { txt; _ }; pcd_args = Pcstr_tuple []; pcd_res = None; _ } ] -> txt
  | _ -> String.capitalize_ascii td.ptype_name.txt

let missing = "TypesecRole requires a [@@role permissions = \"...\", resources = \"...\"] attribute"

(* (permissions, resources) from the attribute, validated as Rust does: each
   key's value is a string literal, permissions are known names. *)
let parse_attr ~loc (payload : payload) : string list * string list =
  let perms = ref [] and resources = ref [] in
  List.iter
    (fun (it : Attr_payload.item) ->
      match it with
      | Key_value { key = ("permissions" | "resources") as key; value = Some (s, sloc); _ } ->
          let l = Shared.split_list s in
          if key = "permissions" then (
            perms := l;
            List.iter (Shared.check_permission ~loc:sloc) l)
          else resources := l
      | Key_value { key = "permissions" | "resources"; item_loc; _ } ->
          Location.raise_errorf ~loc:item_loc "expected string literal"
      | Bare_key { key = "permissions" | "resources"; key_loc; _ } -> Location.raise_errorf ~loc:key_loc "expected `=`"
      | Key_value { key_loc = l; _ } | Bare_key { key_loc = l; _ } | Other l ->
          Location.raise_errorf ~loc:l "unknown role attribute key (expected 'permissions' or 'resources')")
    (Attr_payload.items payload ~loc);
  (!perms, !resources)

let expand_one ~loc (td : type_declaration) : structure_item =
  let module_name = source_name td in
  let payload = match Attribute.get role_attr td with Some p -> p | None -> Location.raise_errorf ~loc "%s" missing in
  let perms, resources = parse_attr ~loc:td.ptype_loc payload in
  if not (Shared.is_module_name module_name) then
    Location.raise_errorf ~loc:td.ptype_name.loc "TypesecRole needs an OCaml module name, got `%s`" module_name;
  Shared.role_module ~loc ~module_name ~name:(Shared.pascal_to_snake module_name) ~perms ~resources

let str_type_decl ~ctxt (_rec, tds) =
  let loc = Expansion_context.Deriver.derived_item_loc ctxt in
  List.map (expand_one ~loc) tds

let sig_type_decl ~ctxt (_rec, tds) =
  let loc = Expansion_context.Deriver.derived_item_loc ctxt in
  let open Ast_builder.Default in
  List.map
    (fun td ->
      (* validate exactly as the implementation will *)
      ignore (expand_one ~loc td);
      psig_module ~loc
        (module_declaration ~loc ~name:{ loc; txt = Some (source_name td) }
           ~type_:(pmty_ident ~loc { loc; txt = Longident.parse "Typesec_role.S" })))
    tds

let register () =
  Deriving.add "typesec_role"
    ~str_type_decl:(Deriving.Generator.V2.make_noarg str_type_decl)
    ~sig_type_decl:(Deriving.Generator.V2.make_noarg sig_type_decl)
  |> Deriving.ignore
