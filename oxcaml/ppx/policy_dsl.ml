(* `[%%typesec_policy {| ... |}]` (typesec-macro/src/policy_dsl.rs): one
   [module Name : Typesec_role.S] per role, permissions and resources
   flattened through `extends`, de-duplicated, parents first.

   The DSL is the Rust macro's, verbatim, inside a string; use a quoted
   string ([{| |}]) so error locations point into it (with "..." strings
   errors point at the whole literal, as escapes shift offsets). *)

open Policy_parse

exception Dsl_error of string * int * int

let flatten (roles : role_def array) (index : (string, int) Hashtbl.t) (idx : int) : string list * string list =
  let rec go idx visiting =
    let role = roles.(idx) in
    if List.mem role.name.id visiting then
      raise (Dsl_error (Printf.sprintf "circular role inheritance detected for `%s`" role.name.id, role.name.a, role.name.b));
    let visiting = role.name.id :: visiting in
    let perms, resources =
      match role.parent with
      | None -> ([], [])
      | Some p -> (
          match Hashtbl.find_opt index p.id with
          | None -> raise (Dsl_error (Printf.sprintf "role `%s` extends unknown role `%s`" role.name.id p.id, p.a, p.b))
          | Some pi -> go pi visiting)
    in
    let perms =
      List.fold_left
        (fun acc (p : ident) ->
          if not (List.mem p.id Shared.known_permissions) then
            raise
              (Dsl_error
                 ( Printf.sprintf "unknown permission '%s' (expected one of: %s)" p.id (String.concat ", " Shared.known_permissions),
                   p.a, p.b ));
          if List.mem p.id acc then acc else acc @ [ p.id ])
        perms role.perms
    in
    let resources = List.fold_left (fun acc (s, _, _) -> if List.mem s acc then acc else acc @ [ s ]) resources role.resources in
    (perms, resources)
  in
  go idx []

type role = { module_name : string; name : string; permissions : string list; resources : string list }

(* Parse and flatten; errors carry byte offsets into [src]. *)
let roles_of_string (src : string) : role list =
  let defs =
    try Array.of_list (parse (Policy_lexer.lex src) ~stop:(String.length src)) with
    | Policy_lexer.Error (m, a, b) -> raise (Dsl_error (m, a, b))
  in
  let index = Hashtbl.create 16 in
  Array.iteri (fun i (r : role_def) -> Hashtbl.replace index r.name.id i) defs;
  Array.to_list
    (Array.mapi
       (fun i (r : role_def) ->
         if not (Shared.is_module_name r.name.id) then
           raise (Dsl_error (Printf.sprintf "role `%s` must be an OCaml module name (an ASCII capitalised identifier)" r.name.id, r.name.a, r.name.b));
         let permissions, resources = flatten defs index i in
         { module_name = r.name.id; name = Shared.pascal_to_snake r.name.id; permissions; resources })
       defs)

(* Source location of bytes [a, b) of a string literal whose content starts
   at [start] (exact for quoted strings, where content = source). *)
let sub_loc (lit : Ppxlib.location) ~(raw : bool) (content : string) a b : Ppxlib.location =
  if not raw then lit
  else
    let pos_at off =
      let p = ref lit.loc_start in
      for i = 0 to min off (String.length content) - 1 do
        if content.[i] = '\n' then p := { !p with pos_lnum = !p.pos_lnum + 1; pos_bol = !p.pos_cnum + i + 1 }
      done;
      { !p with pos_cnum = lit.loc_start.pos_cnum + off }
    in
    { lit with loc_start = pos_at a; loc_end = pos_at b }

let expand ~loc (payload : Ppxlib.structure) : Ppxlib.structure =
  match payload with
  | [ { pstr_desc = Pstr_eval ({ pexp_desc = Pexp_constant (Pconst_string (src, sloc, delim)); _ }, _); _ } ] -> (
      match roles_of_string src with
      | roles ->
          List.map
            (fun r -> Shared.role_module ~loc ~module_name:r.module_name ~name:r.name ~perms:r.permissions ~resources:r.resources)
            roles
      | exception Dsl_error (m, a, b) -> Ppxlib.Location.raise_errorf ~loc:(sub_loc sloc ~raw:(delim <> None) src a b) "%s" m)
  | _ -> Ppxlib.Location.raise_errorf ~loc "typesec_policy expects a string: [%%%%typesec_policy {| role Name { can [read] on [\"docs/*\"]; } |}]"
