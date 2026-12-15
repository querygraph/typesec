(* Helpers shared by the expanders (typesec-macro/src/shared.rs): permission
   validation and PascalCase -> snake_case role names. *)

(* `Permission::name()` values of typesec-core, the list typesec-macro checks
   against (it has no `read_secret`, and neither does this one). *)
let known_permissions =
  [ "read"; "write"; "delete"; "execute"; "delegate"; "read_internal"; "read_sensitive"; "write_sensitive";
    "declassify"; "ai:infer"; "ai:train"; "ai:exfiltrate" ]

let check_permission ~loc name =
  if not (List.mem name known_permissions) then
    Ppxlib.Location.raise_errorf ~loc "unknown permission '%s' (expected one of: %s)" name
      (String.concat ", " known_permissions)

let is_upper c = c >= 'A' && c <= 'Z'
let is_lower c = c >= 'a' && c <= 'z'
let is_digit c = c >= '0' && c <= '9'

(* `pascal_to_snake`. Rust walks chars, but every test is on ASCII, and the
   bytes of a multi-byte UTF-8 char are never ASCII, so walking bytes gives
   the same string. *)
let pascal_to_snake (name : string) : string =
  let n = String.length name and b = Buffer.create (String.length name + 4) in
  let ends_with_underscore () = Buffer.length b > 0 && Buffer.nth b (Buffer.length b - 1) = '_' in
  String.iteri
    (fun i ch ->
      if is_upper ch then begin
        let starts_new_word =
          i > 0
          &&
          let prev = name.[i - 1] in
          is_lower prev || is_digit prev || (is_upper prev && i + 1 < n && is_lower name.[i + 1])
        in
        if starts_new_word && not (ends_with_underscore ()) then Buffer.add_char b '_';
        Buffer.add_char b (Char.lowercase_ascii ch)
      end
      else if ch = '-' then (if not (ends_with_underscore ()) then Buffer.add_char b '_')
      else Buffer.add_char b ch)
    name;
  Buffer.contents b

(* Split a comma list the way the Rust attribute parsers do: trim each item
   (Rust `str::trim`, Unicode whitespace) and drop empty ones. *)
let split_list (s : string) : string list =
  String.split_on_char ',' s |> List.map Unicode_trim.trim |> List.filter (( <> ) "")

let is_module_name s =
  s <> ""
  && is_upper s.[0]
  && String.for_all (fun c -> is_upper c || is_lower c || is_digit c || c = '_' || c = '\'') s

(* `role = Module : Typesec_role.S = struct let name = ... end`. *)
let role_module ~loc ~(module_name : string) ~(name : string) ~(perms : string list) ~(resources : string list) =
  let open Ppxlib in
  let open Ast_builder.Default in
  let strings l = elist ~loc (List.map (estring ~loc) l) in
  let body =
    pmod_structure ~loc
      [%str
        let name = [%e estring ~loc name]
        let permission_names = [%e strings perms]
        let resource_patterns = [%e strings resources]]
  in
  let typed = pmod_constraint ~loc body (pmty_ident ~loc { loc; txt = Longident.parse "Typesec_role.S" }) in
  pstr_module ~loc (module_binding ~loc ~name:{ loc; txt = Some module_name } ~expr:typed)
