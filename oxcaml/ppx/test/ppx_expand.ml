(* The typesec-macro integration tests through the ppx: tests/role_derive.rs,
   tests/policy_inheritance.rs, and typesec-agent's tests/tool_macro.rs. *)

let failures = ref 0
let check name cond = if not cond then (incr failures; Printf.printf "FAIL %s\n%!" name)

(* ---- role_derive.rs ---------------------------------------------------- *)

type analyst_read_only = AnalystReadOnly
[@@deriving typesec_role]
[@@role permissions = "read, read_sensitive", resources = "reports/*, metrics/*"]

type reader_struct = Reader [@@deriving typesec_role] [@@role permissions = "read", resources = "docs/*"]

(* a type that is not a unit-struct analogue is named after itself *)
type data_engineer = { id : string } [@@deriving typesec_role] [@@role permissions = "read,write,"]

let derive_uses_pascal_to_snake_naming () =
  (* `AnalystReadOnly` -> `analyst_read_only` (not `analystreadonly`), matching
     how [%%typesec_policy] names roles *)
  check "AnalystReadOnly.name" (AnalystReadOnly.name = "analyst_read_only");
  check "Reader.name" (Reader.name = "reader");
  check "Data_engineer.name" (Data_engineer.name = "data_engineer")

let derive_exposes_permissions_and_resources () =
  check "analyst perms" (AnalystReadOnly.permission_names = [ "read"; "read_sensitive" ]);
  check "analyst resources" (AnalystReadOnly.resource_patterns = [ "reports/*"; "metrics/*" ]);
  check "reader perms" (Reader.permission_names = [ "read" ]);
  check "reader resources" (Reader.resource_patterns = [ "docs/*" ]);
  check "empty items dropped" (Data_engineer.permission_names = [ "read"; "write" ] && Data_engineer.resource_patterns = []);
  ignore (AnalystReadOnly, Reader, { id = "" }.id)

(* ---- policy_inheritance.rs --------------------------------------------- *)

module Policy = struct
  [%%typesec_policy
  {|
    role Reader {
        can [read] on ["docs/*"];
    }
    role Writer extends Reader {
        can [write] on ["docs/drafts/*"];
    }
    role Editor extends Writer {
        can [delete] on ["docs/archive/*"];
    }
  |}]
end

let policy_macro_flattens_role_inheritance () =
  let open Policy in
  check "names" (Reader.name = "reader" && Writer.name = "writer" && Editor.name = "editor");
  check "reader perms" (Reader.permission_names = [ "read" ]);
  check "writer perms" (Writer.permission_names = [ "read"; "write" ]);
  check "editor perms" (Editor.permission_names = [ "read"; "write"; "delete" ]);
  check "reader res" (Reader.resource_patterns = [ "docs/*" ]);
  check "writer res" (Writer.resource_patterns = [ "docs/*"; "docs/drafts/*" ]);
  check "editor res" (Editor.resource_patterns = [ "docs/*"; "docs/drafts/*"; "docs/archive/*" ])

(* both macros name a role the same way, and the role works as an RBAC role *)
module Same = struct
  [%%typesec_policy {| role AnalystReadOnly { can [read, read_sensitive, read] on ["reports/*", "metrics/*", "reports/*"] } |}]
end

let derive_and_policy_agree () =
  check "same name" (Same.AnalystReadOnly.name = AnalystReadOnly.name);
  check "dedup" (Same.AnalystReadOnly.permission_names = AnalystReadOnly.permission_names);
  check "dedup res" (Same.AnalystReadOnly.resource_patterns = AnalystReadOnly.resource_patterns);
  let role = Typesec_role.to_rbac_role (module AnalystReadOnly) in
  let engine =
    Typesec.Rbac.create { roles = [ role ]; assignments = [ { subject = "agent:a"; roles = [ role.name ] } ] }
  in
  match engine with
  | Error e -> check ("rbac: " ^ e) false
  | Ok t ->
      check "rbac allow" (Typesec.Rbac.check t ~subject:"agent:a" ~action:"read_sensitive" ~resource:"reports/q1" = Allow);
      check "rbac deny" (Typesec.Rbac.check t ~subject:"agent:a" ~action:"write" ~resource:"reports/q1" <> Allow)

(* ---- typesec-agent tests/tool_macro.rs ---------------------------------- *)

let%typesec_tool read_report (_args : Typesec.Json.t) = "the report"
[@@tool action = "read", resource = "reports/unspecified", resource_arg = "report", required_args = "report"]

let%typesec_tool deploy () = () [@@tool name = "infra.deploy", action = "execute", resource = "infra/prod"]

let policy =
  {|
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|}

let generated_bindings_carry_the_declaration () =
  check "fn untouched" (read_report (Typesec.Json.Object []) = "the report");
  let b = read_report_binding () in
  check "tool" (b.tool = "read_report");
  check "action" (b.action = "read");
  check "resource_arg" (b.resource_arg = Some "report");
  check "required_args" (b.required_args = [ "report" ]);
  let named = deploy_binding () in
  deploy ();
  check "named tool" (named.tool = "infra.deploy");
  check "named resource" (named.resource = "infra/prod")

let generated_binding_guards_calls_end_to_end () =
  match Typesec.Rbac.of_yaml policy with
  | Error e -> check ("policy: " ^ e) false
  | Ok engine ->
      let guard = Typesec.Tool_guard.create (Typesec.Rbac.engine engine) in
      Typesec.Tool_guard.bind guard (read_report_binding ());
      let call args : Typesec.Tool_guard.request = { call_id = None; tool_name = "read_report"; arguments = args } in
      let ctx = Typesec.Policy.empty_context in
      let allowed =
        Typesec.Tool_guard.check guard ~subject:"agent:analyst" (call (Typesec.Json.Object [ ("report", Typesec.Json.String "reports/q1") ])) ctx
      in
      check "allowed" (Typesec.Tool_guard.is_allowed allowed);
      let missing = Typesec.Tool_guard.check guard ~subject:"agent:analyst" (call (Typesec.Json.Object [])) ctx in
      check "missing required denied" (not (Typesec.Tool_guard.is_allowed missing))

let () =
  derive_uses_pascal_to_snake_naming ();
  derive_exposes_permissions_and_resources ();
  policy_macro_flattens_role_inheritance ();
  derive_and_policy_agree ();
  generated_bindings_carry_the_declaration ();
  generated_binding_guards_calls_end_to_end ();
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "ppx expansion tests passed"
