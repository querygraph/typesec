(* Driver for the differential check (differential.py) against the Rust
   `typesec generate` and the scratch oracle:
     gen_cli generate --policy P --out O [--ocaml]   mimics the CLI
     gen_cli raw                                     stdin YAML -> generate_rust, no validation
     gen_cli ddl                                     schema JSON, DDL script, application JSON *)

let read_file path =
  match In_channel.with_open_bin path In_channel.input_all with
  | s -> Ok s
  | exception Sys_error _ -> (
      match Unix.stat path with
      | _ -> Error "Permission denied (os error 13)"
      | exception Unix.Unix_error (e, _, _) -> Error (Typesec_codegen.io_error_message e))

let () =
  match List.tl (Array.to_list Sys.argv) with
  | "generate" :: "--policy" :: policy :: "--out" :: out :: rest -> (
      let target = if rest = [ "--ocaml" ] then Typesec_codegen.Ocaml else Typesec_codegen.Rust in
      match Result.bind (read_file policy) (fun yaml -> Typesec_codegen.generate ~target ~yaml ~out ()) with
      | Ok line -> print_endline line
      | Error e ->
          prerr_endline ("Error: " ^ e);
          exit 1)
  | [ "raw" ] -> (
      match Typesec.Rbac.policy_of_yaml (In_channel.input_all stdin) with
      | Ok p -> print_string (Typesec_codegen.rust p)
      | Error e -> print_string ("ERR " ^ e))
  | [ "ddl" ] -> (
      print_endline (Typesec_codegen.Graph_schema.pretty (Typesec_codegen.Graph_schema.to_json Typesec_codegen.company_graph_schema));
      print_endline Typesec_codegen.company_graph_cypher_constraints;
      match Typesec_codegen.apply_company_graph_cypher_constraints () with
      | Ok a -> print_endline (Typesec_codegen.Graph_schema.pretty (Typesec_codegen.application_json a))
      | Error e -> prerr_endline e; exit 1)
  | _ ->
      prerr_endline "usage: gen_cli generate --policy P --out O [--ocaml] | raw | ddl";
      exit 2
