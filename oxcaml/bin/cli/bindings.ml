(* The tool-bindings YAML shared by `mcp-gate` and `proxy`
   (`mcp_gate.rs` `BindingSpec` / `BindingsFile` / `build_guard`). *)

open Typesec

type spec = {
  tool : string;
  action : string;
  resource : string;
  resource_arg : string option;
  required_args : string list;
  arg_globs : (string * string) list; (* a HashMap in Rust: no defined order *)
  args_schema : Json.t option;
}

let decode (root : Yaml.node) : spec list =
  let open Yaml_decode in
  let top = fields ~path:"" ~what:"BindingsFile" root in
  required_list ~path:"" root top "tools" (fun ~path n ->
      let fs = fields ~path ~what:"BindingSpec" n in
      let arg_globs =
        match List.assoc_opt "arg_globs" fs with
        | None -> []
        | Some { Yaml.v = Yaml.Map entries; _ } ->
            let path = child path "arg_globs" in
            List.iteri
              (fun i (k, _) ->
                if List.exists (fun (k', _) -> k' = k) (List.filteri (fun j _ -> j < i) entries) then
                  fail_at ~path n (Printf.sprintf "duplicate entry with key %s" (debug_string k)))
              entries;
            List.map (fun (k, v) -> (k, string_of ~path:(child path k) v)) entries
        | Some { Yaml.v = Yaml.Null_node; _ } -> []
        | Some g -> fail_at ~path:(child path "arg_globs") g (Printf.sprintf "invalid type: %s, expected a map" (describe g))
      in
      let args_schema =
        match List.assoc_opt "args_schema" fs with
        | None -> None
        | Some s -> ( match to_json s with Json.Null -> None | j -> Some j)
      in
      { tool = required_string ~path n fs "tool"; action = required_string ~path n fs "action";
        resource = required_string ~path n fs "resource"; resource_arg = optional_string ~path fs "resource_arg";
        required_args = string_list ~path fs "required_args"; arg_globs; args_schema })

let parse (yaml : string) : (spec list, string) result = Common.decode_yaml yaml decode

(* `build_guard`. *)
let guard (engine : Policy.engine) (specs : spec list) : (Tool_guard.t, string) result =
  let ( let* ) = Result.bind in
  let g = Tool_guard.create engine in
  let rec go = function
    | [] -> Ok g
    | s :: rest ->
        let b = Tool_guard.binding ~tool:s.tool ~action:s.action ~resource:s.resource in
        let b = { b with resource_arg = s.resource_arg; required_args = s.required_args } in
        let* b =
          List.fold_left (fun acc (arg, pat) -> Result.bind acc (fun b -> Tool_guard.with_arg_glob b arg pat)) (Ok b) s.arg_globs
        in
        let* b = match s.args_schema with Some schema -> Tool_guard.with_args_schema b schema | None -> Ok b in
        Tool_guard.bind g b;
        go rest
  in
  go specs

(* Read, parse and build, failing with the Rust command's error chain. *)
let load_guard engine path =
  let yaml = Common.context ("failed to read bindings " ^ path) (Common.read_file path) in
  let specs = Common.context "failed to parse bindings YAML" (parse yaml) in
  Common.ok (guard engine specs)
