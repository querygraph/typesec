(* crates/typesec-wasm/src/{lib,memory}.rs without the wasm-bindgen layer. *)

open Typesec
module Mem = Typesec_memory

let ( let* ) = Result.bind

let compile policy_yaml = function
  | "rbac" -> Compiled.compile policy_yaml Compiled.Rbac
  | "odrl" -> Compiled.compile policy_yaml Compiled.Odrl
  | other -> Error (Printf.sprintf "unknown policy format '%s' (wasm supports rbac and odrl)" other)

let context purpose : Policy.context = { Policy.purpose; custom = [] }

(* serde_json::from_str with a message prefix; [Vec<Value>] for bindings. *)
let parse_value prefix raw = Result.map_error (fun e -> prefix ^ e) (Json.parse raw)

let parse_values prefix raw =
  Result.map_error (fun e -> prefix ^ e) (Typesec_serde.Serde_de.(from_string raw (seq (fun r -> Json.parse_value r 0))))

let dialect_or_err name =
  match Dialects.find name with Some d -> Ok d | None -> Error (Dialects.unknown_dialect_message name)

module Gate = struct
  type t = Policy.engine

  let create ~policy_yaml ~format = compile policy_yaml format

  let check engine ~subject ~action ~resource ~purpose =
    let allowed, reason =
      match Policy.check engine ~subject ~action ~resource (context purpose) with
      | Policy.Allow -> (true, None)
      | Policy.Deny r -> (false, Some r)
      | Policy.Delegate d -> (false, Some (Policy.delegation_to_string d))
    in
    Json.to_string
      (Json.obj
         [ ("allowed", Json.Bool allowed); ("subject", Json.String subject); ("action", Json.String action);
           ("resource", Json.String resource); ("reason", Json.opt_string reason) ])
end

module Tool_gate = struct
  type t = Tool_guard.t

  (* `binding_from_value`; serde's map iterates arg_globs in key order. *)
  let binding_of (spec : Json.t) =
    let get k = match spec with Json.Object kv -> List.assoc_opt k kv | _ -> None in
    let field k =
      match get k with Some (Json.String s) -> Ok s | _ -> Error (Printf.sprintf "tool binding is missing string '%s'" k)
    in
    let* tool = field "tool" in
    let* action = field "action" in
    let* resource = field "resource" in
    let b = Tool_guard.binding ~tool ~action ~resource in
    let b = match get "resource_arg" with Some (Json.String a) -> { b with resource_arg = Some a } | _ -> b in
    let b =
      match get "required_args" with
      | Some (Json.Array xs) -> { b with required_args = b.required_args @ List.filter_map Json.as_string xs }
      | _ -> b
    in
    let* b =
      match get "arg_globs" with
      | Some (Json.Object globs) ->
          List.fold_left
            (fun acc (arg, pattern) ->
              let* b = acc in
              match pattern with
              | Json.String p -> Tool_guard.with_arg_glob b arg p
              | _ -> Error "arg_globs values must be strings")
            (Ok b) globs
      | _ -> Ok b
    in
    match get "args_schema" with Some schema -> Tool_guard.with_args_schema b schema | None -> Ok b

  let create ~policy_yaml ~format ~bindings_json =
    let* engine = compile policy_yaml format in
    let* specs = parse_values "bindings are not valid JSON: " bindings_json in
    let guard = Tool_guard.create engine in
    let* () =
      List.fold_left
        (fun acc spec ->
          let* () = acc in
          let* b = binding_of spec in
          Ok (Tool_guard.bind guard b))
        (Ok ()) specs
    in
    Ok guard

  let check_tool guard ~subject ~tool_name ~arguments_json ~purpose =
    let* arguments =
      match arguments_json with None -> Ok (Json.Object []) | Some raw -> parse_value "arguments are not valid JSON: " raw
    in
    let g = Tool_guard.check guard ~subject { call_id = None; tool_name; arguments } (context purpose) in
    Ok
      (Json.to_string
         (Json.obj
            [ ("allowed", Json.Bool (Tool_guard.is_allowed g)); ("tool_name", Json.String tool_name);
              ("action", Json.opt_string g.action); ("resource", Json.opt_string g.resource);
              ("reason", Json.opt_string (Tool_guard.reason g)) ]))

  let guard_json guard ~subject ~payload_json ~dialect ~purpose =
    let* codec = dialect_or_err dialect in
    let* payload = parse_value "payload is not valid JSON: " payload_json in
    let* requests = try Ok (codec.parse payload) with Dialects.Malformed e -> Error e in
    let ctx = context purpose in
    let report =
      List.map
        (fun (r : Tool_guard.request) ->
          let g = Tool_guard.check guard ~subject r ctx in
          Json.obj
            [ ("tool_name", Json.String r.tool_name); ("call_id", Json.opt_string r.call_id);
              ("action", Json.opt_string g.action); ("resource", Json.opt_string g.resource);
              ("allowed", Json.Bool (Tool_guard.is_allowed g)); ("reason", Json.opt_string (Tool_guard.reason g));
              ("denial", Option.value (codec.denial g) ~default:Json.Null) ])
        requests
    in
    Ok (Json.to_string (Json.Array report))

  let filter_tools guard ~subject ~tools_json ~dialect ~purpose =
    let* codec = dialect_or_err dialect in
    let* tools = parse_value "tools are not valid JSON: " tools_json in
    let ctx = context purpose in
    Ok (Json.to_string (codec.filter tools (fun name -> Tool_guard.allows_listing guard ~subject name ctx)))
end

module Memory_vault = struct
  type t = Mem.Vault.plain Mem.Router.t

  let create ~policy_yaml ~format =
    let* engine = compile policy_yaml format in
    let vault = Mem.Vault.create (fst (Mem.Store.in_memory ())) in
    Ok (Mem.Router.create ~max_clearance:Mem.Label.Secret vault engine)

  let call router ~subject tool args =
    match Mem.Router.handle router ~subject { call_id = None; tool_name = tool; arguments = Json.obj args } (context None) with
    | Ok v -> Ok (Json.to_string v)
    | Error e -> Error (Mem.Error.to_string e)

  let optional k = function Some v -> [ (k, Json.String v) ] | None -> []

  let remember router ~subject ~space ~text ~kind =
    call router ~subject Mem.Router.tool_remember ([ ("space", Json.String space); ("text", Json.String text) ] @ optional "kind" kind)

  let recall router ~subject ~space ~query ~clearance =
    call router ~subject Mem.Router.tool_recall ((("space", Json.String space) :: optional "query" query) @ optional "clearance" clearance)

  let forget router ~subject ~space ~ids =
    call router ~subject Mem.Router.tool_forget [ ("space", Json.String space); ("ids", Json.Array (List.map Json.string ids)) ]
end
