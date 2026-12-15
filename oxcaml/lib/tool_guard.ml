(* Deny-by-default tool-call guarding (`typesec_agent::interop::{call, guard}`):
   every tool a model may call is bound to an (action, resource) the policy
   decides on; an unbound tool is denied, arguments are checked before the
   policy sees the call, and resource arguments are refused if they could
   traverse paths. *)

type request = { call_id : string option; tool_name : string; arguments : Json.t }

type binding = {
  tool : string;
  action : string;
  resource : string;
  resource_arg : string option;
  required_args : string list;
  arg_globs : (string * Glob.t) list;
  args_schema : Json_schema.t option;
}

let binding ~tool ~action ~resource =
  { tool; action; resource; resource_arg = None; required_args = []; arg_globs = []; args_schema = None }

let malformed dialect detail = Printf.sprintf "malformed %s tool-call payload: %s" dialect detail

let with_arg_glob b arg pattern =
  match Glob.compile pattern ~kind:"argument" with
  | Ok g -> Ok { b with arg_globs = b.arg_globs @ [ (arg, g) ] }
  | Error e -> Error (malformed "binding" e)

let with_args_schema b schema =
  match Json_schema.compile schema with
  | Ok s -> Ok { b with args_schema = Some s }
  | Error e -> Error (malformed "binding" ("invalid args schema: " ^ e))

(* `check_path_value`: no backslash or control character, and no empty, `.`
   or `..` segment (a leading `scheme://` is allowed its empty segment). *)
let check_path_value (value : string) : (unit, string) result =
  if Array.exists (fun c -> c = Char.code '\\' || Utf8.is_control c) (Utf8.decode value) then
    Error "contains a backslash or control character"
  else
    let path =
      match Utf8.split_once ~sep:"://" value with
      | Some (scheme, rest)
        when scheme <> ""
             && (match scheme.[0] with 'a' .. 'z' | 'A' .. 'Z' -> true | _ -> false)
             && String.for_all (fun c -> match c with 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '+' | '-' | '.' -> true | _ -> false) scheme ->
          rest
      | _ -> value
    in
    let bad = List.mapi (fun i seg -> seg = "." || seg = ".." || (seg = "" && i > 0)) (String.split_on_char '/' path) in
    if List.mem true bad then Error "contains an empty, '.' or '..' path segment" else Ok ()

let arg_string args key = Option.bind (Json.get key args) Json.as_string

let validate_arguments (b : binding) (args : Json.t) : (unit, string) result =
  let ( let* ) = Result.bind in
  let* () =
    match b.args_schema with
    | None -> Ok ()
    | Some s ->
        Result.map_error (fun e -> Printf.sprintf "tool '%s' arguments failed schema validation: %s" b.tool e) (Json_schema.check s args)
  in
  let* () =
    match List.find_opt (fun r -> Json.get r args = None) b.required_args with
    | Some r -> Error (Printf.sprintf "tool '%s' requires argument '%s'" b.tool r)
    | None -> Ok ()
  in
  List.fold_left
    (fun acc (arg, glob) ->
      let* () = acc in
      match arg_string args arg with
      | None -> Error (Printf.sprintf "tool '%s' requires string argument '%s' matching its declared pattern" b.tool arg)
      | Some value -> (
          match check_path_value value with
          | Error why -> Error (Printf.sprintf "tool '%s' argument '%s' value '%s' %s" b.tool arg value why)
          | Ok () ->
              if Glob.matches glob value then Ok ()
              else Error (Printf.sprintf "tool '%s' argument '%s' value '%s' does not match the allowed pattern" b.tool arg value)))
    (Ok ()) b.arg_globs

let resolve_resource (b : binding) (args : Json.t) : (string, string) result =
  match b.resource_arg with
  | None -> Ok b.resource
  | Some arg -> (
      match arg_string args arg with
      | None -> Error (Printf.sprintf "tool '%s' requires string argument '%s' to name the resource" b.tool arg)
      | Some value -> (
          match check_path_value value with
          | Error why -> Error (Printf.sprintf "tool '%s' resource argument '%s' value '%s' %s" b.tool arg value why)
          | Ok () -> Ok value))

type verdict = Allow | Deny of string | Delegate of string

type guarded = { request : request; action : string option; resource : string option; verdict : verdict }

let is_allowed g = g.verdict = Allow
let reason g = match g.verdict with Allow -> None | Deny r | Delegate r -> Some r

let denial_message g =
  match g.verdict with
  | Allow -> None
  | Deny r -> Some (Printf.sprintf "Tool call '%s' was denied by security policy: %s" g.request.tool_name r)
  | Delegate r -> Some (Printf.sprintf "Tool call '%s' was not authorized (no policy engine decided): %s" g.request.tool_name r)

type t = { engine : Policy.engine; bindings : (string, binding) Hashtbl.t }

let create engine = { engine; bindings = Hashtbl.create 8 }
let bind t b = Hashtbl.replace t.bindings b.tool b

let allows_listing t ~subject tool ctx =
  match Hashtbl.find_opt t.bindings tool with
  | None -> false
  | Some b ->
      b.resource_arg <> None
      || Policy.check t.engine ~subject ~action:b.action ~resource:b.resource ctx = Policy.Allow

let check t ~subject (request : request) ctx : guarded =
  match Hashtbl.find_opt t.bindings request.tool_name with
  | None ->
      { request; action = None; resource = None;
        verdict = Deny (Printf.sprintf "tool '%s' has no typesec binding (deny by default)" request.tool_name) }
  | Some b -> (
      let denied reason = { request; action = Some b.action; resource = None; verdict = Deny reason } in
      match validate_arguments b request.arguments with
      | Error reason -> denied reason
      | Ok () -> (
          match resolve_resource b request.arguments with
          | Error reason -> denied reason
          | Ok resource ->
              let verdict =
                match Policy.check t.engine ~subject ~action:b.action ~resource ctx with
                | Policy.Allow -> Allow
                | Policy.Deny r -> Deny r
                | Policy.Delegate d -> Delegate (Policy.delegation_to_string d)
              in
              { request; action = Some b.action; resource = Some resource; verdict }))
