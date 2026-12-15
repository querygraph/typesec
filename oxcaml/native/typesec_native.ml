(* The Python bridge: one entry point, `typesec_call op request_json`, that
   returns `{"ok": value}` or `{"err": {"type": ..., "msg": ...}}` where type
   is the Python exception class the Rust (PyO3) binding raises. Gates live
   in handle tables; Python frees them when its wrapper is collected. *)

open Typesec

exception Py_error of string * string (* exception class, message *)

let value_error msg = raise (Py_error ("ValueError", msg))
let permission_error msg = raise (Py_error ("PermissionError", msg))
let ok_or_value = function Ok v -> v | Error e -> value_error e

(* ---- request fields ---------------------------------------------------- *)

let field req k = match Json.get k req with Some v -> v | None -> value_error ("missing request field " ^ k)
let str req k = match field req k with Json.String s -> s | _ -> value_error ("request field " ^ k ^ " must be a string")
let opt_str req k = match Json.get k req with None | Some Json.Null -> None | Some (Json.String s) -> Some s | _ -> value_error k
let int_field req k = match field req k with Json.Number (Json.Int s) -> int_of_string s | _ -> value_error k

let context req : Policy.context =
  let custom =
    match Json.get "context" req with
    | Some (Json.Object kv) -> List.map (fun (k, v) -> (k, match v with Json.String s -> s | _ -> value_error "context")) kv
    | _ -> []
  in
  { Policy.purpose = opt_str req "purpose"; custom }

let engine_of req =
  let yaml = str req "policy" in
  let fmt = ok_or_value (Compiled.detect (opt_str req "format") yaml) in
  ok_or_value (Compiled.compile yaml fmt)

let decision ~subject ~action ~resource (allowed, reason) =
  Json.obj
    [ ("allowed", Json.Bool allowed); ("subject", Json.String subject); ("action", Json.String action);
      ("resource", Json.String resource); ("reason", Json.opt_string reason) ]

(* ---- handle tables ----------------------------------------------------- *)

module Mem = Typesec_memory

type gate = Plain of Policy.engine | Tools of Tool_guard.t | Memory_gate of Mem.Vault.plain Mem.Router.t

let gates : (int, gate) Hashtbl.t = Hashtbl.create 16
let next_handle = ref 1

let register g =
  let h = !next_handle in
  incr next_handle;
  Hashtbl.replace gates h g;
  Json.int h

let lookup req = match Hashtbl.find_opt gates (int_field req "handle") with Some g -> g | None -> value_error "gate was freed"

(* ---- ToolGate ---------------------------------------------------------- *)

let binding_of (spec : (string * Json.t) list) =
  let s k = match List.assoc_opt k spec with Some (Json.String v) -> Some v | _ -> None in
  let need k = match s k with Some v -> v | None -> value_error (Printf.sprintf "tool binding is missing '%s'" k) in
  let tool = need "tool" in
  let action = need "action" in
  let resource = need "resource" in
  let b = Tool_guard.binding ~tool ~action ~resource in
  let b = match s "resource_arg" with Some a -> { b with resource_arg = Some a } | None -> b in
  let b =
    match s "required_args" with
    | Some r -> { b with required_args = List.filter (fun a -> a <> "") (List.map Utf8.trim (String.split_on_char ',' r)) }
    | None -> b
  in
  let b =
    List.fold_left
      (fun b (k, v) ->
        match (Utf8.strip_prefix ~prefix:"arg_glob:" k, v) with
        | Some arg, Json.String pattern -> ok_or_value (Tool_guard.with_arg_glob b arg pattern)
        | _ -> b)
      b spec
  in
  match s "args_schema" with
  | None -> b
  | Some raw -> (
      match Json.parse raw with
      | Error e -> value_error ("args_schema is not valid JSON: " ^ e)
      | Ok schema -> ok_or_value (Tool_guard.with_args_schema b schema))

let dialect_of req =
  let name = str req "dialect" in
  match Dialects.find name with Some d -> d | None -> value_error (Dialects.unknown_dialect_message name)

let parse_json prefix raw = match Json.parse raw with Ok v -> v | Error e -> value_error (prefix ^ e)

let tool_ops op req (guard : Tool_guard.t) =
  let subject = str req "subject" and ctx = context req in
  match op with
  | "tool_check" ->
      let tool = str req "tool" in
      let arguments = match opt_str req "arguments_json" with None -> Json.Object [] | Some raw -> parse_json "arguments_json is not valid JSON: " raw in
      let g = Tool_guard.check guard ~subject { call_id = None; tool_name = tool; arguments } ctx in
      decision ~subject
        ~action:(Option.value g.action ~default:tool)
        ~resource:(Option.value g.resource ~default:"<unresolved>")
        (Tool_guard.is_allowed g, Tool_guard.reason g)
  | "tool_guard" ->
      let codec = dialect_of req in
      let payload = parse_json "payload is not valid JSON: " (str req "payload") in
      let requests = try codec.parse payload with Dialects.Malformed e -> value_error e in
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
      Json.String (Json.to_string (Json.Array report))
  | "tool_filter" ->
      let codec = dialect_of req in
      let tools = parse_json "tools are not valid JSON: " (str req "tools") in
      Json.String (Json.to_string (codec.filter tools (fun name -> Tool_guard.allows_listing guard ~subject name ctx)))
  | _ -> value_error ("unknown op " ^ op)

(* ---- MemoryGate -------------------------------------------------------- *)

(* `memorygate.rs`: every call is a normalized memory tool call through the
   router, which mints the capability through the policy engine. *)
let memory_result = function
  | Ok v -> v
  | Error e -> if Mem.Error.is_permission_error e then permission_error (Mem.Error.to_string e) else value_error (Mem.Error.to_string e)

let memory_call r ~subject tool args purpose =
  let ctx = { Policy.purpose; custom = [] } in
  memory_result (Mem.Router.handle r ~subject (Tool_guard.{ call_id = None; tool_name = tool; arguments = Json.obj args }) ctx)

let memory_ops op req r =
  let subject = str req "subject" and space = ("space", Json.String (str req "space")) in
  let optional k = match opt_str req k with Some v -> [ (k, Json.String v) ] | None -> [] in
  match op with
  | "mem_remember" ->
      let text = str req "text" in
      let result = memory_call r ~subject Mem.Router.tool_remember ((space :: [ ("text", Json.String text) ]) @ optional "kind") None in
      Json.String (Option.value (Json.get_string "id" result) ~default:"")
  | "mem_recall" ->
      let result = memory_call r ~subject Mem.Router.tool_recall ((space :: optional "query") @ optional "clearance") (opt_str req "purpose") in
      Json.String (Json.to_string result)
  | "mem_forget" ->
      let ids = match field req "ids" with Json.Array xs -> List.filter_map Json.as_string xs | _ -> [] in
      let result = memory_call r ~subject Mem.Router.tool_forget [ space; ("ids", Json.Array (List.map Json.string ids)) ] None in
      Json.Array (match Json.get "forgotten" result with Some (Json.Array xs) -> List.filter (function Json.String _ -> true | _ -> false) xs | _ -> [])
  | _ -> value_error ("unknown op " ^ op)

(* ---- dispatch ---------------------------------------------------------- *)

let dispatch op req : Json.t =
  match op with
  | "check" ->
      let engine = engine_of req in
      let subject = str req "subject" and action = str req "action" and resource = str req "resource" in
      decision ~subject ~action ~resource (Compiled.decision (Policy.check engine ~subject ~action ~resource (context req)))
  | "validate" -> ignore (engine_of req); Json.Null
  | "gate_new" -> register (Plain (engine_of req))
  | "gate_check" -> (
      match lookup req with
      | Plain engine ->
          let subject = str req "subject" and action = str req "action" and resource = str req "resource" in
          decision ~subject ~action ~resource (Compiled.decision (Policy.check engine ~subject ~action ~resource (context req)))
      | _ -> value_error "not a TypesecGate")
  | "tool_new" ->
      let engine = engine_of req in
      let guard = Tool_guard.create engine in
      (match field req "tools" with
       | Json.Array specs -> List.iter (function Json.Object spec -> Tool_guard.bind guard (binding_of spec) | _ -> value_error "tools") specs
       | _ -> value_error "tools");
      register (Tools guard)
  | "tool_check" | "tool_guard" | "tool_filter" -> (
      match lookup req with Tools g -> tool_ops op req g | _ -> value_error "not a ToolGate")
  | "mem_new" ->
      let vault = Mem.Vault.create (fst (Mem.Store.in_memory ())) in
      register (Memory_gate (Mem.Router.create ~max_clearance:Mem.Label.Secret vault (engine_of req)))
  | "mem_remember" | "mem_recall" | "mem_forget" -> (
      match lookup req with Memory_gate r -> memory_ops op req r | _ -> value_error "not a MemoryGate")
  | "free" -> Hashtbl.remove gates (int_field req "handle"); Json.Null
  | _ -> value_error ("unknown op " ^ op)

let call (op : string) (input : string) : string =
  let reply =
    match Json.parse input with
    | Error e -> Json.obj [ ("err", Json.obj [ ("type", Json.String "ValueError"); ("msg", Json.String ("bad request: " ^ e)) ]) ]
    | Ok req -> (
        match dispatch op req with
        | v -> Json.obj [ ("ok", v) ]
        | exception Py_error (ty, msg) -> Json.obj [ ("err", Json.obj [ ("type", Json.String ty); ("msg", Json.String msg) ]) ]
        | exception e ->
            Json.obj [ ("err", Json.obj [ ("type", Json.String "RuntimeError"); ("msg", Json.String (Printexc.to_string e)) ]) ])
  in
  Json.to_string reply

(* The runtime lock serializes every call into this module (see capi.c), so
   the handle table is never touched from two domains at once. *)
let () = (Callback.register [@alert "-unsafe_multidomain"]) "typesec_call" call
