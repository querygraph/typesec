(* `typesec memory-serve` (`commands/memory_serve.rs`): Marciana memory as an
   MCP stdio server. Every tools/call runs the deny-by-default guard first,
   then the router, which mints the capability through the policy engine. *)

open Typesec
module Mem = Typesec_memory

type t = { guard : Tool_guard.t; router : Mem.Vault.plain Mem.Router.t; subject : string; ctx : Policy.context }

let parse_label name = match Mem.Label.parse name with Some l -> Ok l | None -> Error (Printf.sprintf "unknown clearance '%s'" name)

let create engine ~subject ~ctx ~max_clearance =
  let guard = Tool_guard.create engine in
  List.iter (Tool_guard.bind guard) (Mem.Router.bindings ());
  let store, _count = Mem.Store.in_memory () in
  let router = Mem.Router.create ~max_clearance (Mem.Vault.create store) engine in
  { guard; router; subject; ctx }

let s v = Json.String v
let obj = Json.obj

let text_content text = Json.Array [ obj [ ("type", s "text"); ("text", s text) ] ]

let error_result id text =
  Json.to_string
    (obj [ ("jsonrpc", s "2.0"); ("id", id);
           ("result", obj [ ("content", text_content ("[typesec] " ^ text)); ("isError", Json.Bool true) ]) ])

let tool_def name description schema = obj [ ("name", s name); ("description", s description); ("inputSchema", schema) ]

let enum names = obj [ ("enum", Json.Array (List.map s names)) ]
let string_t = obj [ ("type", s "string") ]

let schema props required =
  obj [ ("type", s "object"); ("properties", obj props); ("required", Json.Array (List.map s required)) ]

let tools_list () =
  obj
    [ ("tools",
        Json.Array
          [ tool_def Mem.Router.tool_recall "Recall memories from a space at a clearance ceiling"
              (schema
                 [ ("space", obj [ ("type", s "string"); ("description", s "memory/<owner>/<space>") ]); ("query", string_t);
                   ("clearance", enum [ "public"; "internal"; "sensitive"; "secret" ]) ]
                 [ "space" ]);
            tool_def Mem.Router.tool_remember "Store a memory in a space"
              (schema
                 [ ("space", string_t); ("text", string_t); ("kind", enum [ "episodic"; "semantic"; "procedural"; "profile" ]) ]
                 [ "space"; "text" ]);
            tool_def Mem.Router.tool_forget "Destroy memories by id (audited, tombstoned)"
              (schema [ ("space", string_t); ("ids", obj [ ("type", s "array"); ("items", string_t) ]) ] [ "space"; "ids" ]) ]) ]

let handle_tool_call t message id =
  match (Dialects.find "mcp" |> Option.get).parse message with
  | exception Dialects.Malformed _ -> error_result id "malformed tools/call request"
  | [] -> error_result id "malformed tools/call request"
  | call :: _ -> (
      let g = Tool_guard.check t.guard ~subject:t.subject call t.ctx in
      match Tool_guard.denial_message g with
      | Some text ->
          Json.to_string
            (obj [ ("jsonrpc", s "2.0"); ("id", id);
                   ("result", obj [ ("content", text_content text); ("isError", Json.Bool true) ]) ])
      | None -> (
          match Mem.Router.handle t.router ~subject:t.subject g.request t.ctx with
          | Ok result ->
              Json.to_string
                (obj [ ("jsonrpc", s "2.0"); ("id", id); ("result", obj [ ("content", text_content (Json.to_string result)) ]) ])
          | Error e -> error_result id (Mem.Error.to_string e)))

(* One JSON-RPC message in; [None] for notifications and unparseable input. *)
let handle t (line : string) : string option =
  match Json.parse line with
  | Error _ -> None
  | Ok message -> (
      match (Json.get "id" message, Json.get_string "method" message) with
      | _, None | None, _ -> None
      | Some id, Some meth -> (
          let reply result = Some (Json.to_string (obj [ ("jsonrpc", s "2.0"); ("id", id); ("result", result) ])) in
          match meth with
          | "initialize" ->
              reply
                (obj
                   [ ("protocolVersion", s "2024-11-05"); ("capabilities", obj [ ("tools", obj []) ]);
                     ("serverInfo", obj [ ("name", s "typesec-memory-serve"); ("version", s "0.14.0") ]) ])
          | "tools/list" -> reply (tools_list ())
          | "tools/call" -> Some (handle_tool_call t message id)
          | "ping" -> reply (obj [])
          | other ->
              Some
                (Json.to_string
                   (obj [ ("jsonrpc", s "2.0"); ("id", id);
                          ("error", obj [ ("code", Json.int (-32601)); ("message", s (Printf.sprintf "method '%s' not supported" other)) ]) ]))))

(* Serve until stdin closes (or carries invalid UTF-8, which ends tokio's
   `lines()` loop). *)
let serve t =
  let rec loop () =
    match In_channel.input_line stdin with
    | None -> ()
    | Some line when not (String.is_valid_utf_8 line) -> ()
    | Some line ->
        let line = if String.ends_with ~suffix:"\r" line then String.sub line 0 (String.length line - 1) else line in
        (if Utf8.trim line <> "" then
           match handle t line with
           | Some response -> (
               try print_string (response ^ "\n"); flush stdout
               with Sys_error _ -> Common.fail "Broken pipe (os error 32)")
           | None -> ());
        loop ()
  in
  loop ()

let run (p : Clap.parsed) =
  let path = Option.get (Clap.get p "policy") in
  let _, engine = Common.load_policy ~read_context:("failed to read policy " ^ path) ~format:(Clap.get p "format") path in
  let max_clearance = Result.get_ok (parse_label (Option.get (Clap.get p "max-clearance"))) in
  let t =
    create engine ~subject:(Option.get (Clap.get p "subject")) ~ctx:(Common.request_context (Clap.get p "purpose")) ~max_clearance
  in
  serve t;
  0
