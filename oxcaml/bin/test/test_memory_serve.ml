(* commands/memory_serve/tests.rs. *)

open Typesec
open Test_harness
open Typesec_cli
module Mem = Typesec_memory

let policy =
  {|
roles:
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
  - name: reader
    permissions: [read]
    resources: ["memory/user:alice/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
  - subject: "agent:reader"
    roles: [reader]
|}

let server subject = Memory_serve.create (rbac policy) ~subject ~ctx:Policy.empty_context ~max_clearance:Mem.Label.Internal
let parse s = get_ok "json" (Json.parse s)
let respond s req = parse (Option.get (Memory_serve.handle s req))

let tools_call id name arguments =
  Json.to_string
    (Json.obj
       [ ("jsonrpc", Json.String "2.0"); ("id", Json.int id); ("method", Json.String "tools/call");
         ("params", Json.obj [ ("name", Json.String name); ("arguments", arguments) ]) ])

let args fields = Json.obj (List.map (fun (k, v) -> (k, Json.String v)) fields)
let path keys v = List.fold_left (fun acc k -> Option.bind acc (fun v -> match (k, v) with
  | `K k, _ -> Json.get k v | `I i, Json.Array l -> List.nth_opt l i | _ -> None)) (Some v) keys
let result_text r = Option.get (Option.bind (path [ `K "result"; `K "content"; `I 0; `K "text" ] r) Json.as_string)
let is_error r = path [ `K "result"; `K "isError" ] r = Some (Json.Bool true)

let run () =
  test "initialize_and_tools_list_speak_mcp" (fun () ->
      let s = server "agent:keeper" in
      let init = respond s {|{"jsonrpc":"2.0","id":1,"method":"initialize"}|} in
      check "server name" (path [ `K "result"; `K "serverInfo"; `K "name" ] init = Some (Json.String "typesec-memory-serve"));
      let list = respond s {|{"jsonrpc":"2.0","id":2,"method":"tools/list"}|} in
      let names =
        match path [ `K "result"; `K "tools" ] list with Some (Json.Array ts) -> List.filter_map (Json.get_string "name") ts | _ -> []
      in
      check "three tools" (names = [ Mem.Router.tool_recall; Mem.Router.tool_remember; Mem.Router.tool_forget ]);
      check "notification gets no response"
        (Memory_serve.handle s {|{"jsonrpc":"2.0","method":"notifications/initialized"}|} = None));
  test "remember_then_recall_roundtrips_through_mcp" (fun () ->
      let s = server "agent:keeper" in
      let stored =
        respond s (tools_call 3 Mem.Router.tool_remember (args [ ("space", "memory/user:alice/profile"); ("text", "prefers dark mode") ]))
      in
      check "not an error" (not (is_error stored));
      let body = parse (result_text stored) in
      check "mem- id" (String.starts_with ~prefix:"mem-" (Option.value (Json.get_string "id" body) ~default:""));
      let recalled = respond s (tools_call 4 Mem.Router.tool_recall (args [ ("space", "memory/user:alice/profile") ])) in
      let body = parse (result_text recalled) in
      check "recalled text" (path [ `K "hits"; `I 0; `K "text" ] body = Some (Json.String "prefers dark mode")));
  test "denied_calls_return_is_error_results" (fun () ->
      let s = server "agent:reader" in
      let write = respond s (tools_call 5 Mem.Router.tool_remember (args [ ("space", "memory/user:alice/profile"); ("text", "x") ])) in
      check "guard denies the write" (is_error write);
      check "id echoed" (Json.get "id" write = Some (Json.int 5));
      check "out-of-scope space denied"
        (is_error (respond s (tools_call 6 Mem.Router.tool_recall (args [ ("space", "memory/user:bob/profile") ]))));
      check "malformed call fails closed" (is_error (respond s {|{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{}}|})));
  test "unknown_methods_are_jsonrpc_errors" (fun () ->
      let r = respond (server "agent:keeper") {|{"jsonrpc":"2.0","id":8,"method":"resources/list"}|} in
      check "-32601" (path [ `K "error"; `K "code" ] r = Some (Json.int (-32601))))
