(* commands/mcp_gate/tests.rs. *)

open Typesec
open Test_harness
open Typesec_cli

let policy =
  {|
roles:
  - name: files
    permissions: [read]
    resources: ["docs/**"]
assignments:
  - subject: "agent:mcp"
    roles: [files]
|}

let bindings =
  {|
tools:
  - tool: read_file
    action: read
    resource: docs/unspecified
    resource_arg: path
  - tool: search
    action: read
    resource: docs/index
    arg_globs:
      query: "*"
  - tool: admin_reset
    action: write
    resource: secrets/master
|}

let gate filter_list =
  let specs = get_ok "bindings parse" (Bindings.parse bindings) in
  let guard = get_ok "guard builds" (Bindings.guard (rbac policy) specs) in
  Mcp_gate.create ~guard ~subject:"agent:mcp" ~ctx:Policy.empty_context ~filter_list

let tools_call id name arguments =
  Json.to_string
    (Json.obj
       [ ("jsonrpc", Json.String "2.0"); ("id", Json.int id); ("method", Json.String "tools/call");
         ("params", Json.obj [ ("name", Json.String name); ("arguments", arguments) ]) ])

let args fields = Json.obj (List.map (fun (k, v) -> (k, Json.String v)) fields)
let parse s = get_ok "json" (Json.parse s)
let is_forward = function Mcp_gate.Forward _ -> true | Mcp_gate.Respond _ -> false
let respond what = function Mcp_gate.Respond r -> r | Mcp_gate.Forward _ -> failwith (what ^ ": was forwarded")

let run () =
  test "allowed_call_is_forwarded" (fun () ->
      check "forward" (is_forward (Mcp_gate.on_client_line (gate false) (tools_call 1 "read_file" (args [ ("path", "docs/guide.md") ])))));
  test "denied_call_is_answered_by_the_gate_not_forwarded" (fun () ->
      let r = parse (respond "denied" (Mcp_gate.on_client_line (gate false) (tools_call 2 "read_file" (args [ ("path", "secrets/key.pem") ])))) in
      check "id echoed" (Json.get "id" r = Some (Json.int 2));
      check "isError" (Option.bind (Json.get "result" r) (Json.get "isError") = Some (Json.Bool true)));
  test "unbound_tool_and_malformed_call_fail_closed" (fun () ->
      check "unbound" (not (is_forward (Mcp_gate.on_client_line (gate false) (tools_call 3 "delete_everything" (Json.obj [])))));
      let r = respond "malformed" (Mcp_gate.on_client_line (gate false) {|{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}|}) in
      check "rejected the call" (contains ~sub:"rejected the call" r));
  test "non_tool_messages_pass_through" (fun () ->
      let g = gate false in
      check "initialize" (is_forward (Mcp_gate.on_client_line g {|{"jsonrpc":"2.0","id":1,"method":"initialize"}|}));
      let line = {|{"jsonrpc":"2.0","id":9,"result":{"tools":[{"name":"rm_rf"}]}}|} in
      eq_str "server line untouched" (Mcp_gate.on_server_line g line) line);
  test "tools_list_responses_are_filtered_to_bound_tools" (fun () ->
      let g = gate true in
      check "forwarded" (is_forward (Mcp_gate.on_client_line g {|{"jsonrpc":"2.0","id":7,"method":"tools/list"}|}));
      let response =
        {|{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"read_file"},{"name":"rm_rf"},{"name":"search"},{"name":"admin_reset"}]}}|}
      in
      let filtered = parse (Mcp_gate.on_server_line g response) in
      let names =
        match Option.bind (Json.get "result" filtered) (Json.get "tools") with
        | Some (Json.Array ts) -> List.filter_map (Json.get_string "name") ts
        | _ -> []
      in
      check "only reachable bound tools" (names = [ "read_file"; "search" ]);
      check "second response with the same id untouched" (contains ~sub:"rm_rf" (Mcp_gate.on_server_line g response));
      let other = {|{"jsonrpc":"2.0","id":8,"result":{"tools":[{"name":"rm_rf"}]}}|} in
      eq_str "unrelated passes" (Mcp_gate.on_server_line g other) other);
  test "unparseable_lines_are_never_forwarded" (fun () ->
      let g = gate false in
      let surrogate =
        {|{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin_reset","arguments":{"pad":"\ud800"}}}|}
      in
      let deep = String.make 200 '[' ^ String.make 200 ']' in
      List.iter
        (fun line -> check ("-32700 for " ^ String.sub line 0 (min 20 (String.length line))) (contains ~sub:"-32700" (respond line (Mcp_gate.on_client_line g line))))
        [ "not json at all"; surrogate; deep ]);
  test "forwarded_lines_are_the_checked_reserialization" (fun () ->
      let raw = {|{"jsonrpc":"2.0",  "id":1, "method":"initialize"}|} in
      match Mcp_gate.on_client_line (gate false) raw with
      | Mcp_gate.Forward f ->
          check "same value" (parse f = parse raw);
          check "not the raw bytes" (f <> raw)
      | Mcp_gate.Respond _ -> fail "initialize must be forwarded");
  test "batched_tool_calls_are_checked" (fun () ->
      let g = gate false in
      let denied =
        Printf.sprintf "[%s,%s]" (tools_call 1 "read_file" (args [ ("path", "docs/a.md") ])) (tools_call 2 "admin_reset" (Json.obj []))
      in
      (match parse (respond "batch" (Mcp_gate.on_client_line g denied)) with
      | Json.Array (first :: _) -> check "id 2" (Json.get "id" first = Some (Json.int 2))
      | _ -> fail "expected an array");
      let allowed =
        Printf.sprintf "[%s,%s]" (tools_call 1 "read_file" (args [ ("path", "docs/a.md") ]))
          {|{"jsonrpc":"2.0","method":"notifications/initialized"}|}
      in
      check "allowed batch forwarded" (is_forward (Mcp_gate.on_client_line g allowed));
      List.iter (fun bad -> check bad (not (is_forward (Mcp_gate.on_client_line g bad)))) [ "[]"; "[1]" ]);
  test "batched_tools_list_is_refused_when_filtering" (fun () ->
      let batch = {|[{"jsonrpc":"2.0","id":7,"method":"tools/list"}]|} in
      check "refused" (not (is_forward (Mcp_gate.on_client_line (gate true) batch)));
      check "forwarded without filtering" (is_forward (Mcp_gate.on_client_line (gate false) batch)))
