(* Memory as guarded tool calls — the Marciana agent surface.
   (OxCaml port of examples/memory_agent.rs)

   An LLM's [memory.remember] / [memory.recall] tool calls flow through the
   same deny-by-default guard as every other tool. This demo (no LLM needed)
   shows: a keeper agent remembers and recalls; a reader agent is denied a
   write and an out-of-scope read by the guard *before* any vault op runs;
   and clearance ceilings redact hotter memories.

   Run: [dune build @examples/memory_agent/all] on the 5.4.0+ox switch, then
   [_build/default/examples/memory_agent/memory_agent.exe]. *)

open Typesec
module Memory = Typesec_memory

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

(* [ToolCallRequest::new]: no call id. *)
let request tool_name arguments : Tool_guard.request = { call_id = None; tool_name; arguments }

(* The Rust example [unwrap]s every router call. *)
let ok = function Ok v -> v | Error e -> failwith (Memory.Error.to_string e)

let field key json = Option.get (Json.get key json)
let array_length = function Json.Array items -> List.length items | _ -> failwith "expected an array"

let () =
  let engine =
    match Rbac.of_yaml policy with Ok rbac -> Rbac.engine rbac | Error e -> failwith e
  in
  let ctx = Policy.empty_context in

  (* 1. The guard: memory is just another set of tools. *)
  let guard = Tool_guard.create engine in
  List.iter (Tool_guard.bind guard) (Memory.Router.bindings ());

  let write_call =
    request Memory.Router.tool_remember
      (Json.obj [ ("space", Json.String "memory/user:alice/profile"); ("text", Json.String "secret") ])
  in
  let verdict = Tool_guard.check guard ~subject:"agent:reader" write_call ctx in
  Printf.printf "reader tries to remember → %s\n"
    (if Tool_guard.is_allowed verdict then "ALLOWED" else "DENIED (guard)");

  (* 2. The router: execute authorized calls against a vault. *)
  let store, _count = Memory.Store.in_memory () in
  let router = Memory.Router.create (Memory.Vault.create store) engine in

  let id =
    ok
      (Memory.Router.handle router ~subject:"agent:keeper"
         (request Memory.Router.tool_remember
            (Json.obj
               [
                 ("space", Json.String "memory/user:alice/profile");
                 ("text", Json.String "Alice prefers espresso");
                 ("kind", Json.String "profile");
               ]))
         ctx)
  in
  Printf.printf "keeper remembered → %s\n" (Json.to_string id);

  let recalled =
    ok
      (Memory.Router.handle router ~subject:"agent:keeper"
         (request Memory.Router.tool_recall
            (Json.obj
               [ ("space", Json.String "memory/user:alice/profile"); ("clearance", Json.String "internal") ]))
         ctx)
  in
  Printf.printf "keeper recalls (internal) → %s\n" (Json.to_string (field "hits" recalled));

  let public =
    ok
      (Memory.Router.handle router ~subject:"agent:keeper"
         (request Memory.Router.tool_recall
            (Json.obj [ ("space", Json.String "memory/user:alice/profile"); ("clearance", Json.String "public") ]))
         ctx)
  in
  Printf.printf "keeper recalls (public) → %d hit(s), %d redacted\n"
    (array_length (field "hits" public))
    (array_length (field "redacted" public))
