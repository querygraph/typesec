(* The pure message core of `typesec mcp-gate` (`mcp_gate.rs` `Gate`): no IO.

   Fail closed: a client line the gate cannot parse is answered with a
   JSON-RPC parse error and never forwarded; what is forwarded is always the
   gate's own re-serialization of the message it checked; a batch is checked
   element by element and any element the gate would answer rejects the
   whole batch. *)

open Typesec

type action = Forward of string | Respond of string

type t = {
  guard : Tool_guard.t;
  subject : string;
  ctx : Policy.context;
  filter_list : bool;
  pending : (string, unit) Hashtbl.t; (* in-flight tools/list ids *)
  lock : Mutex.t;
}

let create ~guard ~subject ~ctx ~filter_list =
  { guard; subject; ctx; filter_list; pending = Hashtbl.create 8; lock = Mutex.create () }

let id_key = function Json.String s -> s | other -> Json.to_string other
let with_lock t f = Mutex.protect t.lock f

let rpc_error id code message =
  Json.obj
    [ ("jsonrpc", Json.String "2.0"); ("id", id);
      ("error", Json.obj [ ("code", Json.int code); ("message", Json.String message) ]) ]

let method_of m = Json.get_string "method" m

(* `check_message`: [Some response] means the gate answers it. *)
let check_message t (message : Json.t) : Json.t option =
  match message with
  | Json.Object _ -> (
      match (t.filter_list && method_of message = Some "tools/list", Json.get "id" message) with
      | true, Some id ->
          with_lock t (fun () -> Hashtbl.replace t.pending (id_key id) ());
          None
      | _ when method_of message <> Some "tools/call" -> None
      | _ -> (
          let id = Option.value (Json.get "id" message) ~default:Json.Null in
          match (Dialects.find "mcp" |> Option.get).parse message with
          | exception Dialects.Malformed err ->
              Some
                (Json.obj
                   [ ("jsonrpc", Json.String "2.0"); ("id", id);
                     ("result",
                       Json.obj
                         [ ("content",
                             Json.Array
                               [ Json.obj
                                   [ ("type", Json.String "text");
                                     ("text", Json.String ("typesec mcp-gate rejected the call: " ^ err)) ] ]);
                           ("isError", Json.Bool true) ]) ])
          | calls ->
              List.find_map
                (fun request ->
                  let g = Tool_guard.check t.guard ~subject:t.subject request t.ctx in
                  Option.map
                    (fun text ->
                      Json.obj
                        [ ("jsonrpc", Json.String "2.0"); ("id", id);
                          ("result",
                            Json.obj
                              [ ("content", Json.Array [ Json.obj [ ("type", Json.String "text"); ("text", Json.String text) ] ]);
                                ("isError", Json.Bool true) ]) ])
                    (Tool_guard.denial_message g))
                calls))
  | _ -> Some (rpc_error Json.Null (-32600) "typesec mcp-gate: invalid request")

let on_batch t (batch : Json.t list) (message : Json.t) : action =
  if batch = [] then Respond (Json.to_string (rpc_error Json.Null (-32600) "typesec mcp-gate: empty batch"))
  else begin
    let unfiltered_list = t.filter_list && List.exists (fun m -> method_of m = Some "tools/list") batch in
    let responses =
      List.filter_map
        (fun element ->
          if unfiltered_list then
            Some
              (rpc_error (Option.value (Json.get "id" element) ~default:Json.Null) (-32600)
                 "typesec mcp-gate: tools/list may not be batched")
          else check_message t element)
        batch
    in
    if responses = [] then Forward (Json.to_string message) else Respond (Json.to_string (Json.Array responses))
  end

let on_client_line t (line : string) : action =
  match Json.parse line with
  | Error _ -> Respond (Json.to_string (rpc_error Json.Null (-32700) "typesec mcp-gate: parse error (message not forwarded)"))
  | Ok (Json.Array batch as message) -> on_batch t batch message
  | Ok message -> (
      match check_message t message with
      | Some response -> Respond (Json.to_string response)
      | None -> Forward (Json.to_string message))

(* Server lines pass through untouched unless they answer a pending
   tools/list, whose result is filtered policy-aware. *)
let on_server_line t (line : string) : string =
  if not t.filter_list then line
  else
    match Json.parse line with
    | Error _ -> line
    | Ok message -> (
        match Json.get "id" message with
        | None -> line
        | Some id ->
            let pending =
              with_lock t (fun () ->
                  let key = id_key id in
                  let hit = Hashtbl.mem t.pending key in
                  Hashtbl.remove t.pending key;
                  hit)
            in
            if not pending then line
            else
              match Json.get "result" message with
              | None -> Json.to_string message
              | Some result ->
                  let keep name = Tool_guard.allows_listing t.guard ~subject:t.subject name t.ctx in
                  let filtered = (Dialects.find "mcp" |> Option.get).filter result keep in
                  Json.to_string (Json.set "result" filtered message))
