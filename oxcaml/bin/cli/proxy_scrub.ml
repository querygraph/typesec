(* Pure request/response rewriting for the enforcement proxy
   (`proxy/scrub.rs`): filter offered tools, and scrub denied tool calls out
   of upstream responses, replacing them with a visible `[typesec]` note. *)

open Typesec

type state = { guard : Tool_guard.t; subject : string; ctx : Policy.context; filter_tools : bool }

let set = Json.set
let str_field k v = Json.get_string k v

(* `filter_request_tools`. *)
let filter_request_tools st (codec : Dialects.dialect) (request : Json.t) : Json.t =
  if not st.filter_tools then request
  else
    match Json.get "tools" request with
    | None -> request
    | Some tools ->
        set "tools" (codec.filter tools (fun name -> Tool_guard.allows_listing st.guard ~subject:st.subject name st.ctx)) request

(* `verdict_for`: [Ok ()] when the call may run, [Error refusal] otherwise. *)
let verdict_for st (codec : Dialects.dialect) (wrapped : Json.t) : (unit, string) result =
  match codec.parse wrapped with
  | exception Dialects.Malformed err -> Error ("[typesec] blocked unparseable tool call: " ^ err)
  | [] -> Error "[typesec] blocked unrecognized tool call"
  | calls -> (
      let request = List.nth calls (List.length calls - 1) in
      let g = Tool_guard.check st.guard ~subject:st.subject request st.ctx in
      match Tool_guard.reason g with
      | None -> Ok ()
      | Some reason -> Error (Printf.sprintf "[typesec] blocked tool call '%s': %s" g.request.tool_name reason))

(* Append [note] to a message's string content, or replace it. *)
let with_note message note =
  let content = match str_field "content" message with Some existing when existing <> "" -> existing ^ "\n" ^ note | _ -> note in
  set "content" (Json.String content) message

let remove key = function Json.Object fs -> Json.Object (List.remove_assoc key fs) | other -> other

let scrub_openai_choice st codec (choice : Json.t) : Json.t =
  match Json.get "message" choice with
  | None -> choice
  | Some message ->
      (* Legacy `functions` API: no binding surface, never let it through. *)
      let message, choice =
        match message with
        | Json.Object fs when List.mem_assoc "function_call" fs ->
            let legacy = List.assoc "function_call" fs in
            let name = Option.value (str_field "name" legacy) ~default:"?" in
            let message =
              with_note (remove "function_call" message)
                (Printf.sprintf "[typesec] blocked legacy function_call '%s': use the tools API" name)
            in
            let choice =
              if str_field "finish_reason" choice = Some "function_call" then set "finish_reason" (Json.String "stop") choice
              else choice
            in
            (message, set "message" message choice)
        | _ -> (message, choice)
      in
      match Json.get "tool_calls" message with
      | Some (Json.Array entries) ->
          let kept, refusals =
            List.fold_left
              (fun (kept, refusals) entry ->
                match verdict_for st codec (Json.Array [ entry ]) with
                | Ok () -> (entry :: kept, refusals)
                | Error r -> (kept, r :: refusals))
              ([], []) entries
          in
          if refusals = [] then choice
          else begin
            let message = with_note message (String.concat "\n" (List.rev refusals)) in
            if kept = [] then set "finish_reason" (Json.String "stop") (set "message" (remove "tool_calls" message) choice)
            else set "message" (set "tool_calls" (Json.Array (List.rev kept)) message) choice
          end
      | _ -> choice

let scrub_openai st codec response =
  match Json.get "choices" response with
  | Some (Json.Array choices) -> set "choices" (Json.Array (List.map (scrub_openai_choice st codec) choices)) response
  | _ -> response

let is_tool_use b = str_field "type" b = Some "tool_use"

let scrub_anthropic st codec response =
  match Json.get "content" response with
  | Some (Json.Array blocks) ->
      let scrubbed = ref false in
      let blocks =
        List.map
          (fun block ->
            if not (is_tool_use block) then block
            else
              match verdict_for st codec (Json.obj [ ("content", Json.Array [ block ]) ]) with
              | Ok () -> block
              | Error refusal ->
                  scrubbed := true;
                  Json.obj [ ("type", Json.String "text"); ("text", Json.String refusal) ])
          blocks
      in
      let response = set "content" (Json.Array blocks) response in
      if !scrubbed && (not (List.exists is_tool_use blocks)) && str_field "stop_reason" response = Some "tool_use" then
        set "stop_reason" (Json.String "end_turn") response
      else response
  | _ -> response

(* `scrub_response`. *)
let scrub_response st (codec : Dialects.dialect) (response : Json.t) : Json.t =
  match codec.name with
  | "openai" -> scrub_openai st codec response
  | "anthropic" -> scrub_anthropic st codec response
  | _ -> response
