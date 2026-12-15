(* Wire codecs for the five tool-calling dialects (`interop::{openai,
   anthropic, langchain, pydantic_ai, mcp, wire, dialects}`): parse a
   provider payload into tool-call requests, render a denial in the
   provider's own result shape, and filter a tool listing. *)

open Tool_guard

exception Malformed of string

let malformed dialect detail = raise (Malformed (Tool_guard.malformed dialect detail))

(* ---- shared wire helpers ----------------------------------------------- *)

let call_array payload key dialect =
  match payload with
  | Json.Array items -> items
  | _ -> (
      match Json.get key payload with
      | Some (Json.Array items) -> items
      | _ -> malformed dialect (Printf.sprintf "expected a JSON array or an object with a '%s' array" key))

let parse_arguments value dialect name =
  match value with
  | None | Some Json.Null -> Json.Object []
  | Some (Json.Object _ as o) -> o
  | Some (Json.String raw) when Utf8.trim raw = "" -> Json.Object []
  | Some (Json.String raw) -> (
      match Json.parse raw with
      | Ok v -> v
      | Error e -> malformed dialect (Printf.sprintf "tool '%s' arguments are not valid JSON: %s" name e))
  | Some other ->
      malformed dialect (Printf.sprintf "tool '%s' arguments must be an object or JSON string, got %s" name (Json.to_string other))

let required_str obj key dialect =
  match Json.get_string key obj with
  | Some s -> s
  | None -> malformed dialect (Printf.sprintf "tool call entry is missing string '%s'" key)

let request ?id tool_name arguments = { call_id = id; tool_name; arguments }

let filter_array tools name_of keep =
  match tools with
  | Json.Array items ->
      Json.Array (List.filter (fun item -> match name_of item with Some n -> keep n | None -> false) items)
  | _ -> Json.Array []

let named key item = Json.get_string key item
let id_or_empty g = Json.String (Option.value g.request.call_id ~default:"")

(* ---- the five dialects ------------------------------------------------- *)

let openai_call item =
  let fn = match Json.get "function" item with Some f -> f | None -> malformed "openai" "tool call entry has no 'function' object" in
  let name = required_str fn "name" "openai" in
  request ?id:(named "id" item) name (parse_arguments (Json.get "arguments" fn) "openai" name)

let openai_parse payload =
  match Json.get "choices" payload with
  | Some (Json.Array choices) ->
      List.concat_map
        (fun choice ->
          match Option.bind (Json.get "message" choice) (Json.get "tool_calls") with
          | Some (Json.Array items) -> List.map openai_call items
          | _ -> [])
        choices
  | _ -> List.map openai_call (call_array payload "tool_calls" "openai")

let openai_filter tools keep =
  let name item =
    let v = match Option.bind (Json.get "function" item) (Json.get "name") with Some v -> Some v | None -> Json.get "name" item in
    Option.bind v Json.as_string
  in
  filter_array tools name keep

let anthropic_parse payload =
  call_array payload "content" "anthropic"
  |> List.filter (fun b -> Json.get_string "type" b = Some "tool_use")
  |> List.map (fun b ->
         let name = required_str b "name" "anthropic" in
         request ?id:(named "id" b) name (parse_arguments (Json.get "input" b) "anthropic" name))

let langchain_parse payload =
  call_array payload "tool_calls" "langchain"
  |> List.map (fun c ->
         let name = required_str c "name" "langchain" in
         request ?id:(named "id" c) name (parse_arguments (Json.get "args" c) "langchain" name))

let pydantic_parse payload =
  call_array payload "parts" "pydantic-ai"
  |> List.filter (fun p -> Json.get_string "part_kind" p = Some "tool-call")
  |> List.map (fun p ->
         let name = required_str p "tool_name" "pydantic-ai" in
         request ?id:(named "tool_call_id" p) name (parse_arguments (Json.get "args" p) "pydantic-ai" name))

let mcp_parse payload =
  let requests =
    match payload with
    | Json.Array items -> items
    | Json.Object _ -> [ payload ]
    | _ -> malformed "mcp" "expected a JSON-RPC request object or an array of them"
  in
  requests
  |> List.filter (fun r -> Json.get_string "method" r = Some "tools/call")
  |> List.map (fun r ->
         let params = match Json.get "params" r with Some p -> p | None -> malformed "mcp" "tools/call request has no 'params'" in
         let name = required_str params "name" "mcp" in
         let id = match Json.get "id" r with None | Some Json.Null -> None | Some (Json.String s) -> Some s | Some other -> Some (Json.to_string other) in
         request ?id name (parse_arguments (Json.get "arguments" params) "mcp" name))

let mcp_filter payload keep =
  match Json.get "tools" payload with
  | Some tools -> Json.set "tools" (filter_array tools (named "name") keep) payload
  | None -> filter_array payload (named "name") keep

(* Rust `str::parse::<i64>`, returning the canonical decimal. *)
let parse_i64 (s : string) : string option =
  let n = String.length s in
  let neg = n > 0 && s.[0] = '-' in
  let start = if n > 0 && (s.[0] = '+' || s.[0] = '-') then 1 else 0 in
  let digits = String.sub s start (n - start) in
  if digits = "" || not (String.for_all (fun c -> c >= '0' && c <= '9') digits) then None
  else begin
    let i = ref 0 in
    while !i < String.length digits - 1 && digits.[!i] = '0' do incr i done;
    let d = String.sub digits !i (String.length digits - !i) in
    let limit = if neg then "9223372036854775808" else "9223372036854775807" in
    let fits = String.length d < 19 || (String.length d = 19 && String.compare d limit <= 0) in
    if not fits then None else Some (if neg && d <> "0" then "-" ^ d else d)
  end

let mcp_denial g =
  Option.map
    (fun text ->
      let id =
        match g.request.call_id with
        | None -> Json.Null
        | Some raw -> ( match parse_i64 raw with Some n -> Json.Number (Json.Int n) | None -> Json.String raw)
      in
      Json.obj
        [ ("jsonrpc", Json.String "2.0"); ("id", id);
          ("result", Json.obj [ ("content", Json.Array [ Json.obj [ ("type", Json.String "text"); ("text", Json.String text) ] ]); ("isError", Json.Bool true) ]) ])
    (denial_message g)

type dialect = {
  name : string;
  parse : Json.t -> request list;
  denial : guarded -> Json.t option;
  filter : Json.t -> (string -> bool) -> Json.t;
}

let denial_with fields g = Option.map (fun content -> Json.obj (fields g content)) (denial_message g)

let all =
  [
    { name = "openai"; parse = openai_parse; filter = openai_filter;
      denial = denial_with (fun g c -> [ ("role", Json.String "tool"); ("tool_call_id", id_or_empty g); ("content", Json.String c) ]) };
    { name = "anthropic"; parse = anthropic_parse; filter = (fun t k -> filter_array t (named "name") k);
      denial = denial_with (fun g c -> [ ("type", Json.String "tool_result"); ("tool_use_id", id_or_empty g); ("content", Json.String c); ("is_error", Json.Bool true) ]) };
    { name = "langchain"; parse = langchain_parse; filter = (fun t k -> filter_array t (named "name") k);
      denial = denial_with (fun g c -> [ ("type", Json.String "tool"); ("tool_call_id", id_or_empty g); ("content", Json.String c); ("status", Json.String "error") ]) };
    { name = "pydantic-ai"; parse = pydantic_parse; filter = (fun t k -> filter_array t (named "name") k);
      denial = denial_with (fun g c -> [ ("part_kind", Json.String "retry-prompt"); ("tool_name", Json.String g.request.tool_name); ("tool_call_id", id_or_empty g); ("content", Json.String c) ]) };
    { name = "mcp"; parse = mcp_parse; filter = mcp_filter; denial = mcp_denial };
  ]

let find name =
  let canonical = if name = "pydantic_ai" then "pydantic-ai" else name in
  List.find_opt (fun d -> d.name = canonical) all

let unknown_dialect_message name =
  Printf.sprintf "unknown dialect '%s' (expected openai, anthropic, langchain, pydantic-ai, or mcp)" name
