(* Streaming (SSE) enforcement for the proxy (`proxy/stream.rs`).

   A tool call can be judged only once its name and arguments are known, so
   streamed tool-call deltas are buffered, reassembled into a non-streaming
   message and judged by [Proxy_scrub.scrub_response]; text deltas pass
   through. Anything the scrubber cannot vouch for (an unparseable chunk, a
   legacy `function_call` delta) is dropped and forces the rebuilt stream:
   the raw body is then never returned. *)

open Typesec

type event = { name : string option; data : string }

(* Rust `str::lines`: split on '\n', strip one trailing '\r'. *)
let lines body =
  let parts = String.split_on_char '\n' body in
  let parts = match List.rev parts with "" :: rest -> List.rev rest | _ -> parts in
  List.map (fun l -> if String.ends_with ~suffix:"\r" l then String.sub l 0 (String.length l - 1) else l) parts

let parse_sse (body : string) : event list =
  let events = ref [] and name = ref None and data = Buffer.create 64 and have_data = ref false in
  let push () =
    events := { name = !name; data = Buffer.contents data } :: !events;
    name := None;
    Buffer.clear data;
    have_data := false
  in
  List.iter
    (fun line ->
      if line = "" then (if !have_data || !name <> None then push ())
      else
        match Utf8.strip_prefix ~prefix:"event:" line with
        | Some rest -> name := Some (Utf8.trim rest)
        | None -> (
            match Utf8.strip_prefix ~prefix:"data:" line with
            | Some rest ->
                if !have_data then Buffer.add_char data '\n';
                Buffer.add_string data (match Utf8.strip_prefix ~prefix:" " rest with Some r -> r | None -> rest);
                have_data := true
            | None -> ()))
    (lines body);
  if !have_data || !name <> None then push ();
  List.rev !events

let emit out name data =
  Option.iter (fun n -> Buffer.add_string out ("event: " ^ n ^ "\n")) name;
  Buffer.add_string out ("data: " ^ data ^ "\n\n")

(* serde_json `pointer`: an array index also names an object key. *)
let get_path path v =
  List.fold_left
    (fun acc k ->
      Option.bind acc (fun v ->
          match (k, v) with
          | `K k, _ -> Json.get k v
          | `I i, Json.Array items -> List.nth_opt items i
          | `I i, Json.Object _ -> Json.get (string_of_int i) v
          | `I _, _ -> None))
    (Some v) path

let first_choice chunk = get_path [ `K "choices"; `I 0 ] chunk

(* Apply [f] to /choices/0/delta when it is an object (`pointer_mut`). *)
let map_delta f chunk =
  let on_choice c0 = match Json.get "delta" c0 with Some (Json.Object _ as d) -> Some (Json.set "delta" (f d) c0) | _ -> None in
  match Json.get "choices" chunk with
  | Some (Json.Array (c0 :: rest)) -> (
      match on_choice c0 with Some c -> Json.set "choices" (Json.Array (c :: rest)) chunk | None -> chunk)
  | Some (Json.Object _ as cs) -> (
      match Option.bind (Json.get "0" cs) on_choice with Some c -> Json.set "choices" (Json.set "0" c cs) chunk | None -> chunk)
  | _ -> chunk

(* serde_json `IndexMut` assignment: null becomes an object; any other
   non-object panics, which drops the proxied connection unanswered. *)
exception Panic of string

let index_set key value = function
  | Json.Null -> Json.obj [ (key, value) ]
  | Json.Object _ as o -> Json.set key value o
  | _ -> raise (Panic ("cannot access key " ^ key ^ " in a non-object JSON value"))

let remove key = function Json.Object fs -> Json.Object (List.remove_assoc key fs) | o -> o

(* `synth_chunk`. *)
let synth_chunk template choice =
  let base = Json.obj [ ("object", Json.String "chat.completion.chunk"); ("choices", Json.Array [ choice ]) ] in
  let base =
    match template with
    | None -> base
    | Some t ->
        List.fold_left
          (fun acc k -> match Json.get k t with Some v -> Json.set k v acc | None -> acc)
          base [ "id"; "model"; "created"; "system_fingerprint" ]
  in
  Json.to_string base

type accum = { mutable id : string option; mutable tname : string option; args : Buffer.t }

let i64_of = function Some (Json.Number (Json.Int s)) -> Int64.of_string_opt s | _ -> None

let scrub_openai st codec body =
  let events = parse_sse body in
  let out = Buffer.create (String.length body) and content = Buffer.create 64 in
  let tools : (int64, accum) Hashtbl.t = Hashtbl.create 4 in
  let template = ref None and opaque = ref false in
  List.iter
    (fun ev ->
      let data = Utf8.trim ev.data in
      if data <> "[DONE]" then
        match Json.parse data with
        | Error _ -> opaque := true
        | Ok chunk -> (
            let chunk =
              match Option.bind (first_choice chunk) (Json.get "delta") with
              | Some (Json.Object fs) when List.mem_assoc "function_call" fs ->
                  opaque := true;
                  map_delta (remove "function_call") chunk
              | _ -> chunk
            in
            let data = Json.to_string chunk in
            if !template = None then template := Some chunk;
            match first_choice chunk with
            | None -> emit out ev.name data
            | Some choice ->
                let delta = Json.get "delta" choice in
                let tcs = Option.bind delta (Json.get "tool_calls") in
                (match tcs with
                | Some (Json.Array items) ->
                    List.iter
                      (fun tc ->
                        let index = Option.value (i64_of (Json.get "index" tc)) ~default:0L in
                        let e =
                          match Hashtbl.find_opt tools index with
                          | Some e -> e
                          | None ->
                              let e = { id = None; tname = None; args = Buffer.create 16 } in
                              Hashtbl.replace tools index e;
                              e
                        in
                        Option.iter (fun id -> e.id <- Some id) (Json.get_string "id" tc);
                        Option.iter (fun n -> e.tname <- Some n) (Option.bind (get_path [ `K "function"; `K "name" ] tc) Json.as_string);
                        Option.iter (fun a -> Buffer.add_string e.args a) (Option.bind (get_path [ `K "function"; `K "arguments" ] tc) Json.as_string))
                      items
                | _ -> ());
                (* Present and not a non-empty array counts as "no tool calls"
                   only when it is an empty array or not an array. *)
                let has_tool_calls = match tcs with Some (Json.Array (_ :: _)) -> true | _ -> false in
                match Option.bind delta (Json.get_string "content") with
                | Some text ->
                    Buffer.add_string content text;
                    if has_tool_calls then begin
                      (* `"content": ""` next to tool_calls: forward the text
                         only; the calls wait for the end-of-stream verdict. *)
                      if text <> "" then emit out ev.name (Json.to_string (map_delta (remove "tool_calls") chunk))
                    end
                    else emit out ev.name data
                | None ->
                    if (not has_tool_calls) && Json.get_string "finish_reason" choice = None then emit out ev.name data))
    events;
  let finish template = synth_chunk template in
  if Hashtbl.length tools = 0 then begin
    if not !opaque then body
    else begin
      emit out None
        (finish !template (Json.obj [ ("delta", Json.obj []); ("index", Json.int 0); ("finish_reason", Json.String "stop") ]));
      emit out None "[DONE]";
      Buffer.contents out
    end
  end
  else begin
    let content = Buffer.contents content in
    let sorted = List.sort (fun (a, _) (b, _) -> Int64.compare a b) (Hashtbl.fold (fun k v acc -> (k, v) :: acc) tools []) in
    let tool_calls =
      List.filter_map
        (fun (_, t) ->
          Option.map
            (fun name ->
              let args = Buffer.contents t.args in
              Json.obj
                [ ("id", Json.String (Option.value t.id ~default:"")); ("type", Json.String "function");
                  ("function", Json.obj [ ("name", Json.String name); ("arguments", Json.String (if args = "" then "{}" else args)) ]) ])
            t.tname)
        sorted
    in
    let assembled =
      Json.obj
        [ ("choices",
            Json.Array
              [ Json.obj
                  [ ("index", Json.int 0);
                    ("message",
                      Json.obj
                        [ ("role", Json.String "assistant");
                          ("content", if content = "" then Json.Null else Json.String content);
                          ("tool_calls", Json.Array tool_calls) ]);
                    ("finish_reason", Json.String "tool_calls") ] ]) ]
    in
    let assembled = Proxy_scrub.scrub_response st codec assembled in
    let choice = Option.get (first_choice assembled) in
    let message = Json.get "message" choice in
    let scrubbed = Option.value (Option.bind message (Json.get_string "content")) ~default:"" in
    let finish_reason = Option.value (Json.get_string "finish_reason" choice) ~default:"stop" in
    let appended =
      match Utf8.strip_prefix ~prefix:content scrubbed with
      | Some rest ->
          let i = ref 0 in
          while !i < String.length rest && rest.[!i] = '\n' do incr i done;
          String.sub rest !i (String.length rest - !i)
      | None -> scrubbed
    in
    if appended <> "" then
      emit out None
        (finish !template
           (Json.obj [ ("delta", Json.obj [ ("content", Json.String appended) ]); ("index", Json.int 0); ("finish_reason", Json.Null) ]));
    (match Option.bind message (Json.get "tool_calls") with
    | Some (Json.Array (_ :: _ as kept)) ->
        let reindexed = List.mapi (fun i tc -> Json.set "index" (Json.int i) tc) kept in
        emit out None
          (finish !template
             (Json.obj [ ("delta", Json.obj [ ("tool_calls", Json.Array reindexed) ]); ("index", Json.int 0); ("finish_reason", Json.Null) ]))
    | _ -> ());
    emit out None
      (finish !template (Json.obj [ ("delta", Json.obj []); ("index", Json.int 0); ("finish_reason", Json.String finish_reason) ]));
    emit out None "[DONE]";
    Buffer.contents out
  end

(* ---- Anthropic ---------------------------------------------------------- *)

let emit_block out index block =
  let ty = Option.value (Json.get_string "type" block) ~default:"text" in
  let start =
    if ty = "text" then index_set "text" (Json.String "") block
    else if ty = "tool_use" then index_set "input" (Json.obj []) block
    else block
  in
  let idx = Json.int index in
  emit out (Some "content_block_start")
    (Json.to_string (Json.obj [ ("type", Json.String "content_block_start"); ("index", idx); ("content_block", start) ]));
  let delta =
    if ty = "tool_use" then
      Json.obj
        [ ("type", Json.String "input_json_delta");
          ("partial_json", Json.String (Json.to_string (Option.value (Json.get "input" block) ~default:(Json.obj [])))) ]
    else
      Json.obj [ ("type", Json.String "text_delta"); ("text", Json.String (Option.value (Json.get_string "text" block) ~default:"")) ]
  in
  emit out (Some "content_block_delta")
    (Json.to_string (Json.obj [ ("type", Json.String "content_block_delta"); ("index", idx); ("delta", delta) ]));
  emit out (Some "content_block_stop") (Json.to_string (Json.obj [ ("type", Json.String "content_block_stop"); ("index", idx) ]))

let scrub_anthropic st codec body =
  let base = ref (Json.obj [ ("type", Json.String "message"); ("role", Json.String "assistant"); ("content", Json.Array []) ]) in
  let blocks : (int64, Json.t) Hashtbl.t = Hashtbl.create 4 in
  let buffers : (int64, Buffer.t) Hashtbl.t = Hashtbl.create 4 in
  let stop_reason = ref None and saw_tool_use = ref false and opaque = ref false in
  List.iter
    (fun ev ->
      match Json.parse (Utf8.trim ev.data) with
      | Error _ -> opaque := true
      | Ok data -> (
          (* Every payload names its own type; the `event:` line is optional. *)
          let kind = match Json.get_string "type" data with Some k -> Some k | None -> ev.name in
          let index = i64_of (Json.get "index" data) in
          match kind with
          | Some "message_start" ->
              Option.iter (fun m -> base := index_set "content" (Json.Array []) m) (Json.get "message" data)
          | Some "content_block_start" -> (
              match (index, Json.get "content_block" data) with
              | Some i, Some block ->
                  if Json.get_string "type" block = Some "tool_use" then saw_tool_use := true;
                  Hashtbl.replace blocks i block
              | _ -> ())
          | Some "content_block_delta" -> (
              match index with
              | None -> ()
              | Some i ->
                  let delta = Json.get "delta" data in
                  Option.iter
                    (fun text ->
                      let block =
                        match Hashtbl.find_opt blocks i with
                        | Some b -> b
                        | None -> Json.obj [ ("type", Json.String "text"); ("text", Json.String "") ]
                      in
                      let combined = Option.value (Json.get_string "text" block) ~default:"" ^ text in
                      Hashtbl.replace blocks i (index_set "text" (Json.String combined) block))
                    (Option.bind delta (Json.get_string "text"));
                  Option.iter
                    (fun pj ->
                      let b = match Hashtbl.find_opt buffers i with Some b -> b | None -> let b = Buffer.create 16 in Hashtbl.replace buffers i b; b in
                      Buffer.add_string b pj)
                    (Option.bind delta (Json.get_string "partial_json")))
          | Some "message_delta" ->
              Option.iter (fun r -> stop_reason := Some r) (Option.bind (get_path [ `K "delta"; `K "stop_reason" ] data) Json.as_string)
          | _ -> ()))
    (parse_sse body);
  let sorted tbl = List.sort (fun (a, _) (b, _) -> Int64.compare a b) (Hashtbl.fold (fun k v acc -> (k, v) :: acc) tbl []) in
  List.iter
    (fun (i, raw) ->
      match Hashtbl.find_opt blocks i with
      | Some block ->
          let input = match Json.parse (Buffer.contents raw) with Ok v -> v | Error _ -> Json.obj [] in
          Hashtbl.replace blocks i (index_set "input" input block)
      | None -> ())
    (sorted buffers);
  if (not !saw_tool_use) && not !opaque then body
  else begin
    let assembled = index_set "content" (Json.Array (List.map snd (sorted blocks))) !base in
    let assembled = match !stop_reason with Some r -> index_set "stop_reason" (Json.String r) assembled | None -> assembled in
    let assembled = Proxy_scrub.scrub_response st codec assembled in
    let out = Buffer.create (String.length body) in
    emit out (Some "message_start")
      (Json.to_string (Json.obj [ ("type", Json.String "message_start"); ("message", index_set "content" (Json.Array []) assembled) ]));
    let final_stop = Option.value (Json.get_string "stop_reason" assembled) ~default:"end_turn" in
    (match Json.get "content" assembled with Some (Json.Array content) -> List.iteri (emit_block out) content | _ -> ());
    emit out (Some "message_delta")
      (Json.to_string
         (Json.obj
            [ ("type", Json.String "message_delta"); ("delta", Json.obj [ ("stop_reason", Json.String final_stop) ]); ("usage", Json.obj []) ]));
    emit out (Some "message_stop") (Json.to_string (Json.obj [ ("type", Json.String "message_stop") ]));
    Buffer.contents out
  end

(* `scrub_stream`. *)
let scrub_stream st (codec : Dialects.dialect) body =
  match codec.name with "openai" -> scrub_openai st codec body | "anthropic" -> scrub_anthropic st codec body | _ -> body
