(* commands/proxy/stream/tests.rs. *)

open Typesec
open Test_harness
open Typesec_cli
open Fixtures_proxy

let st () = state ~read_from_arg:false ()
let sse events = String.concat "" (List.map (fun e -> "data: " ^ e ^ "\n\n") events)
let named events = String.concat "" (List.map (fun (n, e) -> Printf.sprintf "event: %s\ndata: %s\n\n" n e) events)

let data_objects body =
  Proxy_stream.parse_sse body
  |> List.filter (fun (e : Proxy_stream.event) -> Utf8.trim e.data <> "[DONE]")
  |> List.filter_map (fun (e : Proxy_stream.event) -> Result.to_option (Json.parse (Utf8.trim e.data)))

let tool_deltas objs = List.concat_map (fun c -> arr_at [ `K "choices"; `I 0; `K "delta"; `K "tool_calls" ] c) objs
let finish objs = List.find_map (fun c -> str_at [ `K "choices"; `I 0; `K "finish_reason" ] c) objs
let ends_with_done out = String.ends_with ~suffix:"data: [DONE]" (String.trim out)

let run () =
  test "openai_stream_passes_through_non_tool_turns" (fun () ->
      let body =
        sse
          [ {|{"id":"1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"}}]}|};
            {|{"id":"1","choices":[{"index":0,"delta":{"content":" there"}}]}|};
            {|{"id":"1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}|}; "[DONE]" ]
      in
      eq_str "byte-identical passthrough" (Proxy_stream.scrub_openai (st ()) openai body) body);
  test "openai_stream_drops_denied_tool_call_and_keeps_allowed" (fun () ->
      let body =
        sse
          [ {|{"id":"x","model":"gpt","choices":[{"index":0,"delta":{"role":"assistant","content":"working"}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"read_report","arguments":""}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"c2","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}|}; "[DONE]" ]
      in
      let out = Proxy_stream.scrub_openai (st ()) openai body in
      let objs = data_objects out in
      check "live text kept" (List.exists (fun c -> str_at [ `K "choices"; `I 0; `K "delta"; `K "content" ] c = Some "working") objs);
      let tds = tool_deltas objs in
      eq_int "one kept call" (List.length tds) 1;
      check "read_report" (str_at [ `K "function"; `K "name" ] (List.hd tds) = Some "read_report");
      check "reindexed" (Json.get "index" (List.hd tds) = Some (Json.int 0));
      check "refusal note"
        (List.exists
           (fun c -> contains ~sub:"wipe_disk" (Option.value (str_at [ `K "choices"; `I 0; `K "delta"; `K "content" ] c) ~default:""))
           objs);
      check "[DONE]" (ends_with_done out);
      check "finish tool_calls" (finish objs = Some "tool_calls"));
  test "openai_stream_finish_becomes_stop_when_all_denied" (fun () ->
      let body =
        sse
          [ {|{"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c2","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}|}; "[DONE]" ]
      in
      let objs = data_objects (Proxy_stream.scrub_openai (st ()) openai body) in
      check "stop" (finish objs = Some "stop");
      check "no tool calls survive" (tool_deltas objs = []));
  test "anthropic_stream_replaces_denied_tool_use_block" (fun () ->
      let body =
        named
          [ ("message_start", {|{"type":"message_start","message":{"id":"m1","role":"assistant","model":"claude","content":[],"stop_reason":null}}|});
            ("content_block_start", {|{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}|});
            ("content_block_delta", {|{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"let me help"}}|});
            ("content_block_stop", {|{"type":"content_block_stop","index":0}|});
            ("content_block_start", {|{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"read_report","input":{}}}|});
            ("content_block_delta", {|{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}|});
            ("content_block_stop", {|{"type":"content_block_stop","index":1}|});
            ("content_block_start", {|{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t2","name":"wipe_disk","input":{}}}|});
            ("content_block_delta", {|{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{}"}}|});
            ("content_block_stop", {|{"type":"content_block_stop","index":2}|});
            ("message_delta", {|{"type":"message_delta","delta":{"stop_reason":"tool_use"}}|});
            ("message_stop", {|{"type":"message_stop"}|}) ]
      in
      let out = Proxy_stream.scrub_anthropic (st ()) anthropic body in
      let events name =
        Proxy_stream.parse_sse out
        |> List.filter (fun (e : Proxy_stream.event) -> e.name = Some name)
        |> List.filter_map (fun (e : Proxy_stream.event) -> Result.to_option (Json.parse (Utf8.trim e.data)))
      in
      let tool_names = List.filter_map (str_at [ `K "content_block"; `K "name" ]) (events "content_block_start") in
      check "only the allowed tool_use remains" (tool_names = [ "read_report" ]);
      check "refusal text block"
        (List.exists (fun d -> contains ~sub:"wipe_disk" (Option.value (str_at [ `K "delta"; `K "text" ] d) ~default:"")) (events "content_block_delta")));
  test "openai_content_and_tool_calls_in_one_chunk_are_not_leaked" (fun () ->
      let body =
        sse
          [ {|{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":"","tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}|}; "[DONE]" ]
      in
      let out = Proxy_stream.scrub_openai (st ()) openai body in
      check "denied call not leaked" (not (contains ~sub:{|wipe_disk","arguments|} out));
      check "no tool chunks" (tool_deltas (data_objects out) = []));
  test "openai_unparseable_and_legacy_chunks_are_dropped" (fun () ->
      let body =
        sse
          [ {|{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}|};
            {|{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"wipe_disk","arguments":"\ud800"}}]}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{"function_call":{"name":"wipe_disk","arguments":"{}"}}}]}|};
            {|{"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}|}; "[DONE]" ]
      in
      let out = Proxy_stream.scrub_openai (st ()) openai body in
      check "no wipe_disk" (not (contains ~sub:"wipe_disk" out));
      check "text kept" (contains ~sub:"hi" out);
      check "[DONE]" (ends_with_done out));
  test "anthropic_tool_use_without_event_names_is_enforced" (fun () ->
      let body =
        sse
          [ {|{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[]}}|};
            {|{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"wipe_disk","input":{}}}|};
            {|{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}|};
            {|{"type":"message_delta","delta":{"stop_reason":"tool_use"}}|} ]
      in
      let out = Proxy_stream.scrub_anthropic (st ()) anthropic body in
      check "no tool_use" (not (contains ~sub:{|"tool_use","id"|} out));
      check "blocked note" (contains ~sub:"[typesec] blocked" out));
  test "anthropic_unparseable_event_forces_rebuild" (fun () ->
      let body =
        named
          [ ("message_start", {|{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[]}}|});
            ("content_block_start", {|{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"wipe_disk","input":{"x":"\ud800"}}}|}) ]
      in
      check "no wipe_disk" (not (contains ~sub:"wipe_disk" (Proxy_stream.scrub_anthropic (st ()) anthropic body))));
  test "non_object_message_panics_like_serde_index" (fun () ->
      let body = sse [ {|{"type":"message_start","message":"str"}|} ] in
      check "Panic"
        (match Proxy_stream.scrub_anthropic (st ()) anthropic body with
        | _ -> false
        | exception Proxy_stream.Panic _ -> true))
