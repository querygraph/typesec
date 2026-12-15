(* commands/proxy/tests.rs. *)

open Typesec
open Test_harness
open Typesec_cli
open Fixtures_proxy

let run () =
  test "request_tools_are_filtered_when_enabled" (fun () ->
      let request =
        parse
          {|{"model":"gpt","tools":[{"type":"function","function":{"name":"read_report"}},{"type":"function","function":{"name":"wipe_disk"}},{"type":"function","function":{"name":"ghost"}}]}|}
      in
      eq_int "one callable tool" (List.length (arr_at [ `K "tools" ] (Proxy_scrub.filter_request_tools (state ~filter_tools:true ()) openai request))) 1;
      let untouched = parse {|{"tools":[{"type":"function","function":{"name":"ghost"}}]}|} in
      eq_int "off by default" (List.length (arr_at [ `K "tools" ] (Proxy_scrub.filter_request_tools (state ()) openai untouched))) 1);
  test "openai_response_scrub_removes_denied_calls_and_annotates" (fun () ->
      let response =
        parse
          {|{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[
            {"id":"c1","type":"function","function":{"name":"read_report","arguments":"{\"report\": \"reports/q1\"}"}},
            {"id":"c2","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}|}
      in
      let r = Proxy_scrub.scrub_response (state ()) openai response in
      let kept = arr_at [ `K "choices"; `I 0; `K "message"; `K "tool_calls" ] r in
      eq_int "one kept" (List.length kept) 1;
      check "read_report kept" (str_at [ `K "function"; `K "name" ] (List.hd kept) = Some "read_report");
      check "annotated"
        (contains ~sub:"[typesec] blocked tool call 'wipe_disk'"
           (Option.value (str_at [ `K "choices"; `I 0; `K "message"; `K "content" ] r) ~default:"")));
  test "openai_scrub_restores_stop_when_no_calls_remain" (fun () ->
      let response =
        parse
          {|{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"on it","tool_calls":[
            {"id":"c2","type":"function","function":{"name":"wipe_disk","arguments":"{}"}}]}}]}|}
      in
      let r = Proxy_scrub.scrub_response (state ()) openai response in
      check "tool_calls removed" (path [ `K "choices"; `I 0; `K "message"; `K "tool_calls" ] r = None);
      check "stop" (str_at [ `K "choices"; `I 0; `K "finish_reason" ] r = Some "stop");
      check "note appended"
        (String.starts_with ~prefix:"on it\n[typesec]" (Option.value (str_at [ `K "choices"; `I 0; `K "message"; `K "content" ] r) ~default:"")));
  test "anthropic_response_scrub_replaces_denied_blocks" (fun () ->
      let response =
        parse
          {|{"stop_reason":"tool_use","content":[{"type":"text","text":"checking"},
            {"type":"tool_use","id":"t1","name":"read_report","input":{"report":"reports/q1"}},
            {"type":"tool_use","id":"t2","name":"wipe_disk","input":{}}]}|}
      in
      let r = Proxy_scrub.scrub_response (state ()) anthropic response in
      check "allowed call survives" (str_at [ `K "content"; `I 1; `K "type" ] r = Some "tool_use");
      check "denied became text" (str_at [ `K "content"; `I 2; `K "type" ] r = Some "text");
      check "names the tool" (contains ~sub:"wipe_disk" (Option.value (str_at [ `K "content"; `I 2; `K "text" ] r) ~default:""));
      check "a tool_use remains" (str_at [ `K "stop_reason" ] r = Some "tool_use");
      let all_denied = parse {|{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"t2","name":"wipe_disk","input":{}}]}|} in
      check "end_turn" (str_at [ `K "stop_reason" ] (Proxy_scrub.scrub_response (state ()) anthropic all_denied) = Some "end_turn"));
  test "unenforceable_surfaces_are_refused" (fun () ->
      List.iter (fun p -> check p (Proxy.is_unenforceable_path p))
        [ "/v1/responses"; "/v1/responses/resp_1"; "/v1/messages/batches/b/results"; "/v1/batches" ];
      List.iter (fun p -> check p (not (Proxy.is_unenforceable_path p))) [ "/v1/chat/completions"; "/v1/messages"; "/v1/models" ]);
  test "legacy_function_call_is_scrubbed" (fun () ->
      let response =
        parse
          {|{"choices":[{"finish_reason":"function_call","message":{"role":"assistant","content":null,"function_call":{"name":"wipe_disk","arguments":"{}"}}}]}|}
      in
      let r = Proxy_scrub.scrub_response (state ()) openai response in
      check "function_call removed" (path [ `K "choices"; `I 0; `K "message"; `K "function_call" ] r = None);
      check "stop" (str_at [ `K "choices"; `I 0; `K "finish_reason" ] r = Some "stop");
      check "blocked note" (contains ~sub:"[typesec] blocked" (Option.value (str_at [ `K "choices"; `I 0; `K "message"; `K "content" ] r) ~default:"")));
  test "dialect_for_path" (fun () ->
      check "openai" ((Option.get (Proxy.dialect_for_path "/v1/chat/completions")).name = "openai");
      check "anthropic" ((Option.get (Proxy.dialect_for_path "/v1/messages")).name = "anthropic");
      check "other" (Proxy.dialect_for_path "/v1/models" = None));
  test "utf8_lossy_matches_rust" (fun () ->
      eq_str "invalid bytes" (Proxy.utf8_lossy "a\xffb\xc3(") "a\xEF\xBF\xBDb\xEF\xBF\xBD(";
      eq_str "valid untouched" (Proxy.utf8_lossy "é") "é")
