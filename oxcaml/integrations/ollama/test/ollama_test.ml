(* The curl-backed Ollama extractor against a fake Ollama on a loopback
   port: the request it sends (path, JSON body) and the drafts it decodes,
   plus the error path for an HTTP failure. *)

open Typesec
module M = Typesec_memory

let failures = ref 0
let check name c = if not c then (incr failures; Printf.printf "FAIL %s\n%!" name)
let eq name a b = if a <> b then (incr failures; Printf.printf "FAIL %s: got %S expected %S\n%!" name a b)

let serve sock replies seen =
  List.iter
    (fun (status, payload) ->
      let c, _ = Unix.accept sock in
      let ic = Unix.in_channel_of_descr c and oc = Unix.out_channel_of_descr c in
      let line = input_line ic in
      let len = ref 0 in
      let rec headers () =
        let l = String.trim (input_line ic) in
        if l <> "" then begin
          (match String.split_on_char ':' l with
           | k :: v :: _ when String.lowercase_ascii k = "content-length" -> len := int_of_string (String.trim v)
           | _ -> ());
          headers ()
        end
      in
      headers ();
      seen := (String.trim line, really_input_string ic !len) :: !seen;
      Printf.fprintf oc "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" status (String.length payload) payload;
      flush oc;
      Unix.close c)
    replies

let () =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt sock Unix.SO_REUSEADDR true;
  Unix.bind sock (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen sock 4;
  let port = match Unix.getsockname sock with Unix.ADDR_INET (_, p) -> p | _ -> 0 in
  let base = Printf.sprintf "http://127.0.0.1:%d/" port in
  let content = {|[{"text":"Alice prefers tea","kind":"profile"},{"text":"The build uses dune"}]|} in
  let ok = Json.to_string (Json.obj [ ("message", Json.obj [ ("role", Json.String "assistant"); ("content", Json.String content) ]) ]) in
  let seen = ref [] in
  let server = Thread.create (serve sock [ ("200 OK", ok); ("500 Internal Server Error", "") ]) seen in
  let ex = Typesec_memory_ollama.extractor ~timeout:10 ~base_url:base ~model:"llama3.2" () in
  let ep = M.Extract.model_text "Alice said she prefers tea. We build with dune." in
  (match ex.extract ep [] with
   | Ok drafts ->
       eq "two drafts" (string_of_int (List.length drafts)) "2";
       (match drafts with
        | [ a; b ] ->
            eq "first kind" (M.Space.kind_name (M.Record.draft_kind a)) "profile";
            eq "default kind" (M.Space.kind_name (M.Record.draft_kind b)) "semantic";
            check "drafts keep the episode's provenance" (M.Record.draft_provenance a = ep.provenance)
        | _ -> ())
   | Error e -> eq "extract" (M.Extract.error_to_string e) "ok");
  (match ex.extract ep [] with
   | Error e ->
       eq "HTTP failure" (M.Extract.error_to_string e)
         (Printf.sprintf "extraction failed: ollama request failed: HTTP status server error (500 Internal Server Error) for url (http://127.0.0.1:%d/api/chat)" port)
   | Ok _ -> check "500 is an error" false);
  Thread.join server;
  Unix.close sock;
  (match List.rev !seen with
   | (line, body) :: _ ->
       eq "request line" line "POST /api/chat HTTP/1.1";
       (match Json.parse body with
        | Ok b ->
            eq "model" (Option.value (Json.get_string "model" b) ~default:"") "llama3.2";
            check "not streamed" (Json.get "stream" b = Some (Json.Bool false));
            eq "format" (Option.value (Json.get_string "format" b) ~default:"") "json"
        | Error e -> eq "request body is JSON" e "ok")
   | [] -> check "a request was made" false);
  if !failures > 0 then (Printf.printf "ollama tests: %d failure(s)\n" !failures; exit 1) else print_endline "ollama tests: ok"
