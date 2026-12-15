(* Typesec_http against a throwaway local HTTP/1.1 server on a loopback
   port: buffered and streamed bodies, error_for_status texts, the JSON
   client's decoding error, a connection failure, and the test doubles. *)

open Typesec
module H = Typesec_http

let failures = ref 0
let check name c = if not c then (incr failures; Printf.printf "FAIL %s\n%!" name)
let eq name a b = if a <> b then (incr failures; Printf.printf "FAIL %s: got %S expected %S\n%!" name a b)

(* Serve [n] connections: the reply is chosen from the request path. *)
let serve sock n =
  for _ = 1 to n do
    let c, _ = Unix.accept sock in
    let ic = Unix.in_channel_of_descr c and oc = Unix.out_channel_of_descr c in
    let line = input_line ic in
    let path = List.nth (String.split_on_char ' ' line) 1 in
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
    let body = really_input_string ic !len in
    let status, payload =
      match path with
      | "/json" -> ("200 OK", {|{"b":1,"a":[true,null]}|})
      | "/echo" -> ("200 OK", body)
      | "/missing" -> ("404 Not Found", "nope")
      | "/boom" -> ("503 Service Unavailable", "")
      | "/notjson" -> ("200 OK", "<html>")
      | _ -> ("200 OK", String.make 100_000 'x')
    in
    Printf.fprintf oc "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" status (String.length payload) payload;
    flush oc;
    Unix.close c
  done

let () =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Unix.setsockopt sock Unix.SO_REUSEADDR true;
  Unix.bind sock (Unix.ADDR_INET (Unix.inet_addr_loopback, 0));
  Unix.listen sock 16;
  let port = match Unix.getsockname sock with Unix.ADDR_INET (_, p) -> p | _ -> 0 in
  let base = Printf.sprintf "http://127.0.0.1:%d" port in
  let server = Thread.create (serve sock) 7 in
  let c = H.curl_client () in
  (match c.get_json ~url:(base ^ "/json") ~headers:[ ("authorization", "Bearer t") ] with
   | Ok v -> eq "get_json" (Json.to_string v) {|{"a":[true,null],"b":1}|}
   | Error e -> eq "get_json" e "ok");
  (match c.post_json ~url:(base ^ "/echo") ~headers:[] (Json.obj [ ("k", Json.String "v") ]) with
   | Ok v -> eq "post_json echoes the JSON body" (Json.to_string v) {|{"k":"v"}|}
   | Error e -> eq "post_json" e "ok");
  (match c.get_json ~url:(base ^ "/missing") ~headers:[] with
   | Error e -> eq "404" e (Printf.sprintf "HTTP status client error (404 Not Found) for url (%s/missing)" base)
   | Ok _ -> check "404 is an error" false);
  (match c.get_json ~url:(base ^ "/boom") ~headers:[] with
   | Error e -> eq "503" e (Printf.sprintf "HTTP status server error (503 Service Unavailable) for url (%s/boom)" base)
   | Ok _ -> check "503 is an error" false);
  (match c.get_json ~url:(base ^ "/notjson") ~headers:[] with
   | Error e -> eq "decode error" e "error decoding response body"
   | Ok _ -> check "html is not json" false);
  let got = Buffer.create 16 in
  (match H.stream ~meth:"GET" ~url:(base ^ "/big") ~headers:[] ~on_chunk:(fun s -> Buffer.add_string got s; true) () with
   | Ok 200 -> check "streamed every byte" (Buffer.length got = 100_000)
   | _ -> check "stream" false);
  let chunks = ref 0 in
  (match H.stream ~meth:"GET" ~url:(base ^ "/big") ~headers:[] ~on_chunk:(fun _ -> incr chunks; false) () with
   | Ok _ -> check "stream stops when asked" (!chunks = 1)
   | Error e -> eq "stream stop" e "ok");
  Thread.join server;
  Unix.close sock;
  (match c.get_json ~url:"http://127.0.0.1:9/x" ~headers:[] with
   | Error e -> eq "connection refused" e "error sending request for url (http://127.0.0.1:9/x)"
   | Ok _ -> check "refused" false);
  (match (H.request ~meth:"GET" ~url:"file:///etc/passwd" ~headers:[] ()) with
   | Error _ -> ()
   | Ok _ -> check "non-http schemes are refused" false);
  let s = H.static_client [ ("u", Json.Bool true) ] in
  check "static hit" (s.get_json ~url:"u" ~headers:[] = Ok (Json.Bool true));
  check "static miss" (s.post_json ~url:"v" ~headers:[] Json.Null = Error "no static response for v");
  let r, log = H.recording_client [ ("u", Json.Null) ] in
  ignore (r.post_json ~url:"u" ~headers:[ ("x", "1") ] (Json.Bool false));
  check "recorded" (log () = [ { H.meth = "POST"; url = "u"; headers = [ ("x", "1") ]; body = Some (Json.Bool false) } ]);
  if !failures > 0 then exit 1 else print_endline "http tests passed"
