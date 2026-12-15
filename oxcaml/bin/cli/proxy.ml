(* `typesec proxy` (`commands/proxy.rs`): an OpenAI/Anthropic-compatible
   enforcement proxy. Chat Completions and Messages paths are enforced in
   both directions (optional request tool filtering; denied tool calls
   scrubbed from JSON and SSE responses); every other path passes through,
   except API surfaces whose tool calls no codec can enforce (Responses,
   batches), which are refused with 501.

   Fail closed, as in Rust: the upstream is asked for an uncompressed body on
   enforced paths and an encoded success body is refused; a success body the
   scrubber cannot parse is refused; the whole upstream body is buffered and
   scrubbed before anything reaches the client. *)

open Typesec
module Http = Typesec_server.Http_server

type state = { scrub : Proxy_scrub.state; upstream : string }

let refused_surface =
  "typesec proxy: this API surface returns tool calls the proxy cannot enforce; use /chat/completions or /messages"

(* `is_unenforceable_path`. *)
let is_unenforceable_path path = List.exists (fun s -> s = "responses" || s = "batches") (String.split_on_char '/' path)

(* `dialect_for_path`. *)
let dialect_for_path path =
  if String.ends_with ~suffix:"/chat/completions" path then Dialects.find "openai"
  else if String.ends_with ~suffix:"/messages" path then Dialects.find "anthropic"
  else None

(* `String::from_utf8_lossy`: each maximal invalid subpart becomes U+FFFD. *)
let utf8_lossy (s : string) : string =
  if String.is_valid_utf_8 s then s
  else begin
    let b = Buffer.create (String.length s) in
    let rec go i =
      if i < String.length s then begin
        let d = String.get_utf_8_uchar s i in
        if Uchar.utf_decode_is_valid d then Buffer.add_utf_8_uchar b (Uchar.utf_decode_uchar d)
        else Buffer.add_string b "\xEF\xBF\xBD";
        go (i + Uchar.utf_decode_length d)
      end
    in
    go 0;
    Buffer.contents b
  end

let header_visible v = String.for_all (fun c -> (c >= ' ' && c <= '~') || c = '\t') v
let first_header name headers = Option.bind (List.assoc_opt name headers) (fun v -> if header_visible v then Some v else None)

exception Proxy_error of string

let forward st (req : Http.request) : Http.response =
  if is_unenforceable_path req.path then Http.text 501 refused_surface
  else begin
    let enforced = dialect_for_path req.path in
    let body =
      match enforced with
      | Some codec when req.meth = "POST" -> (
          match if String.is_valid_utf_8 req.body then Json.parse req.body else Error "invalid utf-8" with
          | Ok request -> Json.to_string (Proxy_scrub.filter_request_tools st.scrub codec request)
          | Error _ -> raise (Proxy_error "request body is not valid JSON"))
      | _ -> req.body
    in
    let headers = List.filter (fun (k, _) -> k <> "host" && k <> "content-length") req.headers in
    let headers =
      (* The scrubber must read the body: ask for it uncompressed. *)
      if enforced <> None then List.filter (fun (k, _) -> k <> "accept-encoding") headers @ [ ("accept-encoding", "identity") ]
      else headers
    in
    let up =
      match
        Typesec_server.Upstream.request ~timeout:120 ~meth:req.meth ~url:(st.upstream ^ req.target) ~headers ~body
      with
      | Ok r -> r
      | Error _ -> raise (Proxy_error "upstream request failed")
    in
    let success = up.status >= 200 && up.status < 300 in
    let is_sse =
      match first_header "content-type" up.headers with Some ct -> Utf8.contains ~haystack:ct ~needle:"text/event-stream" | None -> false
    in
    let encoded =
      match first_header "content-encoding" up.headers with Some enc -> String.lowercase_ascii enc <> "identity" | None -> false
    in
    (* Framing and connection management are this server's own. *)
    let headers =
      List.filter (fun (k, _) -> not (List.mem k [ "content-length"; "transfer-encoding"; "connection"; "keep-alive" ])) up.headers
    in
    if enforced <> None && success && encoded then
      raise (Proxy_error "upstream sent an encoded body on an enforced path; refusing to pass it unscrubbed");
    let body =
      match enforced with
      | Some codec when success && is_sse -> Proxy_stream.scrub_stream st.scrub codec (utf8_lossy up.body)
      | Some codec when success -> (
          match if String.is_valid_utf_8 up.body then Json.parse up.body else Error "invalid utf-8" with
          | Ok json -> Json.to_string (Proxy_scrub.scrub_response st.scrub codec json)
          | Error _ -> raise (Proxy_error "upstream sent a non-JSON body on an enforced path"))
      | _ -> up.body
    in
    { status = up.status; headers; body }
  end

let handle st (req : Http.request) : Http.outcome =
  match forward st req with
  | r -> Respond r
  | exception Proxy_error msg -> Respond (Http.text 502 ("typesec proxy error: " ^ msg))
  | exception Proxy_stream.Panic _ -> Drop

let log_info msg =
  let quiet = match Sys.getenv_opt "RUST_LOG" with Some ("off" | "error" | "warn") -> true | _ -> false in
  if not quiet then Printf.eprintf "%s  INFO typesec::commands::proxy: %s\n%!" (Audit.format_timestamp (Unix.gettimeofday ())) msg

let trim_trailing_slashes s =
  let n = ref (String.length s) in
  while !n > 0 && s.[!n - 1] = '/' do decr n done;
  String.sub s 0 !n

let run (p : Clap.parsed) =
  let v k = Option.get (Clap.get p k) in
  let policy = v "policy" in
  let _, engine = Common.load_policy ~read_context:("failed to read policy " ^ policy) ~format:(Clap.get p "format") policy in
  let guard = Bindings.load_guard engine (v "bindings") in
  let scrub =
    { Proxy_scrub.guard; subject = v "subject"; ctx = Common.request_context (Clap.get p "purpose");
      filter_tools = Clap.has p "filter-tools" }
  in
  let st = { scrub; upstream = trim_trailing_slashes (v "upstream") } in
  let listen = v "listen" in
  let fd = Common.context ("failed to bind " ^ listen) (Http.bind listen) in
  log_info (Printf.sprintf "typesec proxy ready listen=%s upstream=%s" listen (v "upstream"));
  Http.serve fd (handle st);
  0
