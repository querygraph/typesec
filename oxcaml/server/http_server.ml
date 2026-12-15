(* A small HTTP/1.1 server on Unix sockets and threads (one thread per
   connection), with the request handling the Rust proxy gets from
   hyper + axum: keep-alive, Content-Length and chunked request bodies,
   `Expect: 100-continue`, and axum's 2 MiB default body limit for a
   buffered body (413 above it). Malformed requests get a 400 and the
   connection is closed. *)

type request = {
  meth : string;
  target : string; (* path and query, as sent *)
  path : string;
  headers : (string * string) list; (* names lowercased, in order *)
  body : string;
}

type response = { status : int; headers : (string * string) list; body : string }

(* [Drop]: close the connection without answering (a panicked handler). *)
type outcome = Respond of response | Drop

let body_limit = 2 * 1024 * 1024
let max_head = 64 * 1024

let reason = function
  | 100 -> "Continue" | 200 -> "OK" | 201 -> "Created" | 202 -> "Accepted" | 204 -> "No Content"
  | 301 -> "Moved Permanently" | 302 -> "Found" | 304 -> "Not Modified" | 400 -> "Bad Request"
  | 401 -> "Unauthorized" | 403 -> "Forbidden" | 404 -> "Not Found" | 405 -> "Method Not Allowed"
  | 408 -> "Request Timeout" | 413 -> "Payload Too Large" | 422 -> "Unprocessable Entity"
  | 429 -> "Too Many Requests" | 431 -> "Request Header Fields Too Large" | 500 -> "Internal Server Error"
  | 501 -> "Not Implemented" | 502 -> "Bad Gateway" | 503 -> "Service Unavailable" | 504 -> "Gateway Timeout"
  | _ -> ""

let text status body = { status; headers = [ ("content-type", "text/plain; charset=utf-8") ]; body }

exception Bad_request of int * string

let http_date () =
  let t = Unix.gmtime (Unix.time ()) in
  let days = [| "Sun"; "Mon"; "Tue"; "Wed"; "Thu"; "Fri"; "Sat" |] in
  let months = [| "Jan"; "Feb"; "Mar"; "Apr"; "May"; "Jun"; "Jul"; "Aug"; "Sep"; "Oct"; "Nov"; "Dec" |] in
  Printf.sprintf "%s, %02d %s %04d %02d:%02d:%02d GMT" days.(t.tm_wday) t.tm_mday months.(t.tm_mon) (t.tm_year + 1900)
    t.tm_hour t.tm_min t.tm_sec

(* ---- reading ----------------------------------------------------------- *)

let read_line ic ~budget =
  match In_channel.input_line ic with
  | None -> None
  | Some l ->
      budget := !budget - String.length l - 1;
      if !budget < 0 then raise (Bad_request (431, "request head too large"));
      Some (if String.ends_with ~suffix:"\r" l then String.sub l 0 (String.length l - 1) else l)

let read_exact ic n =
  match really_input_string ic n with s -> s | exception End_of_file -> raise (Bad_request (400, "truncated body"))

let read_chunked ic =
  let b = Buffer.create 4096 and budget = ref max_head in
  let rec go () =
    match read_line ic ~budget with
    | None -> raise (Bad_request (400, "truncated chunked body"))
    | Some size_line ->
        let hex = match String.index_opt size_line ';' with Some i -> String.sub size_line 0 i | None -> size_line in
        let size =
          match int_of_string_opt ("0x" ^ String.trim hex) with
          | Some n when n >= 0 && String.trim hex <> "" -> n
          | _ -> raise (Bad_request (400, "bad chunk size"))
        in
        if size = 0 then
          (* trailers, up to the blank line *)
          let rec trailers () = match read_line ic ~budget with None | Some "" -> () | Some _ -> trailers () in
          trailers ()
        else begin
          if Buffer.length b + size > body_limit then raise (Bad_request (413, ""));
          Buffer.add_string b (read_exact ic size);
          ignore (read_line ic ~budget);
          go ()
        end
  in
  go ();
  Buffer.contents b

let header name headers = List.assoc_opt name headers
let drain_limit = 64 * 1024 * 1024

let drain ic n =
  let buf = Bytes.create 65536 in
  let rec go left = if left > 0 then match input ic buf 0 (min left 65536) with 0 -> () | k -> go (left - k) in
  try go n with Sys_error _ -> ()

(* Reads one request; [None] at a clean end of stream. *)
let read_request ic oc : (request * bool) option =
  let budget = ref max_head in
  let rec first () = match read_line ic ~budget with None -> None | Some "" -> first () | Some l -> Some l in
  match first () with
  | None -> None
  | Some line -> (
      match String.split_on_char ' ' line with
      | [ meth; target; version ] when String.starts_with ~prefix:"HTTP/1." version && meth <> "" && target <> "" ->
          let rec headers acc =
            match read_line ic ~budget with
            | None -> raise (Bad_request (400, "truncated head"))
            | Some "" -> List.rev acc
            | Some h -> (
                match String.index_opt h ':' with
                | Some i when i > 0 && not (String.contains (String.sub h 0 i) ' ') ->
                    headers
                      ((String.lowercase_ascii (String.sub h 0 i), String.trim (String.sub h (i + 1) (String.length h - i - 1))) :: acc)
                | _ -> raise (Bad_request (400, "malformed header")))
          in
          let headers = headers [] in
          let conn = Option.map String.lowercase_ascii (header "connection" headers) in
          let keep_alive = if version = "HTTP/1.0" then conn = Some "keep-alive" else conn <> Some "close" in
          if Option.map String.lowercase_ascii (header "expect" headers) = Some "100-continue" then begin
            output_string oc "HTTP/1.1 100 Continue\r\n\r\n";
            flush oc
          end;
          let chunked =
            match header "transfer-encoding" headers with
            | Some te -> String.lowercase_ascii (String.trim te) |> String.ends_with ~suffix:"chunked"
            | None -> false
          in
          let body =
            match (chunked, header "content-length" headers) with
            | true, Some _ -> raise (Bad_request (400, "both content-length and chunked"))
            | true, None -> read_chunked ic
            | false, Some raw -> (
                let raw = String.trim raw in
                match int_of_string_opt raw with
                | Some n when n >= 0 && String.for_all (fun c -> c >= '0' && c <= '9') raw ->
                    if n > body_limit then begin
                      (* Read the refused body (up to a bound) so the client
                         sees the 413 rather than a reset connection. *)
                      drain ic (min n drain_limit);
                      raise (Bad_request (413, ""))
                    end
                    else read_exact ic n
                | _ -> raise (Bad_request (400, "bad content-length")))
            | false, None -> ""
          in
          let path = match String.index_opt target '?' with Some i -> String.sub target 0 i | None -> target in
          Some ({ meth; target; path; headers; body }, keep_alive)
      | _ -> raise (Bad_request (400, "malformed request line")))

(* ---- writing ----------------------------------------------------------- *)

let write_response oc ~head_only (r : response) =
  let b = Buffer.create (String.length r.body + 256) in
  Buffer.add_string b (Printf.sprintf "HTTP/1.1 %d %s\r\n" r.status (reason r.status));
  List.iter (fun (k, v) -> Buffer.add_string b (k ^ ": " ^ v ^ "\r\n")) r.headers;
  Buffer.add_string b (Printf.sprintf "content-length: %d\r\n" (String.length r.body));
  if not (List.mem_assoc "date" r.headers) then Buffer.add_string b ("date: " ^ http_date () ^ "\r\n");
  Buffer.add_string b "\r\n";
  if not head_only then Buffer.add_string b r.body;
  output_string oc (Buffer.contents b);
  flush oc

let limit_message = "Failed to buffer the request body: length limit exceeded"

let handle_connection (handler : request -> outcome) fd =
  let ic = Unix.in_channel_of_descr fd and oc = Unix.out_channel_of_descr fd in
  let rec loop () =
    match read_request ic oc with
    | None -> ()
    | Some (req, keep_alive) -> (
        match handler req with
        | Drop -> ()
        | Respond r ->
            write_response oc ~head_only:(req.meth = "HEAD") r;
            if keep_alive then loop ())
    | exception Bad_request (413, _) -> write_response oc ~head_only:false (text 413 limit_message)
    | exception Bad_request (code, _) -> write_response oc ~head_only:false { status = code; headers = []; body = "" }
  in
  (try loop () with Sys_error _ | End_of_file | Unix.Unix_error _ -> ());
  try Unix.close fd with Unix.Unix_error _ -> ()

(* "host:port" (an IPv4/IPv6 literal or a resolvable name) -> address. *)
let resolve (listen : string) : (Unix.sockaddr, string) result =
  match String.rindex_opt listen ':' with
  | None -> Error "invalid socket address"
  | Some i -> (
      let host = String.sub listen 0 i and port = String.sub listen (i + 1) (String.length listen - i - 1) in
      let host = if String.length host >= 2 && host.[0] = '[' then String.sub host 1 (String.length host - 2) else host in
      match int_of_string_opt port with
      | Some p when p >= 0 && p <= 65535 && String.for_all (fun c -> c >= '0' && c <= '9') port -> (
          match Unix.getaddrinfo host port [ Unix.AI_SOCKTYPE Unix.SOCK_STREAM ] with
          | a :: _ -> Ok a.ai_addr
          | [] -> Error "failed to lookup address information: nodename nor servname provided, or not known")
      | _ -> Error "invalid port value")

let bind (listen : string) : (Unix.file_descr, string) result =
  match resolve listen with
  | Error e -> Error e
  | Ok addr -> (
      let domain = Unix.domain_of_sockaddr addr in
      let fd = Unix.socket ~cloexec:true domain Unix.SOCK_STREAM 0 in
      Unix.setsockopt fd Unix.SO_REUSEADDR true;
      match Unix.bind fd addr; Unix.listen fd 128 with
      | () -> Ok fd
      | exception Unix.Unix_error (e, _, _) -> Unix.close fd; Error (Unix.error_message e))

let bound_port fd = match Unix.getsockname fd with Unix.ADDR_INET (_, p) -> p | _ -> 0

(* Accept forever, one thread per connection. *)
let serve (fd : Unix.file_descr) (handler : request -> outcome) : unit =
  let rec loop () =
    match Unix.accept ~cloexec:true fd with
    | client, _ ->
        ignore (Thread.create (fun c -> handle_connection handler c) client);
        loop ()
    | exception Unix.Unix_error (Unix.EINTR, _, _) -> loop ()
  in
  loop ()
