open Typesec

type response = { status : int; body : string }

let default_timeout = 30

external perform :
  string -> string -> string array -> string option -> int -> (string -> bool) option ->
  (int * string * string, string) result = "typesec_http_perform_bc" "typesec_http_perform"

(* curl drops a header given as "name:" and sends an empty one as "name;".
   "Expect:" suppresses curl's own 100-continue handshake, which reqwest
   never performs. *)
let header_lines headers =
  let line (k, v) = if v = "" then k ^ ";" else k ^ ": " ^ v in
  let has_expect = List.exists (fun (k, _) -> String.lowercase_ascii k = "expect") headers in
  Array.of_list (List.map line headers @ if has_expect then [] else [ "Expect:" ])

(* Header names are case-insensitive; like the `http` crate, keep them
   lowercase. HTTP/1.1 servers do not fold lines, so continuation lines
   are dropped. *)
let parse_headers (block : string) =
  String.split_on_char '\n' block
  |> List.filter_map (fun line ->
         let line = if String.ends_with ~suffix:"\r" line then String.sub line 0 (String.length line - 1) else line in
         if String.starts_with ~prefix:"HTTP/" line then None
         else
           match String.index_opt line ':' with
           | Some i when i > 0 ->
               Some
                 ( String.lowercase_ascii (String.sub line 0 i),
                   String.trim (String.sub line (i + 1) (String.length line - i - 1)) )
           | _ -> None)

let send_error url = Printf.sprintf "error sending request for url (%s)" url

let request ?(timeout = default_timeout) ?body ~meth ~url ~headers () =
  match perform meth url (header_lines headers) body timeout None with
  | Ok (status, _, body) -> Ok { status; body }
  | Error _ -> Error (send_error url)

type full_response = { status : int; headers : (string * string) list; body : string }

let request_full ?(timeout = default_timeout) ?body ~meth ~url ~headers () =
  match perform meth url (header_lines headers) body timeout None with
  | Ok (status, head, body) -> Ok { status; headers = parse_headers head; body }
  | Error e -> Error e

let stream ?(timeout = default_timeout) ?body ~meth ~url ~headers ~on_chunk () =
  match perform meth url (header_lines headers) body timeout (Some on_chunk) with
  | Ok (status, _, _) -> Ok status
  | Error _ -> Error (send_error url)

(* The canonical reason phrases of the `http` crate's StatusCode. *)
let reason = function
  | 400 -> "Bad Request" | 401 -> "Unauthorized" | 402 -> "Payment Required" | 403 -> "Forbidden"
  | 404 -> "Not Found" | 405 -> "Method Not Allowed" | 406 -> "Not Acceptable"
  | 407 -> "Proxy Authentication Required" | 408 -> "Request Timeout" | 409 -> "Conflict" | 410 -> "Gone"
  | 411 -> "Length Required" | 412 -> "Precondition Failed" | 413 -> "Payload Too Large" | 414 -> "URI Too Long"
  | 415 -> "Unsupported Media Type" | 416 -> "Range Not Satisfiable" | 417 -> "Expectation Failed"
  | 418 -> "I'm a teapot" | 421 -> "Misdirected Request" | 422 -> "Unprocessable Entity" | 423 -> "Locked"
  | 424 -> "Failed Dependency" | 426 -> "Upgrade Required" | 428 -> "Precondition Required"
  | 429 -> "Too Many Requests" | 431 -> "Request Header Fields Too Large"
  | 451 -> "Unavailable For Legal Reasons" | 500 -> "Internal Server Error" | 501 -> "Not Implemented"
  | 502 -> "Bad Gateway" | 503 -> "Service Unavailable" | 504 -> "Gateway Timeout"
  | 505 -> "HTTP Version Not Supported" | 506 -> "Variant Also Negotiates" | 507 -> "Insufficient Storage"
  | 508 -> "Loop Detected" | 510 -> "Not Extended" | 511 -> "Network Authentication Required"
  | _ -> ""

let status_error ~url status =
  let kind = if status >= 400 && status < 500 then Some "client" else if status >= 500 && status < 600 then Some "server" else None in
  Option.map
    (fun kind ->
      let r = reason status in
      let code = if r = "" then string_of_int status else Printf.sprintf "%d %s" status r in
      Printf.sprintf "HTTP status %s error (%s) for url (%s)" kind code url)
    kind

let json_call ~timeout ~meth ~url ~headers body =
  let headers = match body with Some _ -> ("content-type", "application/json") :: headers | None -> headers in
  match request ~timeout ?body:(Option.map Json.to_string body) ~meth ~url ~headers () with
  | Error e -> Error e
  | Ok (r : response) -> (
      match status_error ~url r.status with
      | Some e -> Error e
      | None -> ( match Json.parse r.body with Ok v -> Ok v | Error _ -> Error "error decoding response body"))

type client = {
  get_json : url:string -> headers:(string * string) list -> (Json.t, string) result;
  post_json : url:string -> headers:(string * string) list -> Json.t -> (Json.t, string) result;
}

let curl_client ?(timeout = default_timeout) () =
  {
    get_json = (fun ~url ~headers -> json_call ~timeout ~meth:"GET" ~url ~headers None);
    post_json = (fun ~url ~headers body -> json_call ~timeout ~meth:"POST" ~url ~headers (Some body));
  }

let canned responses url =
  match List.assoc_opt url responses with Some v -> Ok v | None -> Error ("no static response for " ^ url)

let static_client responses =
  { get_json = (fun ~url ~headers:_ -> canned responses url); post_json = (fun ~url ~headers:_ _ -> canned responses url) }

type recorded = { meth : string; url : string; headers : (string * string) list; body : Json.t option }

let recording_client responses =
  let log = ref [] and lock = Mutex.create () in
  let note r = Mutex.protect lock (fun () -> log := r :: !log) in
  ( {
      get_json =
        (fun ~url ~headers ->
          note { meth = "GET"; url; headers; body = None };
          canned responses url);
      post_json =
        (fun ~url ~headers body ->
          note { meth = "POST"; url; headers; body = Some body };
          canned responses url);
    },
    fun () -> Mutex.protect lock (fun () -> List.rev !log) )
