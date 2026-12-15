(** HTTP for the OxCaml port: the [HttpClient] contract of
    [typesec_integrations::http], over the system libcurl.

    Errors carry reqwest's display text ("error sending request for url
    (...)", "HTTP status client error (404 Not Found) for url (...)",
    "error decoding response body") so messages that embed them match the
    Rust ones. *)

type response = { status : int; body : string }

val default_timeout : int
(** 30 seconds, like [ReqwestHttpClient::new]. *)

val request :
  ?timeout:int -> ?body:string -> meth:string -> url:string -> headers:(string * string) list -> unit ->
  (response, string) result
(** One request; the body is buffered. Any HTTP status is [Ok]. *)

type full_response = { status : int; headers : (string * string) list; body : string }

val request_full :
  ?timeout:int -> ?body:string -> meth:string -> url:string -> headers:(string * string) list -> unit ->
  (full_response, string) result
(** Like {!request}, with the final response's headers (names lowercased).
    The error is libcurl's own message. *)

val stream :
  ?timeout:int -> ?body:string -> meth:string -> url:string -> headers:(string * string) list ->
  on_chunk:(string -> bool) -> unit -> (int, string) result
(** Deliver the body chunk by chunk; [on_chunk] returns [false] to stop.
    Returns the status. *)

val status_error : url:string -> int -> string option
(** [error_for_status]: the error for a 4xx/5xx status, else [None]. *)

(** The [HttpClient] trait. *)
type client = {
  get_json : url:string -> headers:(string * string) list -> (Typesec.Json.t, string) result;
  post_json : url:string -> headers:(string * string) list -> Typesec.Json.t -> (Typesec.Json.t, string) result;
}

val curl_client : ?timeout:int -> unit -> client
(** [ReqwestHttpClient]: JSON body, [error_for_status], JSON decoding. *)

val static_client : (string * Typesec.Json.t) list -> client
(** [StaticHttpClient]: canned responses by exact URL, else
    "no static response for <url>". *)

type recorded = { meth : string; url : string; headers : (string * string) list; body : Typesec.Json.t option }

val recording_client : (string * Typesec.Json.t) list -> client * (unit -> recorded list)
(** [RecordingHttpClient]: a static client that records every request. *)
