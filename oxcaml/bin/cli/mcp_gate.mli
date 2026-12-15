(** The pure message core of [typesec mcp-gate] ([mcp_gate.rs] [Gate]).

    Fail closed: an unparseable client line is answered with a JSON-RPC
    parse error, never forwarded; a forwarded line is always the gate's own
    re-serialization of the value it checked (the server cannot parse
    something other than what the guard saw); a batch is forwarded only if
    no element would be answered by the gate, and with [filter_list] a
    batched [tools/list] is refused (its reply would escape the filter). *)

open Typesec

type t

type action =
  | Forward of string  (** send this (re-serialized) line to the server *)
  | Respond of string  (** answer the client with this line; forward nothing *)

val create : guard:Tool_guard.t -> subject:string -> ctx:Policy.context -> filter_list:bool -> t

val on_client_line : t -> string -> action

val on_server_line : t -> string -> string
(** Untouched unless it answers a pending [tools/list] (with [filter_list]),
    whose tools are then filtered policy-aware. Thread-safe. *)
