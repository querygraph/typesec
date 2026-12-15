(** The parts of [typesec_agent::interop] not already in
    [Typesec.Tool_guard] (guard, bindings, verdicts) and
    [Typesec.Dialects] (the five codecs): builders, batch checks, registry
    binding, the pydantic-ai metadata binding, the MCP id-echoing denial,
    and [protect_output] tainting.

    [ToolCallGuard::check_async] has no counterpart: it runs the same check
    as [Tool_guard.check], which the port only has in synchronous form. *)

open Typesec

val request : ?call_id:string -> string -> Json.t -> Tool_guard.request
(** [ToolCallRequest::new] and [with_call_id]. *)

(** {1 Binding builders} *)

val resource_from_arg : string -> Tool_guard.binding -> Tool_guard.binding
val require_args : string list -> Tool_guard.binding -> Tool_guard.binding
(** Appends, as Rust's [extend]. *)

val binding_of_spec : Tool.spec -> Tool_guard.binding
(** [ToolBinding::from_spec]: the typed tool's permission and resource. *)

(** {1 The guard} *)

val binding : Tool_guard.t -> string -> Tool_guard.binding option
val bind_registry : Tool_guard.t -> Tool.Registry.t -> unit

val check_all :
  Tool_guard.t -> subject:string -> Tool_guard.request list -> Policy.context -> Tool_guard.guarded list
(** One verdict per call, in order. *)

(** {1 Dialect extras} *)

val pydantic_metadata_permission_key : string
val pydantic_metadata_resource_key : string

val pydantic_binding_from_metadata : string -> Json.t -> Tool_guard.binding option
(** [None] unless the metadata carries both string keys. *)

val mcp_is_tools_call : Json.t -> bool
val mcp_denial_with_id : Tool_guard.guarded -> Json.t -> Json.t option
(** [mcp::denial_with_id]: echo the JSON-RPC id verbatim. *)

(** {1 Tainting tool output} *)

val tool_output_kind : string

type taint_error = Not_allowed of string | Unresolved_resource

val taint_error_to_string : taint_error -> string

val protect_output :
  'l Secure_value.label ->
  Tool_guard.guarded ->
  'a ->
  (('l, 'a, Resource.generic) Secure_value.t, taint_error) result
(** Label an allowed call's output as data of the call's resolved resource:
    revealing it needs a capability minted for that same resource id. A
    denied or delegated call is refused. *)
