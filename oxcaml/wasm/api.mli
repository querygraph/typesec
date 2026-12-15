(** The [typesec-wasm] API: three gates that take and return JSON text,
    with the decisions and error messages of the Rust crate's [*_impl]
    functions. [Error msg] is the message of the [JsError] the Rust binding
    throws. Only [rbac] and [odrl] policies are accepted, as in Rust. *)

module Gate : sig
  type t

  val create : policy_yaml:string -> format:string -> (t, string) result
  (** [new WasmGate(policyYaml, format)]. *)

  val check : t -> subject:string -> action:string -> resource:string -> purpose:string option -> string
  (** The decision JSON: [allowed], [subject], [action], [resource], [reason]. *)
end

module Tool_gate : sig
  type t

  val create : policy_yaml:string -> format:string -> bindings_json:string -> (t, string) result
  (** [new WasmToolGate(policyYaml, format, bindingsJson)]: a JSON array of
      bindings with [tool], [action], [resource] and the optional
      [resource_arg], [required_args], [arg_globs], [args_schema]. *)

  val check_tool :
    t -> subject:string -> tool_name:string -> arguments_json:string option -> purpose:string option ->
    (string, string) result

  val guard_json :
    t -> subject:string -> payload_json:string -> dialect:string -> purpose:string option -> (string, string) result

  val filter_tools :
    t -> subject:string -> tools_json:string -> dialect:string -> purpose:string option -> (string, string) result
end

module Memory_vault : sig
  type t

  val create : policy_yaml:string -> format:string -> (t, string) result
  (** An in-memory Marciana vault behind the memory tool router, with
      clearance ceiling [secret]. *)

  val remember : t -> subject:string -> space:string -> text:string -> kind:string option -> (string, string) result
  val recall : t -> subject:string -> space:string -> query:string option -> clearance:string option -> (string, string) result
  val forget : t -> subject:string -> space:string -> ids:string list -> (string, string) result
end
