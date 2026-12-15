(** Capability-bound tools and their registry ([typesec_agent::tool]).

    A [('p, 'r) t] runs only when handed a [('p, 'r) Capability.t]: the
    permission and resource type are checked by the type checker, the
    subject, resource instance and lease at call time. The registry erases
    the types; its [invoke] takes a packed capability and downcasts it
    (permission by [Perm.equal], resource type by [Resource.same_kind]),
    failing closed on any mismatch, like Rust's [Any::downcast_ref]. *)

open Typesec

type spec = {
  name : string;  (** exposed to the model or MCP client *)
  description : string;
  required_permission : string;
  resource_id : string;
}

type ('p, 'r) t

val create :
  'p Perm.t ->
  name:string ->
  description:string ->
  'r Resource.t ->
  ('r Resource.t -> (unit, Executor.task_error) result) ->
  ('p, 'r) t

val spec : ('p, 'r) t -> spec

val invoke :
  ('p, 'r) t -> Typestate.authenticated Secure_agent.t -> ('p, 'r) Capability.t -> (unit, Executor.task_error) result

(** {1 Type-erased capabilities} *)

type any_capability

val pack : 'r Resource.kind -> ('p, 'r) Capability.t -> any_capability
(** Erase a capability's types for {!Registry.invoke} ([&dyn Any]). *)

(** {1 Registry} *)

module Registry : sig
  type ('p, 'r) tool := ('p, 'r) t
  type t

  val create : unit -> t

  val register : t -> ('p, 'r) tool -> unit
  (** Registering another tool under the same name replaces it. *)

  val list_specs : t -> spec list
  (** Sorted by name (Rust returns [HashMap] order). *)

  val spec : t -> string -> spec option

  val invoke :
    t -> string -> Typestate.authenticated Secure_agent.t -> any_capability -> (unit, Executor.task_error) result
  (** [Unknown_tool] for an unregistered name; [Capability_mismatch
      "tool '<name>' requires Capability<<perm>, <ResourceType>>"] when the
      packed capability has another permission or resource type. *)
end
