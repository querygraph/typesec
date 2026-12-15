(** Task execution errors ([typesec_agent::executor]). *)

open Typesec

type task_error =
  | Unknown_tool of string  (** no registered tool has the name *)
  | Action_failed of string  (** the action itself failed *)
  | Capability of Capability.error  (** a capability could not be obtained *)
  | Capability_expired of Capability.use_error  (** expired or revoked *)
  | Capability_mismatch of string  (** wrong subject, resource or type *)

val task_error_to_string : task_error -> string
(** The Rust [TaskError] display text. *)

val check_capability : subject:string -> resource_id:string -> ('p, 'r) Capability.t -> (unit, task_error) result
(** The use-time binding shared by [Secure_agent.execute] and [Tool.invoke]:
    the capability must have been minted for [subject] (no confused deputy),
    for exactly [resource_id], and still be active. Checked in that order. *)
