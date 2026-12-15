(* The shared policy contract (`typesec_core::policy`): every engine maps a
   (subject, action, resource, context) request to Allow, Deny or Delegate. *)

type delegation = { engine : string; reason : string; context : string option }

type result = Allow | Deny of string | Delegate of delegation

let delegate ?context engine reason = Delegate { engine; reason; context }

(* `impl Display for DelegationReason` / `for PolicyResult`. *)
let delegation_to_string d =
  match d.context with
  | Some c -> Printf.sprintf "%s: %s (%s)" d.engine d.reason c
  | None -> Printf.sprintf "%s: %s" d.engine d.reason

let to_string = function
  | Allow -> "allow"
  | Deny r -> "deny: " ^ r
  | Delegate d -> "delegate: " ^ delegation_to_string d

(* `RequestContext`: a purpose plus string facts known only at request time. *)
type context = { purpose : string option; custom : (string * string) list }

let empty_context = { purpose = None; custom = [] }

(* A policy engine. Engines that ignore context (RBAC, graph) implement
   [check_with_context] by dropping it, exactly as the Rust trait default. *)
type engine = { check_with_context : subject:string -> action:string -> resource:string -> context -> result }

let check (e : engine) ~subject ~action ~resource ctx = e.check_with_context ~subject ~action ~resource ctx
