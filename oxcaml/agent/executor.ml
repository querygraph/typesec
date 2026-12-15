(* `TaskError` and the use-time capability binding (one home for the check
   both `SecureAgent::execute` and `ProtectedTool::invoke` perform). *)

open Typesec

type task_error =
  | Unknown_tool of string
  | Action_failed of string
  | Capability of Capability.error
  | Capability_expired of Capability.use_error
  | Capability_mismatch of string

let task_error_to_string = function
  | Unknown_tool name -> "unknown tool: " ^ name
  | Action_failed msg -> "task error: " ^ msg
  | Capability e -> "capability error: " ^ Capability.error_to_string e
  | Capability_expired e -> "capability expired: " ^ Capability.use_error_to_string e
  | Capability_mismatch msg -> "capability mismatch: " ^ msg

let check_capability ~subject ~resource_id cap =
  if Capability.subject cap <> subject then
    Error
      (Capability_mismatch
         (Printf.sprintf "capability was minted for subject '%s', not '%s'" (Capability.subject cap) subject))
  else if Capability.resource_id cap <> resource_id then
    Error
      (Capability_mismatch
         (Printf.sprintf "capability covers resource '%s', not '%s'" (Capability.resource_id cap) resource_id))
  else Result.map_error (fun e -> Capability_expired e) (Capability.ensure_active cap)
