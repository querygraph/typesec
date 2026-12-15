(* Interop items beyond lib/tool_guard.ml and lib/dialects.ml. *)

open Typesec

let request ?call_id tool_name arguments : Tool_guard.request = { call_id; tool_name; arguments }
let resource_from_arg arg (b : Tool_guard.binding) = { b with resource_arg = Some arg }
let require_args args (b : Tool_guard.binding) = { b with required_args = b.required_args @ args }

let binding_of_spec (spec : Tool.spec) =
  Tool_guard.binding ~tool:spec.name ~action:spec.required_permission ~resource:spec.resource_id

let binding (g : Tool_guard.t) name = Hashtbl.find_opt g.bindings name
let bind_registry g registry = List.iter (fun spec -> Tool_guard.bind g (binding_of_spec spec)) (Tool.Registry.list_specs registry)
let check_all g ~subject requests ctx = List.map (fun r -> Tool_guard.check g ~subject r ctx) requests

let pydantic_metadata_permission_key = "typesec_required_permission"
let pydantic_metadata_resource_key = "typesec_resource_id"

let pydantic_binding_from_metadata tool metadata =
  match (Json.get_string pydantic_metadata_permission_key metadata, Json.get_string pydantic_metadata_resource_key metadata) with
  | Some action, Some resource -> Some (Tool_guard.binding ~tool ~action ~resource)
  | _ -> None

let mcp_is_tools_call message = Json.get_string "method" message = Some "tools/call"

let mcp_denial_with_id g id =
  Option.map
    (fun text ->
      Json.obj
        [ ("jsonrpc", Json.String "2.0"); ("id", id);
          ("result", Json.obj [ ("content", Json.Array [ Json.obj [ ("type", Json.String "text"); ("text", Json.String text) ] ]); ("isError", Json.Bool true) ]) ])
    (Tool_guard.denial_message g)

let tool_output_kind = "tool_output"

type taint_error = Not_allowed of string | Unresolved_resource

let taint_error_to_string = function
  | Not_allowed reason -> "cannot protect output of a call that was not allowed: " ^ reason
  | Unresolved_resource -> "call has no resolved resource to tie the output to"

let protect_output label (g : Tool_guard.guarded) output =
  match g.verdict with
  | Tool_guard.Deny reason | Tool_guard.Delegate reason -> Error (Not_allowed reason)
  | Tool_guard.Allow -> (
      match g.resource with
      | None -> Error Unresolved_resource
      | Some id -> Ok (Secure_value.protect label output (Resource.generic ~id ~kind:tool_output_kind)))
