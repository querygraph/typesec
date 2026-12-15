(* `ProtectedTool`, `ToolSpec` and `ToolRegistry`. *)

open Typesec

type spec = { name : string; description : string; required_permission : string; resource_id : string }

type ('p, 'r) t = {
  spec : spec;
  perm : 'p Perm.t;
  resource : 'r Resource.t;
  action : 'r Resource.t -> (unit, Executor.task_error) result;
}

let create perm ~name ~description resource action =
  { spec = { name; description; required_permission = Perm.name perm; resource_id = Resource.id resource }; perm; resource; action }

let spec t = t.spec

let invoke t agent cap =
  match Executor.check_capability ~subject:(Secure_agent.subject agent) ~resource_id:(Resource.id t.resource) cap with
  | Error e -> Error e
  | Ok () -> t.action t.resource

type any_capability = Any : 'r Resource.kind * ('p, 'r) Capability.t -> any_capability

let pack kind cap = Any (kind, cap)

type erased = Erased : ('p, 'r) t -> erased

(* The downcast: both type equalities must be proven, or the call fails. *)
let invoke_erased (Erased tool) agent (Any (kind, cap)) =
  match (Perm.equal (Capability.permission cap) tool.perm, Resource.same_kind kind (Resource.kind tool.resource)) with
  | Some Type.Equal, Some Type.Equal -> invoke tool agent cap
  | _ ->
      Error
        (Executor.Capability_mismatch
           (Printf.sprintf "tool '%s' requires Capability<%s, %s>" tool.spec.name (Perm.name tool.perm)
              (Resource.resource_type tool.resource)))

module Registry = struct
  type t = (string, erased) Hashtbl.t

  let create () : t = Hashtbl.create 8
  let register (r : t) tool = Hashtbl.replace r tool.spec.name (Erased tool)

  let list_specs (r : t) =
    Hashtbl.fold (fun _ (Erased tool) acc -> tool.spec :: acc) r []
    |> List.sort (fun (a : spec) (b : spec) -> String.compare a.name b.name)

  let spec (r : t) name = Option.map (fun (Erased tool) -> tool.spec) (Hashtbl.find_opt r name)

  let invoke (r : t) name agent cap =
    match Hashtbl.find_opt r name with
    | None -> Error (Executor.Unknown_tool name)
    | Some tool -> invoke_erased tool agent cap
end
