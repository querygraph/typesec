(* execute needs the capability's resource type to match the resource's. *)
type report

let run agent (cap : (Perm.read, Resource.generic) Capability.t) (r : report Resource.t) =
  Secure_agent.execute agent cap r (fun _ -> Ok ())
