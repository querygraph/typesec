(* A ProtectedTool<CanExecute, R> cannot be invoked with a read capability. *)
let invoke (tool : (Perm.execute, Resource.generic) Tool.t) agent (cap : (Perm.read, Resource.generic) Capability.t) =
  Tool.invoke tool agent cap
