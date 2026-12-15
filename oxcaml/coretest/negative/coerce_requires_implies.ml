(* tests/ui/coerce_requires_implies.rs: read does not imply write. *)
let escalate (cap : (Perm.read, Resource.generic) Capability.t) : (Perm.write, Resource.generic) Capability.t =
  Capability.weaken Perm.write_read Perm.write cap
