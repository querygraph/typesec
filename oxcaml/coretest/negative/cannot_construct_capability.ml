(* tests/ui/cannot_construct_capability.rs: the record is abstract. *)
let forged : (Perm.read, Resource.generic) Capability.t =
  { id = 0; perm = Perm.read; subject = "agent:forged"; resource = "reports/q1"; issued_at = 0.; expires_at = infinity;
    revocation = None; revocation_list = None }
