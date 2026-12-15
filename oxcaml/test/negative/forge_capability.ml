(* A capability can only come from Capability.mint: its record is abstract. *)
let forged : (Perm.read, unit) Capability.t =
  { perm = "read"; subject = "s"; resource = "r"; issued_at = 0.; expires_at = infinity }
