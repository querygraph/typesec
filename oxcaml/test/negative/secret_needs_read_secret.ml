(* read_sensitive is not enough to reveal a secret value. *)
let reveal (cap : (Perm.read_sensitive, 'r) Capability.t) (v : (Secure_value.secret, int, 'r) Secure_value.t) =
  Secure_value.reveal Secure_value.read_sensitive_sensitive cap v
