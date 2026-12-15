(* Control: the legitimate counterpart type-checks, so a negative case that
   fails proves the type, not a typo. *)
let reveal (cap : (Perm.read_secret, 'r) Capability.t) (v : (Secure_value.secret, int, 'r) Secure_value.t) =
  Secure_value.reveal Secure_value.read_secret_secret cap v
let weaken (cap : (Perm.read_secret, 'r) Capability.t) = Capability.weaken Perm.read_secret_read Perm.read cap
