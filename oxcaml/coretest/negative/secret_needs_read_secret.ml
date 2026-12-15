(* tests/ui/secret_needs_read_secret.rs. *)
let leak (v : (Secure_value.secret, string, Resource.generic) Secure_value.t)
    (cap : (Perm.read_sensitive, Resource.generic) Capability.t) =
  Secure_value.reveal Secure_value.read_sensitive_sensitive cap v
