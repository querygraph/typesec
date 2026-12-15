(* tests/ui/secret_needs_two_capabilities_to_declassify.rs: [declassify] has
   no witness for [secret]. *)
let release (v : (Secure_value.secret, string, Resource.generic) Secure_value.t)
    (cap : (Perm.declassify, Resource.generic) Capability.t) =
  Secure_value.declassify Secure_value.sensitive_declassifiable cap v
