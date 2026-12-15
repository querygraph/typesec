(* declassify has no witness for secret: secrets need declassify_secret. *)
let lower (cap : (Perm.declassify, 'r) Capability.t) (v : (Secure_value.secret, int, 'r) Secure_value.t) =
  Secure_value.declassify Secure_value.sensitive_declassifiable cap v
