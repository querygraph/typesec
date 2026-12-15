(* Control: the legitimate counterparts type-check, so a negative case that
   fails proves the type, not a typo. *)
let evil_free : Perm.read Perm.t = Perm.read
let weaken (cap : (Perm.write, Resource.generic) Capability.t) : (Perm.read, Resource.generic) Capability.t =
  Capability.weaken Perm.write_read Perm.read cap
let agent (a : Typestate.authenticated Typestate.agent) = Typestate.subject a
let reveal (v : (Secure_value.secret, string, Resource.generic) Secure_value.t)
    (cap : (Perm.read_secret, Resource.generic) Capability.t) =
  Secure_value.reveal Secure_value.read_secret_secret cap v
let release (v : (Secure_value.secret, string, Resource.generic) Secure_value.t)
    (d : (Perm.declassify, Resource.generic) Capability.t) (r : (Perm.read_secret, Resource.generic) Capability.t) =
  Secure_value.declassify_secret d r v
let lower (v : (Secure_value.sensitive, string, Resource.generic) Secure_value.t)
    (cap : (Perm.declassify, Resource.generic) Capability.t) =
  Secure_value.declassify Secure_value.sensitive_declassifiable cap v
let w : (Perm.read_sensitive, Secure_value.sensitive) Secure_value.reveals = Secure_value.read_sensitive_sensitive
let j : (Secure_value.secret, Secure_value.public, Secure_value.secret) Secure_value.join = Secure_value.Secret_public
