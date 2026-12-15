(* A [reveals] witness cannot be retyped to open a higher label. *)
let w : (Perm.read_sensitive, Secure_value.secret) Secure_value.reveals = Secure_value.read_sensitive_sensitive
