(* Join never lowers: no constructor types secret + public as public. *)
let w : (Secure_value.secret, Secure_value.public, Secure_value.public) Secure_value.join = Secure_value.Secret_public
