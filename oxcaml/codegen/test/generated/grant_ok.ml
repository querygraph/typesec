(* Control for no_grant.ml: a permission the role does grant. *)
let _ : Typesec.Perm.read_sensitive Typesec.Perm.t = Rbac_example_roles.Analyst.Grants.read_sensitive
