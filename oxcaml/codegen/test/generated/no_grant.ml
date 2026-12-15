(* Must NOT type-check: the analyst role does not grant write. *)
let _ = Rbac_example_roles.Analyst.Grants.write
