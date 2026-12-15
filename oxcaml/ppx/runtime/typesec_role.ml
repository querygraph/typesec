module type S = sig
  val name : string
  val permission_names : string list
  val resource_patterns : string list
end

type t = (module S)

let name (module R : S) = R.name
let permission_names (module R : S) = R.permission_names
let resource_patterns (module R : S) = R.resource_patterns

let to_rbac_role (module R : S) : Typesec.Rbac.role =
  { name = R.name; permissions = R.permission_names; resources = R.resource_patterns; inherits = [] }
