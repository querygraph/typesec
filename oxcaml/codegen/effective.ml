(* A role's effective permissions / resources: its own plus every inherited
   role's, as a sorted set (`collect_all_permissions` / `collect_all_resources`
   in codegen.rs: a BTreeSet filled by `walk_inheritance`). A cycle stops the
   walk where Rust's does, keeping what was collected so far. *)

module S = Set.Make (String)

let collect (field : Typesec.Rbac.role -> string list) (name : string) (p : Typesec.Rbac.policy) : string list =
  let acc = ref S.empty in
  ignore (Typesec.Rbac.walk_inheritance name p (fun r -> acc := List.fold_left (fun s x -> S.add x s) !acc (field r)));
  S.elements !acc

let permissions name p = collect (fun r -> r.permissions) name p
let resources name p = collect (fun r -> r.resources) name p
