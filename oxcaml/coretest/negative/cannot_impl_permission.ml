(* tests/ui/cannot_impl_permission.rs: a new permission type has no witness;
   no existing witness can be retyped as one. *)
type evil

let evil : evil Perm.t = Perm.read
