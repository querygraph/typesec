(* read does not imply write, and no edge can be added from outside. *)
let up : (Perm.read, Perm.write) Perm.implies = Perm.write_read
