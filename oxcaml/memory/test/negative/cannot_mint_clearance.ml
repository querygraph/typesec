(* The Clearance trait is sealed: no clearance can be invented for an
   arbitrary type. *)
let fake : int Typesec_memory.Label.clearance = Typesec_memory.Label.public
