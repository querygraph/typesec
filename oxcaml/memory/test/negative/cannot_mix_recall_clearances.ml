(* tests/ui/cannot_mix_recall_clearances.rs: a Sensitive-clearance recall
   cannot be passed where a Public-clearance one is expected. *)
let only_public (_ : Typesec.Secure_value.public Typesec_memory.Recall.t) = ()
let misuse (sensitive : Typesec.Secure_value.sensitive Typesec_memory.Recall.t) = only_public sensitive
