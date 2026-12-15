(* The legitimate counterparts type-check: metadata reads, typed recall
   through the vault, and the trusted serde surface. *)
let id (record : Typesec_memory.Record.stored) = Typesec_memory.Record.id record
let hits (r : Typesec.Secure_value.public Typesec_memory.Recall.t) = r.hits

let recall vault space cap =
  Typesec_memory.Vault.recall vault space cap Typesec_memory.Recall.all Typesec.Policy.empty_context Typesec_memory.Label.public

let trusted (record : Typesec_memory.Record.stored) = Typesec_memory.Record.stored_to_json record
