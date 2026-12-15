(* A recall at a chosen clearance cannot be fabricated: the record type is
   private, so only the vault builds one. *)
let forged : Typesec.Secure_value.secret Typesec_memory.Recall.t =
  { hits = []; redacted = []; ceiling = Typesec_memory.Label.Secret }
