(* crates/typesec-integrations/tests/ui/cannot_construct_cognition_receipt.rs:
   a cognition receipt has no public fields, so it cannot be built (or
   copied with one field changed) outside the library. *)
let forge (receipt : Cognition.t) : Cognition.t = { receipt with schema_version = 3 }
