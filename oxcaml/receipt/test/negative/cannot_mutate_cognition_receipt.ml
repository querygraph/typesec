(* crates/typesec-integrations/tests/ui/cannot_mutate_cognition_receipt.rs:
   a cognition receipt cannot be changed after it is issued. *)
let backdate (receipt : Cognition.t) (t : Time.t) = receipt.issued_at <- t
