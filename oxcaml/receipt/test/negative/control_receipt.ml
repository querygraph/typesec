(* Control: reading a receipt through its accessors type-checks. *)
let issued (receipt : Cognition.t) : Time.t = Cognition.issued_at receipt
let schema (receipt : Cognition.t) : int = Cognition.schema receipt
