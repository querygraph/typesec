(* The conversation record is abstract: no consented value by construction. *)
let forged : Conversation.consented Conversation.t =
  { peer = "agent:worker"; purpose = None; scopes = [ "wipe_disk" ]; consent = None; state = "Consented" }
