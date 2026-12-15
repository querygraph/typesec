(* Conversation<Proposed> has no consent(). *)
let consent () = Conversation.consent (Conversation.propose "agent:worker")
