(* Conversation<AwaitingConsent> becomes Consented only through grant_via. *)
let consent () = Conversation.consent (Conversation.request_consent [ "summarize" ] (Conversation.propose "agent:worker"))
