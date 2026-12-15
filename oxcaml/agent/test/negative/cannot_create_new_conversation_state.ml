(* The conversation state set is closed (sealed ConversationState). *)
type hijacked = [ `Hijacked ]

let skip (c : hijacked Conversation.t) = c
