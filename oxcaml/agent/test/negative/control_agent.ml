(* Control: the legitimate counterparts type-check. *)
let request (agent : Typestate.authenticated Secure_agent.t) r = Secure_agent.request_capability agent Perm.read r
let run agent (cap : (Perm.read, Resource.generic) Capability.t) (r : Resource.generic Resource.t) =
  Secure_agent.execute agent cap r (fun _ -> Ok ())
let invoke (tool : (Perm.execute, Resource.generic) Tool.t) agent (cap : (Perm.execute, Resource.generic) Capability.t) =
  Tool.invoke tool agent cap
let consent (c : Conversation.consented Conversation.t) = Conversation.consent c
let grant engine = Conversation.grant_via (Conversation.request_consent [ "s" ] (Conversation.propose "p")) engine ~subject:"x"
