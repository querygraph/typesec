(* tests/ui/cannot_create_new_agentstate.rs: the state set is closed. *)
type super_authorized = [ `Super_authorized ]

let escalate (a : super_authorized Typestate.agent) = a
