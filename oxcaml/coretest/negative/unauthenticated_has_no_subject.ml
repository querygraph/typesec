(* Agent<Unauthenticated> has no subject (and no engine accessor). *)
let who engine = Typestate.subject (Typestate.create engine)
