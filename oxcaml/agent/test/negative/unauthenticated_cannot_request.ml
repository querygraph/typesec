(* SecureAgent<Unauthenticated> has no request_capability. *)
let request engine r = Secure_agent.request_capability (Secure_agent.create engine) Perm.read r
