type ('p, 'r) t = { perm : string; subject : string; resource : string; issued_at : float; expires_at : float }

type error = Denied of string | Unhandled_delegation

let error_to_string = function
  | Denied reason -> "access denied: " ^ reason
  | Unhandled_delegation -> "policy delegation without an upstream engine"

let default_ttl = 300.0

let mint perm (engine : Policy.engine) ?(context = Policy.empty_context) ?(ttl = default_ttl) ~subject ~resource () =
  let action = Perm.name perm in
  let result = Policy.check engine ~subject ~action ~resource context in
  let now = Unix.gettimeofday () in
  Audit.record { subject; action; resource; result; timestamp = now };
  match result with
  | Policy.Allow -> Ok { perm = action; subject; resource; issued_at = now; expires_at = now +. ttl }
  | Policy.Deny reason -> Error (Denied reason)
  | Policy.Delegate _ -> Error Unhandled_delegation

let subject c = c.subject
let resource_id c = c.resource
let permission_name c = c.perm
let expires_at c = c.expires_at

type use_error = Expired

let use_error_to_string Expired = "capability expired"

let ensure_active c = if Unix.gettimeofday () < c.expires_at then Ok () else Error Expired

let weaken (_ : ('hi, 'lo) Perm.implies) lo c = { c with perm = Perm.name lo }
