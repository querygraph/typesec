type read
type write
type delete
type execute
type delegate
type read_internal
type read_sensitive
type read_secret
type write_sensitive
type declassify
type ai_infer
type ai_train
type ai_exfiltrate

type 'p t = string

let name p = p
let read = "read"
let write = "write"
let delete = "delete"
let execute = "execute"
let delegate = "delegate"
let read_internal = "read_internal"
let read_sensitive = "read_sensitive"
let read_secret = "read_secret"
let write_sensitive = "write_sensitive"
let declassify = "declassify"
let ai_infer = "ai:infer"
let ai_train = "ai:train"
let ai_exfiltrate = "ai:exfiltrate"

type ('hi, 'lo) implies = unit

let refl = ()
let write_read = ()
let delete_read = ()
let delegate_read = ()
let read_internal_read = ()
let read_sensitive_read_internal = ()
let read_sensitive_read = ()
let read_secret_read_sensitive = ()
let read_secret_read_internal = ()
let read_secret_read = ()
let write_sensitive_write = ()
let write_sensitive_read_sensitive = ()
let write_sensitive_read_internal = ()
let write_sensitive_read = ()
let declassify_read_sensitive = ()
let declassify_read_internal = ()
let declassify_read = ()
let ai_train_ai_infer = ()
let ai_train_read = ()
let ai_exfiltrate_ai_infer = ()
let ai_exfiltrate_read = ()

(* Same order as the Rust `lattice!` invocation. *)
let edges =
  [
    (write, read); (delete, read); (delegate, read); (read_internal, read);
    (read_sensitive, read_internal); (read_sensitive, read);
    (read_secret, read_sensitive); (read_secret, read_internal); (read_secret, read);
    (write_sensitive, write); (write_sensitive, read_sensitive);
    (write_sensitive, read_internal); (write_sensitive, read);
    (declassify, read_sensitive); (declassify, read_internal); (declassify, read);
    (ai_train, ai_infer); (ai_train, read); (ai_exfiltrate, ai_infer); (ai_exfiltrate, read);
  ]

let implies_by_name hi lo = hi = lo || List.mem (hi, lo) edges
