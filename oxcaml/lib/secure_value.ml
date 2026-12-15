type public
type internal
type sensitive
type secret
type 'l label = int (* rank: 0 public .. 3 secret *)

let public = 0
let internal = 1
let sensitive = 2
let secret = 3
let label_name = function 0 -> "public" | 1 -> "internal" | 2 -> "sensitive" | _ -> "secret"

type ('l, 'a, 'r) t = { label : int; resource : string; value : 'a }

let wrap label ~resource value = { label; resource; value }
let label v = v.label
let map f v = { v with value = f v.value }

type ('p, 'l) reveals = unit

let read_public = ()
let read_internal_internal = ()
let read_sensitive_sensitive = ()
let read_secret_secret = ()
let read_secret_sensitive = ()
let read_secret_internal = ()
let read_secret_public = ()
let declassify_sensitive = ()

type error = Wrong_resource of { expected : string; actual : string }

let error_to_string (Wrong_resource { expected; actual }) =
  Printf.sprintf "capability covers resource '%s', but the value belongs to '%s'" actual expected

let covers cap v =
  if Capability.resource_id cap = v.resource then Ok ()
  else Error (Wrong_resource { expected = v.resource; actual = Capability.resource_id cap })

let reveal () cap v = Result.map (fun () -> v.value) (covers cap v)

type 'l declassifiable = unit

let public_declassifiable = ()
let internal_declassifiable = ()
let sensitive_declassifiable = ()
let declassify () cap v = Result.map (fun () -> { v with label = public }) (covers cap v)

let declassify_secret dcap rcap v =
  match covers dcap v with
  | Error e -> Error e
  | Ok () -> Result.map (fun () -> { v with label = public }) (covers rcap v)
