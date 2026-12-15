(* Labeled values (`typesec_core::secure_value`). The abstract types in the
   .mli carry the guarantees; here a label is its rank and a [reveals]
   witness is its (label, permission) pair. *)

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

let read_authority = function
  | 0 -> Perm.name Perm.read
  | 1 -> Perm.name Perm.read_internal
  | 2 -> Perm.name Perm.read_sensitive
  | _ -> Perm.name Perm.read_secret

type ('l, 'a, 'r) t = { label : int; resource : string; value : 'a }

let wrap label ~resource value = { label; resource; value }
let protect label value r = { label; resource = Resource.id r; value }
let label v = v.label
let resource_id v = v.resource
let map f v = { v with value = f v.value }

let to_string v =
  Printf.sprintf "SecureValue { label: %S, resource_id: ResourceId(%S), value: \"<redacted>\" }" (label_name v.label)
    v.resource

type (_, _, _) join =
  | Public_public : (public, public, public) join
  | Public_internal : (public, internal, internal) join
  | Public_sensitive : (public, sensitive, sensitive) join
  | Public_secret : (public, secret, secret) join
  | Internal_public : (internal, public, internal) join
  | Internal_internal : (internal, internal, internal) join
  | Internal_sensitive : (internal, sensitive, sensitive) join
  | Internal_secret : (internal, secret, secret) join
  | Sensitive_public : (sensitive, public, sensitive) join
  | Sensitive_internal : (sensitive, internal, sensitive) join
  | Sensitive_sensitive : (sensitive, sensitive, sensitive) join
  | Sensitive_secret : (sensitive, secret, secret) join
  | Secret_public : (secret, public, secret) join
  | Secret_internal : (secret, internal, secret) join
  | Secret_sensitive : (secret, sensitive, secret) join
  | Secret_secret : (secret, secret, secret) join

let joined : type l m j. (l, m, j) join -> j label = function
  | Public_public -> public
  | Public_internal | Internal_public | Internal_internal -> internal
  | Public_sensitive | Internal_sensitive | Sensitive_public | Sensitive_internal | Sensitive_sensitive -> sensitive
  | Public_secret | Internal_secret | Sensitive_secret | Secret_public | Secret_internal | Secret_sensitive
  | Secret_secret ->
      secret

type zip_error = Resource_id_mismatch of { left_resource : string; right_resource : string }

let zip_error_to_string (Resource_id_mismatch { left_resource; right_resource }) =
  Printf.sprintf "cannot combine protected values from resources '%s' and '%s'" left_resource right_resource

let zip w a b =
  if a.resource <> b.resource then
    Error (Resource_id_mismatch { left_resource = a.resource; right_resource = b.resource })
  else Ok { label = joined w; resource = a.resource; value = (a.value, b.value) }

(* ---- the [reveals!] table ---------------------------------------------- *)

type ('p, 'l) reveals = string * string (* label, permission *)

let rv (type p) (p : p Perm.t) l : (p, _) reveals = (label_name l, Perm.name p)
let read_public : (Perm.read, public) reveals = rv Perm.read public
let write_public : (Perm.write, public) reveals = rv Perm.write public
let delete_public : (Perm.delete, public) reveals = rv Perm.delete public
let delegate_public : (Perm.delegate, public) reveals = rv Perm.delegate public
let read_internal_public : (Perm.read_internal, public) reveals = rv Perm.read_internal public
let read_sensitive_public : (Perm.read_sensitive, public) reveals = rv Perm.read_sensitive public
let read_secret_public : (Perm.read_secret, public) reveals = rv Perm.read_secret public
let write_sensitive_public : (Perm.write_sensitive, public) reveals = rv Perm.write_sensitive public
let declassify_public : (Perm.declassify, public) reveals = rv Perm.declassify public
let ai_train_public : (Perm.ai_train, public) reveals = rv Perm.ai_train public
let ai_exfiltrate_public : (Perm.ai_exfiltrate, public) reveals = rv Perm.ai_exfiltrate public
let read_internal_internal : (Perm.read_internal, internal) reveals = rv Perm.read_internal internal
let read_sensitive_internal : (Perm.read_sensitive, internal) reveals = rv Perm.read_sensitive internal
let read_secret_internal : (Perm.read_secret, internal) reveals = rv Perm.read_secret internal
let write_sensitive_internal : (Perm.write_sensitive, internal) reveals = rv Perm.write_sensitive internal
let declassify_internal : (Perm.declassify, internal) reveals = rv Perm.declassify internal
let read_sensitive_sensitive : (Perm.read_sensitive, sensitive) reveals = rv Perm.read_sensitive sensitive
let read_secret_sensitive : (Perm.read_secret, sensitive) reveals = rv Perm.read_secret sensitive
let write_sensitive_sensitive : (Perm.write_sensitive, sensitive) reveals = rv Perm.write_sensitive sensitive
let declassify_sensitive : (Perm.declassify, sensitive) reveals = rv Perm.declassify sensitive
let read_secret_secret : (Perm.read_secret, secret) reveals = rv Perm.read_secret secret

let reveals_table =
  [
    read_public; write_public; delete_public; delegate_public; read_internal_public; read_sensitive_public;
    read_secret_public; write_sensitive_public; declassify_public; ai_train_public; ai_exfiltrate_public;
    read_internal_internal; read_sensitive_internal; read_secret_internal; write_sensitive_internal;
    declassify_internal; read_sensitive_sensitive; read_secret_sensitive; write_sensitive_sensitive;
    declassify_sensitive; read_secret_secret;
  ]

(* ---- revealing and declassifying -------------------------------------- *)

type error = Wrong_resource of { expected : string; actual : string } | Capability_unusable of Capability.use_error

let error_to_string = function
  | Wrong_resource { expected; actual } ->
      Printf.sprintf "capability for resource '%s' does not cover protected value from '%s'" actual expected
  | Capability_unusable e -> Capability.use_error_to_string e

let ( let* ) = Result.bind
let active cap = Result.map_error (fun e -> Capability_unusable e) (Capability.ensure_active cap)

let covers cap v =
  if Capability.resource_id cap = v.resource then Ok ()
  else Error (Wrong_resource { expected = v.resource; actual = Capability.resource_id cap })

let reveal (_ : ('p, 'l) reveals) cap v =
  let* () = active cap in
  let* () = covers cap v in
  Ok v.value

let reveal_internal cap v = reveal read_internal_internal cap v
let into_public v = v.value

type 'l declassifiable = unit

let public_declassifiable = ()
let internal_declassifiable = ()
let sensitive_declassifiable = ()

let declassify () cap v =
  let* () = active cap in
  let* () = covers cap v in
  Ok { v with label = public }

let declassify_secret dcap rcap v =
  let* () = active dcap in
  let* () = active rcap in
  let* () = covers dcap v in
  let* () = covers rcap v in
  Ok { v with label = public }
