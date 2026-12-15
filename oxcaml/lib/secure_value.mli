(** Labeled values ([typesec_core::SecureValue<L, T, R>]).

    ['l] is a privacy label (a phantom type). Revealing needs a capability
    whose permission is authorized for that label: a [('p, 'l) reveals]
    witness exists only for the pairs of the Rust [reveals!] table, so
    [Secret] content can be read only with [read_secret], and declassifying a
    secret needs both [declassify] and [read_secret]. *)

type public
type internal
type sensitive
type secret

type 'l label

val public : public label
val internal : internal label
val sensitive : sensitive label
val secret : secret label
val label_name : 'l label -> string

type ('l, 'a, 'r) t

val wrap : 'l label -> resource:string -> 'a -> ('l, 'a, 'r) t
val label : ('l, 'a, 'r) t -> 'l label
val map : ('a -> 'b) -> ('l, 'a, 'r) t -> ('l, 'b, 'r) t

type ('p, 'l) reveals

val read_public : (Perm.read, public) reveals
val read_internal_internal : (Perm.read_internal, internal) reveals
val read_sensitive_sensitive : (Perm.read_sensitive, sensitive) reveals
val read_secret_secret : (Perm.read_secret, secret) reveals
val read_secret_sensitive : (Perm.read_secret, sensitive) reveals
val read_secret_internal : (Perm.read_secret, internal) reveals
val read_secret_public : (Perm.read_secret, public) reveals
val declassify_sensitive : (Perm.declassify, sensitive) reveals

type error = Wrong_resource of { expected : string; actual : string }

val error_to_string : error -> string

val reveal : ('p, 'l) reveals -> ('p, 'r) Capability.t -> ('l, 'a, 'r) t -> ('a, error) result
(** The capability must cover the value's resource. *)

type 'l declassifiable
(** The [Declassify] trait: implemented for [public], [internal] and
    [sensitive] only, so [declassify] cannot accept a secret. *)

val public_declassifiable : public declassifiable
val internal_declassifiable : internal declassifiable
val sensitive_declassifiable : sensitive declassifiable

val declassify :
  'l declassifiable -> (Perm.declassify, 'r) Capability.t -> ('l, 'a, 'r) t -> ((public, 'a, 'r) t, error) result

val declassify_secret :
  (Perm.declassify, 'r) Capability.t ->
  (Perm.read_secret, 'r) Capability.t ->
  (secret, 'a, 'r) t ->
  ((public, 'a, 'r) t, error) result
