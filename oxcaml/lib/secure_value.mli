(** Labeled values ([typesec_core::SecureValue<L, T, R>]).

    ['l] is a privacy label (a phantom type). Revealing needs a capability
    whose permission is authorized for that label: a [('p, 'l) reveals]
    witness exists only for the pairs of the Rust [reveals!] table, so
    [Secret] content can be read only with [read_secret], and declassifying a
    secret needs both [declassify] and [read_secret]. The value has no
    equality and no printer that shows its content. *)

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

val read_authority : 'l label -> string
(** Name of the least permission that reveals the label ([read],
    [read_internal], [read_sensitive], [read_secret]). *)

type ('l, 'a, 'r) t

val wrap : 'l label -> resource:string -> 'a -> ('l, 'a, 'r) t

val protect : 'l label -> 'a -> 'r Resource.t -> ('l, 'a, 'r) t
(** [SecureValue::protect]: label [value] as data of [resource]. *)

val label : ('l, 'a, 'r) t -> 'l label
val resource_id : ('l, 'a, 'r) t -> string
val map : ('a -> 'b) -> ('l, 'a, 'r) t -> ('l, 'b, 'r) t

val to_string : ('l, 'a, 'r) t -> string
(** The Rust [Debug] form, with the value redacted:
    [SecureValue { label: "secret", resource_id: ResourceId("x"), value: "<redacted>" }]. *)

(** {1 Combining} *)

(** [Join]: the least upper bound of two labels, as a closed GADT. Each
    constructor states one true fact of the table, so building any of them is
    harmless; there is no constructor that lowers a label. *)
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

val joined : ('l, 'm, 'j) join -> 'j label

type zip_error = Resource_id_mismatch of { left_resource : string; right_resource : string }

val zip_error_to_string : zip_error -> string

val zip : ('l, 'm, 'j) join -> ('l, 'a, 'r) t -> ('m, 'b, 'r) t -> (('j, 'a * 'b, 'r) t, zip_error) result
(** Combine two values of the same resource id under the joined label. *)

(** {1 Revealing} *)

type ('p, 'l) reveals
(** [P: Reveals<L>]: one witness per pair of the Rust table. *)

val read_public : (Perm.read, public) reveals
val write_public : (Perm.write, public) reveals
val delete_public : (Perm.delete, public) reveals
val delegate_public : (Perm.delegate, public) reveals
val read_internal_public : (Perm.read_internal, public) reveals
val read_sensitive_public : (Perm.read_sensitive, public) reveals
val read_secret_public : (Perm.read_secret, public) reveals
val write_sensitive_public : (Perm.write_sensitive, public) reveals
val declassify_public : (Perm.declassify, public) reveals
val ai_train_public : (Perm.ai_train, public) reveals
val ai_exfiltrate_public : (Perm.ai_exfiltrate, public) reveals
val read_internal_internal : (Perm.read_internal, internal) reveals
val read_sensitive_internal : (Perm.read_sensitive, internal) reveals
val read_secret_internal : (Perm.read_secret, internal) reveals
val write_sensitive_internal : (Perm.write_sensitive, internal) reveals
val declassify_internal : (Perm.declassify, internal) reveals
val read_sensitive_sensitive : (Perm.read_sensitive, sensitive) reveals
val read_secret_sensitive : (Perm.read_secret, sensitive) reveals
val write_sensitive_sensitive : (Perm.write_sensitive, sensitive) reveals
val declassify_sensitive : (Perm.declassify, sensitive) reveals
val read_secret_secret : (Perm.read_secret, secret) reveals

val reveals_table : (string * string) list
(** [(label, permission)] for every witness above, built from the witnesses
    themselves (for the table-versus-lattice test). *)

type error =
  | Wrong_resource of { expected : string; actual : string }
      (** [ResourceMismatch]: [expected] is the value's resource id,
          [actual] the capability's. *)
  | Capability_unusable of Capability.use_error  (** expired or revoked *)

val error_to_string : error -> string
(** The Rust [SecureAccessError] display text. *)

val reveal : ('p, 'l) reveals -> ('p, 'r) Capability.t -> ('l, 'a, 'r) t -> ('a, error) result
(** The capability must be active and cover the value's resource. *)

val reveal_internal : (Perm.read_internal, 'r) Capability.t -> (internal, 'a, 'r) t -> ('a, error) result
val into_public : (public, 'a, 'r) t -> 'a

(** {1 Declassifying} *)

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
(** Both capabilities must be active and cover the value's resource. *)
