(** Sealed permissions and the implication lattice ([typesec_core::permissions]
    and [lattice]). Each permission is a phantom type; its only value is the
    witness below, so code outside this module cannot invent a permission, and
    an implication ['a implies 'b] exists only for the edges of the table. *)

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

type 'p t
(** The witness of permission ['p]. *)

val name : 'p t -> string

val equal : 'a t -> 'b t -> ('a, 'b) Type.eq option
(** Runtime type equality of two witnesses. Sound because each permission type
    has exactly one witness; used to downcast type-erased capabilities (the
    Rust [Any::downcast_ref] in [ToolRegistry]). *)

type packed = Pack : 'p t -> packed

val all : packed list
(** Every permission, in the Rust declaration order. *)

val names : string list
val of_name : string -> packed option

val read : read t
val write : write t
val delete : delete t
val execute : execute t
val delegate : delegate t
val read_internal : read_internal t
val read_sensitive : read_sensitive t
val read_secret : read_secret t
val write_sensitive : write_sensitive t
val declassify : declassify t
val ai_infer : ai_infer t
val ai_train : ai_train t
val ai_exfiltrate : ai_exfiltrate t

type ('hi, 'lo) implies
(** Proof that holding ['hi] grants ['lo] (the [Implies] trait). *)

val refl : ('p, 'p) implies
val write_read : (write, read) implies
val delete_read : (delete, read) implies
val delegate_read : (delegate, read) implies
val read_internal_read : (read_internal, read) implies
val read_sensitive_read_internal : (read_sensitive, read_internal) implies
val read_sensitive_read : (read_sensitive, read) implies
val read_secret_read_sensitive : (read_secret, read_sensitive) implies
val read_secret_read_internal : (read_secret, read_internal) implies
val read_secret_read : (read_secret, read) implies
val write_sensitive_write : (write_sensitive, write) implies
val write_sensitive_read_sensitive : (write_sensitive, read_sensitive) implies
val write_sensitive_read_internal : (write_sensitive, read_internal) implies
val write_sensitive_read : (write_sensitive, read) implies
val declassify_read_sensitive : (declassify, read_sensitive) implies
val declassify_read_internal : (declassify, read_internal) implies
val declassify_read : (declassify, read) implies
val ai_train_ai_infer : (ai_train, ai_infer) implies
val ai_train_read : (ai_train, read) implies
val ai_exfiltrate_ai_infer : (ai_exfiltrate, ai_infer) implies
val ai_exfiltrate_read : (ai_exfiltrate, read) implies

val edges : (string * string) list
(** The table as (higher, lower) names, for the runtime lattice and the Lean
    conformance goldens. *)

val implies_by_name : string -> string -> bool
(** Runtime check: reflexive, or an edge of the table (the table is already
    transitively closed, as the Rust [lattice!] invocation is). *)
