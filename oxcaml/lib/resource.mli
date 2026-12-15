(** Resources ([typesec_core::resource]).

    In Rust a resource is a type [R: Resource]; the [R] in [Capability<P, R>]
    keeps a capability for one resource type from being used on another. Here
    ['r] plays that role: a ['r kind] is the runtime descriptor of resource
    type ['r] (its [resource_type()] name plus a type identity used to
    downcast type-erased capabilities), and a ['r t] is one resource instance
    with its runtime id. *)

type 'r kind

val new_kind : string -> 'r kind
(** A fresh resource type named [name] (the Rust [resource_type()]). Declare
    one per type: [type report  let report : report Resource.kind =
    Resource.new_kind "Report"]. Two kinds made for the same type are not
    interchangeable: a downcast across them fails closed. *)

val kind_name : 'r kind -> string
val same_kind : 'a kind -> 'b kind -> ('a, 'b) Type.eq option

type 'r t

val make : 'r kind -> string -> 'r t
(** A resource instance of type ['r] with runtime id [id]. *)

val id : 'r t -> string
val kind : 'r t -> 'r kind
val resource_type : 'r t -> string

type generic
(** [GenericResource]: a string-keyed resource for tests and simulators. *)

val generic_kind : generic kind
(** Named ["GenericResource"]. *)

val generic : id:string -> kind:string -> generic t
(** [GenericResource::new(id, kind)]; [kind] is a free-form tag ("report"). *)

val to_string : 'r t -> string
(** [Display]: ["kind:id"] for a generic resource, the id otherwise. *)
