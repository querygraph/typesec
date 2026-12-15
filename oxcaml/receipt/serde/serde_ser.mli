(** serde_json compact serialization of derived structs: fields in
    declaration order (unlike [Typesec.Json.Object], which is key-sorted),
    [skip_serializing_if = "Option::is_none"] fields left out. Values are
    already-encoded JSON text, so encoders compose. *)

val str : string -> string
(** A JSON string literal, escaped as serde_json does. *)

val u64 : Int64.t -> string
(** An unsigned integer held in an [Int64.t]. *)

val int : int -> string
val list : ('a -> string) -> 'a list -> string

val obj : (string * string option) list -> string
(** [obj [(name, Some json); (skipped, None)]]. *)

val string_map : (string * string) list -> string
(** A [BTreeMap<String, String>]: keys in byte order. *)
