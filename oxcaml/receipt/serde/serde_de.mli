(** Typed JSON decoding with serde_json's observable behaviour
    ([serde_json::from_slice] into [#[derive(Deserialize)]] structs).

    The decoders read straight from the source text, as serde_json does, so
    errors carry serde_json's wording and its "at line L column C" position:
    "missing field `x`", "unknown field `x`, expected one of ...",
    "duplicate field `x`", "invalid type: integer `5`, expected a string",
    "unknown variant `x`, expected `a` or `b`", and the syntax errors of
    [Typesec.Json].

    Deliberate difference (fail closed): serde also accepts a struct written
    as a JSON array of its fields in declaration order; these decoders reject
    that form with "invalid type: sequence, expected struct <Name>". *)

type reader = Typesec.Json.reader

exception Deferred of string
(** An error raised without a position (serde's [Error::custom] from a
    visitor). The enclosing struct or sequence decoder attaches the position
    the way serde_json's [fix_position] does; at top level it stays bare. *)

val from_string : string -> (reader -> 'a) -> ('a, string) result
(** Decode one value, then allow only trailing whitespace. *)

val fail : reader -> string -> 'a
(** A positioned error at the current offset. *)

val invalid_type : reader -> string -> 'a
(** serde_json [peek_invalid_type]: consume the offending token and report
    "invalid type: <unexpected>, expected <expected>". *)

val string : reader -> string

val string_as : string -> reader -> string
(** A string whose visitor names a different expectation (e.g. chrono's
    "an RFC 3339 formatted date and time string"). *)
val u64 : reader -> Int64.t
(** An unsigned 64-bit integer, held in an [Int64.t] read as unsigned. *)

val u32 : reader -> int
val usize : reader -> int
(** A [u64]-range integer; values above [max_int] saturate at [max_int]
    (no OCaml string or payload can be that long). *)

val option : (reader -> 'a) -> reader -> 'a option
val seq : (reader -> 'a) -> reader -> 'a list
val string_map : reader -> (string * string) list
(** A [BTreeMap<String, String>]: sorted by key, a repeated key keeps the
    last value. *)

val unit_enum : name:string -> variants:string list -> reader -> string
(** A unit-variant enum: returns the variant's wire name. *)

val struct_ :
  name:string ->
  fields:string list ->
  ?defaults:string list ->
  deny_unknown:bool ->
  (reader -> string -> unit) ->
  (unit -> 'a) ->
  reader ->
  'a
(** Decode an object. The first callback decodes the value of each known
    field (each at most once: a repeat is "duplicate field"); unknown fields
    are an error with [deny_unknown], otherwise skipped. The second builds
    the result once the object has ended; use {!required} there for absent
    required fields, so the error gets serde's position.

    As with serde_derive, a JSON array is also accepted: its elements fill
    [fields] in order, and a missing element is
    ["invalid length i, expected struct Name with n elements"] unless the
    field is listed in [defaults] (the fields carrying [#[serde(default)]]).
    [fields] must therefore be in Rust declaration order. *)

val required : string -> 'a option -> 'a
(** Raise "missing field `<name>`" ({!Deferred}) for [None]. *)

val one_of : string list -> string
(** serde's [OneOf] rendering: "`a`", "`a` or `b`", "one of `a`, `b`, `c`". *)

val rust_float : float -> string
(** Rust's [Display] for [f64] with serde's [WithDecimalPoint]. *)

val debug_string : string -> string
(** Rust [{:?}] of a [str]. *)
