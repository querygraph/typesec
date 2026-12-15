(* serde's [Unexpected] and the error constructors of [de::Error] as
   serde_json implements them: its [JsonUnexpected] prints a unit as
   "null" and a float the way serde_json writes floats, and [str]'s [Debug]
   escaping renders [Unexpected::Str]. The
   [\u{..}] escapes come from [Rust_debug_escape], a table generated from
   the pinned Rust toolchain. *)

type unexpected =
  | Bool of bool
  | Unsigned of int64
  | Signed of int64
  | Float of float
  | Str of string
  | Unit
  | Option
  | Seq
  | Map

(* Rust [Debug for str]. *)
let rust_debug_str (s : string) : string =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  let n = String.length s in
  let rec go i =
    if i < n then begin
      let d = String.get_utf_8_uchar s i in
      let cp = Uchar.to_int (Uchar.utf_decode_uchar d) in
      (match cp with
       | 0x09 -> Buffer.add_string b "\\t"
       | 0x0a -> Buffer.add_string b "\\n"
       | 0x0d -> Buffer.add_string b "\\r"
       | 0x00 -> Buffer.add_string b "\\0"
       | 0x22 -> Buffer.add_string b "\\\""
       | 0x5c -> Buffer.add_string b "\\\\"
       | cp when Rust_debug_escape.escaped cp -> Buffer.add_string b (Printf.sprintf "\\u{%x}" cp)
       | _ -> Buffer.add_substring b s i (Uchar.utf_decode_length d));
      go (i + max 1 (Uchar.utf_decode_length d))
    end
  in
  go 0;
  Buffer.add_char b '"';
  Buffer.contents b

let unexpected_to_string = function
  | Bool v -> Printf.sprintf "boolean `%b`" v
  | Unsigned v -> Printf.sprintf "integer `%Lu`" v
  | Signed v -> Printf.sprintf "integer `%Ld`" v
  | Float f -> Printf.sprintf "floating point `%s`" (Typesec.Json.format_float f)
  | Str s -> "string " ^ rust_debug_str s
  | Unit -> "null"
  | Option -> "Option value"
  | Seq -> "sequence"
  | Map -> "map"

(* [de::Error] constructors: position-less errors, fixed later. *)
let custom msg = raise (Serde_read.custom msg)
let invalid_type u exp = custom (Printf.sprintf "invalid type: %s, expected %s" (unexpected_to_string u) exp)
let invalid_value u exp = custom (Printf.sprintf "invalid value: %s, expected %s" (unexpected_to_string u) exp)
let invalid_length n exp = custom (Printf.sprintf "invalid length %d, expected %s" n exp)
let missing_field f = custom (Printf.sprintf "missing field `%s`" f)
let duplicate_field f = custom (Printf.sprintf "duplicate field `%s`" f)

let one_of = function
  | [ a ] -> Printf.sprintf "`%s`" a
  | [ a; b ] -> Printf.sprintf "`%s` or `%s`" a b
  | names -> "one of " ^ String.concat ", " (List.map (Printf.sprintf "`%s`") names)

let unknown_variant v variants = custom (Printf.sprintf "unknown variant `%s`, expected %s" v (one_of variants))

(* serde_derive's [visit_seq] expectation for a struct of [n] fields. *)
let struct_with name n = Printf.sprintf "struct %s with %d element%s" name n (if n = 1 then "" else "s")
