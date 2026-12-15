(* Decoding helpers with serde's derive semantics: struct fields are looked
   up by name, a missing [Option] field is [None], a missing non-optional
   field is an error, `deny_unknown_fields` rejects extra keys, and integers
   must fit the target width. Encoders build [Json.Object] directly so struct
   fields keep declaration order (serde's struct serialization), unlike
   [Json.obj], which sorts keys like a [serde_json::Map].

   Deviation: [Json.parse] keeps the last of duplicate object keys, where a
   serde derive rejects a duplicate field. The decoded value is the one every
   digest and check sees, so this cannot split what is checked from what is
   applied. *)

open Typesec

exception Decode of string

let fail fmt = Printf.ksprintf (fun s -> raise (Decode s)) fmt

type fields = (string * Json.t) list

let fields ?(deny_unknown = false) ~(known : string list) (what : string) (v : Json.t) : fields =
  match v with
  | Json.Object fs ->
      if deny_unknown then
        List.iter (fun (k, _) -> if not (List.mem k known) then fail "unknown field `%s` in %s" k what) fs;
      fs
  | _ -> fail "invalid type: expected struct %s" what

let find (fs : fields) k = List.assoc_opt k fs
let req fs k f = match find fs k with Some v -> f v | None -> fail "missing field `%s`" k
let opt fs k f = match find fs k with None | Some Json.Null -> None | Some v -> Some (f v)
let with_default fs k d f = match find fs k with None -> d | Some v -> f v

let string = function Json.String s -> s | _ -> fail "invalid type: expected a string"
let bool = function Json.Bool b -> b | _ -> fail "invalid type: expected a boolean"
let list f = function Json.Array xs -> List.map f xs | _ -> fail "invalid type: expected a sequence"

let uint ~bits = function
  | Json.Number (Json.Int s) when s.[0] <> '-' ->
      (match int_of_string_opt s with
       | Some n when bits >= 63 || n < 1 lsl bits -> n
       | _ -> fail "invalid value: integer `%s` out of range" s)
  | _ -> fail "invalid type: expected an unsigned integer"

let u32 = uint ~bits:32
let u8 = uint ~bits:8

let time v = match Time.parse (string v) with Some t -> t | None -> fail "input contains invalid characters"

(* A unit-variant enum serialized as a string. *)
let variant (table : (string * 'a) list) v =
  let s = string v in
  match List.assoc_opt s table with Some x -> x | None -> fail "unknown variant `%s`" s

(* An externally tagged enum value: a one-key object `{ "Variant": body }`. *)
let tagged v =
  match v with
  | Json.Object [ (tag, body) ] -> (tag, body)
  | _ -> fail "invalid type: expected an externally tagged enum"

let run (f : Json.t -> 'a) (v : Json.t) : ('a, string) result = try Ok (f v) with Decode e -> Error e

let of_string (f : Json.t -> 'a) (s : string) : ('a, string) result =
  match Json.parse s with Ok v -> run f v | Error e -> Error e

(* ---- encoding ---------------------------------------------------------- *)

let str s = Json.String s
let opt_enc f = function None -> Json.Null | Some v -> f v
let list_enc f xs = Json.Array (List.map f xs)
let uint_enc n = Json.Number (Json.Int (string_of_int n))
let strings = list_enc str
