(* serde_json-shaped typed decoding; see serde_de.mli. Positions follow
   serde_json 1.0.157: [Json.error] is serde's [error] (after the last
   consumed byte), [Json.peek_error] its [peek_error]. *)

module Json = Typesec.Json

type reader = Json.reader

exception Deferred of string

let fail r msg = Json.error r msg
let peek = Json.peek
let bump = Json.bump
let skip_ws = Json.skip_ws

let debug_string s =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  let n = String.length s in
  let i = ref 0 in
  while !i < n do
    let d = String.get_utf_8_uchar s !i in
    let len = max 1 (Uchar.utf_decode_length d) in
    let cp = Uchar.to_int (Uchar.utf_decode_uchar d) in
    (match cp with
    | 0x22 -> Buffer.add_string b "\\\""
    | 0x5c -> Buffer.add_string b "\\\\"
    | 0x0a -> Buffer.add_string b "\\n"
    | 0x0d -> Buffer.add_string b "\\r"
    | 0x09 -> Buffer.add_string b "\\t"
    | 0x00 -> Buffer.add_string b "\\0"
    | cp when cp < 0x20 || cp = 0x7f || (cp >= 0x80 && cp <= 0x9f) ->
        Buffer.add_string b (Printf.sprintf "\\u{%x}" cp)
    | _ -> Buffer.add_string b (String.sub s !i len));
    i := !i + len
  done;
  Buffer.add_char b '"';
  Buffer.contents b

(* serde_json 1.0.157 prints an unexpected float through zmij 1.0.23:
   shortest round-trip digits, fixed notation for decimal exponents
   -5..=15 (with ".0" when integral), else "d.ddde+N" / "de-N" with a
   minimal exponent. *)
let rust_float f =
  if Float.is_nan f then "NaN"
  else if f = 0.0 then (if 1.0 /. f < 0.0 then "-0.0" else "0.0")
  else if Float.abs f = Float.infinity then if f > 0.0 then "inf" else "-inf"
  else begin
    let neg = f < 0.0 in
    let digits, kk = Json.shortest_digits (Float.abs f) in
    let len = String.length digits in
    let dec_exp = kk - 1 in
    let body =
      if dec_exp >= -5 && dec_exp <= 15 then
        if kk >= len then digits ^ String.make (kk - len) '0' ^ ".0"
        else if kk > 0 then String.sub digits 0 kk ^ "." ^ String.sub digits kk (len - kk)
        else "0." ^ String.make (-kk) '0' ^ digits
      else
        let mantissa = if len = 1 then digits else String.sub digits 0 1 ^ "." ^ String.sub digits 1 (len - 1) in
        Printf.sprintf "%se%c%d" mantissa (if dec_exp >= 0 then '+' else '-') (abs dec_exp)
    in
    if neg then "-" ^ body else body
  end

let one_of = function
  | [] -> ""
  | [ a ] -> Printf.sprintf "`%s`" a
  | [ a; b ] -> Printf.sprintf "`%s` or `%s`" a b
  | names -> "one of " ^ String.concat ", " (List.map (Printf.sprintf "`%s`") names)

let read_string r =
  (* opening quote already consumed *)
  let s = Json.parse_string r in
  if not (String.is_valid_utf_8 s) then fail r "invalid unicode code point";
  s

(* serde_json [peek_invalid_type]: consume the token, then report it. *)
let invalid_type r expected =
  let unexpected =
    match peek r with
    | Some 'n' -> Json.expect_ident r "null" (); "null"
    | Some 't' -> Json.expect_ident r "true" (); "boolean `true`"
    | Some 'f' -> Json.expect_ident r "false" (); "boolean `false`"
    | Some ('-' | '0' .. '9') -> (
        match Json.parse_number r with
        | Json.Number (Json.Int s) -> Printf.sprintf "integer `%s`" s
        | Json.Number (Json.Float f) -> Printf.sprintf "floating point `%s`" (rust_float f)
        | _ -> assert false)
    | Some '"' -> bump r; "string " ^ debug_string (read_string r)
    | Some '[' -> "sequence"
    | Some '{' -> "map"
    | _ -> Json.peek_error r "expected value"
  in
  fail r (Printf.sprintf "invalid type: %s, expected %s" unexpected expected)

let start_value r =
  skip_ws r;
  if peek r = None then Json.peek_error r "EOF while parsing a value"

let string_as expected r =
  start_value r;
  if peek r = Some '"' then (bump r; read_string r) else invalid_type r expected

let string r = string_as "a string" r

let unsigned r expected =
  start_value r;
  match peek r with
  | Some ('-' | '0' .. '9') -> (
      match Json.parse_number r with
      | Json.Number (Json.Int s) when s.[0] = '-' ->
          fail r (Printf.sprintf "invalid value: integer `%s`, expected %s" s expected)
      | Json.Number (Json.Int s) -> s
      | Json.Number (Json.Float f) ->
          fail r (Printf.sprintf "invalid type: floating point `%s`, expected %s" (rust_float f) expected)
      | _ -> assert false)
  | _ -> invalid_type r expected

let u64 r = Int64.of_string ("0u" ^ unsigned r "u64")

let u32 r =
  let s = unsigned r "u32" in
  if String.length s > 10 || Int64.compare (Int64.of_string s) 4294967295L > 0 then
    fail r (Printf.sprintf "invalid value: integer `%s`, expected u32" s)
  else int_of_string s

let usize r =
  let s = unsigned r "u64" in
  match int_of_string_opt s with Some n -> n | None -> max_int

let option inner r =
  skip_ws r;
  if peek r = Some 'n' then (bump r; Json.expect_ident r "ull" None) else Some (inner r)

(* Run a container body; an unpositioned error is positioned after the
   container's closing byte when it comes next (serde's end_map/end_seq run
   before fix_position). *)
let positioned r close body =
  try body ()
  with Deferred msg ->
    skip_ws r;
    if peek r = Some close then bump r;
    fail r msg

let end_container r close ~eof =
  skip_ws r;
  match peek r with
  | Some c when c = close -> bump r
  | Some ',' -> Json.peek_error r "trailing comma"
  | Some _ -> Json.peek_error r "trailing characters"
  | None -> Json.peek_error r eof

let seq inner r =
  start_value r;
  if peek r <> Some '[' then invalid_type r "a sequence"
  else begin
    bump r;
    let items = ref [] in
    positioned r ']' (fun () ->
        let rec loop first =
          skip_ws r;
          match peek r with
          | None -> Json.peek_error r "EOF while parsing a list"
          | Some ']' -> ()
          | Some ',' when not first ->
              bump r;
              skip_ws r;
              if peek r = Some ']' then Json.peek_error r "trailing comma";
              items := inner r :: !items;
              loop false
          | Some _ when first -> items := inner r :: !items; loop false
          | Some _ -> Json.peek_error r "expected `,` or `]`"
        in
        loop true);
    end_container r ']' ~eof:"EOF while parsing a list";
    List.rev !items
  end

(* MapAccess::next_key + parse_object_colon. *)
let next_key r first =
  skip_ws r;
  let key () =
    bump r;
    Some (read_string r)
  in
  match peek r with
  | None -> Json.peek_error r "EOF while parsing an object"
  | Some '}' -> None
  | Some '"' when first -> key ()
  | Some _ when first -> Json.peek_error r "key must be a string"
  | Some ',' -> (
      bump r;
      skip_ws r;
      match peek r with
      | Some '"' -> key ()
      | Some '}' -> Json.peek_error r "trailing comma"
      | Some _ -> Json.peek_error r "key must be a string"
      | None -> Json.peek_error r "EOF while parsing a value")
  | Some _ -> Json.peek_error r "expected `,` or `}`"

let colon r =
  skip_ws r;
  match peek r with
  | Some ':' -> bump r
  | Some _ -> Json.peek_error r "expected `:`"
  | None -> Json.peek_error r "EOF while parsing an object"

let map_body r each finish =
  bump r;
  let v =
    positioned r '}' (fun () ->
        let rec loop first =
          match next_key r first with
          | None -> ()
          | Some k -> each k; loop false
        in
        loop true;
        finish ())
  in
  end_container r '}' ~eof:"EOF while parsing an object";
  v

let string_map r =
  start_value r;
  if peek r <> Some '{' then invalid_type r "a map"
  else begin
    let tbl = Hashtbl.create 8 in
    map_body r (fun k ->
        colon r;
        Hashtbl.replace tbl k (string r))
      (fun () -> ());
    List.sort (fun (a, _) (b, _) -> String.compare a b) (List.of_seq (Hashtbl.to_seq tbl))
  end

let required name = function Some v -> v | None -> raise (Deferred (Printf.sprintf "missing field `%s`" name))

(* serde_derive's visit_seq: elements fill the fields in declaration order;
   a missing element is [invalid_length] unless the field has
   [#[serde(default)]]. *)
let struct_seq r ~name ~fields ~defaults each finish =
  bump r;
  let n = List.length fields in
  let expecting = Printf.sprintf "struct %s with %d element%s" name n (if n = 1 then "" else "s") in
  let v =
    positioned r ']' (fun () ->
        let rec loop i first = function
          | [] -> ()
          | k :: rest ->
              skip_ws r;
              let present =
                match peek r with
                | None -> Json.peek_error r "EOF while parsing a list"
                | Some ']' -> false
                | Some _ when first -> true
                | Some ',' ->
                    bump r;
                    skip_ws r;
                    (match peek r with
                    | Some ']' -> Json.peek_error r "trailing comma"
                    | None -> Json.peek_error r "EOF while parsing a value"
                    | Some _ -> ());
                    true
                | Some _ -> Json.peek_error r "expected `,` or `]`"
              in
              if present then (each r k; loop (i + 1) false rest)
              else if List.mem k defaults then loop (i + 1) first rest
              else raise (Deferred (Printf.sprintf "invalid length %d, expected %s" i expecting))
        in
        loop 0 true fields;
        finish ())
  in
  (* serde_json end_seq *)
  skip_ws r;
  (match peek r with
  | Some ']' -> bump r
  | Some ',' ->
      bump r;
      skip_ws r;
      if peek r = Some ']' then Json.peek_error r "trailing comma" else Json.peek_error r "trailing characters"
  | Some _ -> Json.peek_error r "trailing characters"
  | None -> Json.peek_error r "EOF while parsing a list");
  v

let struct_ ~name ~fields ?(defaults = []) ~deny_unknown each finish r =
  start_value r;
  match peek r with
  | Some '{' ->
      let seen = Hashtbl.create 16 in
      map_body r (fun k ->
          if List.mem k fields then begin
            if Hashtbl.mem seen k then raise (Deferred (Printf.sprintf "duplicate field `%s`" k));
            Hashtbl.add seen k ();
            colon r;
            each r k
          end
          else if deny_unknown then
            raise
              (Deferred
                 (if fields = [] then Printf.sprintf "unknown field `%s`, there are no fields" k
                  else Printf.sprintf "unknown field `%s`, expected %s" k (one_of fields)))
          else begin
            colon r;
            ignore (Json.parse_value r 1)
          end)
        finish
  | Some '[' -> struct_seq r ~name ~fields ~defaults each finish
  | _ -> invalid_type r ("struct " ^ name)

let unknown_variant v variants =
  if variants = [] then Printf.sprintf "unknown variant `%s`, there are no variants" v
  else Printf.sprintf "unknown variant `%s`, expected %s" v (one_of variants)

let string_or_invalid r expected =
  skip_ws r;
  if peek r = Some '"' then (bump r; read_string r) else invalid_type r expected

let unit_enum ~name ~variants r =
  start_value r;
  let variant_name () =
    let v = string_or_invalid r "variant identifier" in
    if List.mem v variants then v else fail r (unknown_variant v variants)
  in
  match peek r with
  | Some '"' -> variant_name ()
  | Some '{' ->
      bump r;
      let v = variant_name () in
      colon r;
      skip_ws r;
      (match peek r with
      | Some 'n' -> bump r; Json.expect_ident r "ull" ()
      | None -> Json.peek_error r "EOF while parsing a value"
      | Some _ -> invalid_type r "unit");
      skip_ws r;
      (match peek r with
      | Some '}' -> bump r
      | Some _ -> fail r "expected value"
      | None -> fail r "EOF while parsing an object");
      v
  | _ -> ignore name; Json.peek_error r "expected value"

let from_string src decode =
  let r = { Json.src; pos = 0 } in
  match
    let v = decode r in
    skip_ws r;
    if r.pos < String.length src then Json.peek_error r "trailing characters";
    v
  with
  | v -> Ok v
  | exception Json.Parse_error msg -> Error msg
  | exception Deferred msg -> Error msg
