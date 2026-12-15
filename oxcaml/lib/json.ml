(* JSON values with serde_json's observable behavior (default features), so the
   OxCaml backend prints byte-identical JSON to the Rust one:

   - objects are maps with keys in byte order (serde_json's BTreeMap); a
     duplicate key keeps the last value;
   - integers that fit u64/i64 round-trip exactly, every other number is an
     f64 printed in the shortest round-tripping form (`1.0`, `1e-7`, `1e+16`);
   - only the double quote, the backslash and C0 controls are escaped;
   - parse errors read "<message> at line L column C". *)

type number = Int of string (* canonical decimal, fits u64 or i64 *) | Float of float

type t =
  | Null
  | Bool of bool
  | Number of number
  | String of string
  | Array of t list
  | Object of (string * t) list (* sorted by key, unique *)

exception Parse_error of string

(* ---- construction ------------------------------------------------------ *)

let obj (fields : (string * t) list) : t =
  let tbl = Hashtbl.create 8 in
  List.iter (fun (k, v) -> Hashtbl.replace tbl k v) fields;
  let keys = List.sort_uniq String.compare (List.map fst fields) in
  Object (List.map (fun k -> (k, Hashtbl.find tbl k)) keys)

let string s = String s
let int n = Number (Int (string_of_int n))
let opt_string = function None -> Null | Some s -> String s

(* ---- access ------------------------------------------------------------ *)

let get key = function Object fields -> List.assoc_opt key fields | _ -> None
let as_string = function String s -> Some s | _ -> None
let as_array = function Array items -> Some items | _ -> None
let get_string key v = Option.bind (get key v) as_string

let set key value = function
  | Object fields -> obj (List.filter (fun (k, _) -> k <> key) fields @ [ (key, value) ])
  | other -> other

(* ---- printing ---------------------------------------------------------- *)

let hex = "0123456789abcdef"

let escape_into b s =
  Buffer.add_char b '"';
  String.iter
    (fun c ->
      match c with
      | '"' -> Buffer.add_string b "\\\""
      | '\\' -> Buffer.add_string b "\\\\"
      | '\b' -> Buffer.add_string b "\\b"
      | '\012' -> Buffer.add_string b "\\f"
      | '\n' -> Buffer.add_string b "\\n"
      | '\r' -> Buffer.add_string b "\\r"
      | '\t' -> Buffer.add_string b "\\t"
      | c when Char.code c < 0x20 ->
          Buffer.add_string b "\\u00";
          Buffer.add_char b hex.[Char.code c lsr 4];
          Buffer.add_char b hex.[Char.code c land 15]
      | c -> Buffer.add_char b c)
    s;
  Buffer.add_char b '"'

(* Shortest decimal digits that round-trip, and the decimal exponent of the
   first digit: f = 0.D * 10^kk. *)
let shortest_digits (f : float) : string * int =
  let rec find p =
    let s = Printf.sprintf "%.*e" p f in
    if p >= 16 || float_of_string s = f then s else find (p + 1)
  in
  let s = find 0 in
  let epos = String.index s 'e' in
  let mant = String.sub s 0 epos in
  let exp = int_of_string (String.sub s (epos + 1) (String.length s - epos - 1)) in
  let digits = String.concat "" (String.split_on_char '.' mant) in
  let len = ref (String.length digits) in
  while !len > 1 && digits.[!len - 1] = '0' do decr len done;
  (String.sub digits 0 !len, exp + 1)

let format_float (f : float) : string =
  if f = 0.0 then (if 1.0 /. f < 0.0 then "-0.0" else "0.0")
  else begin
    let neg = f < 0.0 in
    let digits, kk = shortest_digits (Float.abs f) in
    let len = String.length digits in
    let k = kk - len in
    let body =
      if k >= 0 && kk <= 16 then digits ^ String.make k '0' ^ ".0"
      else if kk > 0 && kk <= 16 then
        String.sub digits 0 kk ^ "." ^ String.sub digits kk (len - kk)
      else if kk > -5 && kk <= 0 then "0." ^ String.make (-kk) '0' ^ digits
      else begin
        let e = kk - 1 in
        let exp = (if e < 0 then "e-" else "e+") ^ string_of_int (abs e) in
        if len = 1 then digits ^ exp
        else String.sub digits 0 1 ^ "." ^ String.sub digits 1 (len - 1) ^ exp
      end
    in
    if neg then "-" ^ body else body
  end

let number_to_string = function Int s -> s | Float f -> format_float f

let rec write b = function
  | Null -> Buffer.add_string b "null"
  | Bool v -> Buffer.add_string b (if v then "true" else "false")
  | Number n -> Buffer.add_string b (number_to_string n)
  | String s -> escape_into b s
  | Array items ->
      Buffer.add_char b '[';
      List.iteri (fun i v -> if i > 0 then Buffer.add_char b ','; write b v) items;
      Buffer.add_char b ']'
  | Object fields ->
      Buffer.add_char b '{';
      List.iteri
        (fun i (k, v) ->
          if i > 0 then Buffer.add_char b ',';
          escape_into b k;
          Buffer.add_char b ':';
          write b v)
        fields;
      Buffer.add_char b '}'

let to_string v =
  let b = Buffer.create 64 in
  write b v;
  Buffer.contents b

(* serde_json::to_string_pretty: two-space indent. Field order is the
   caller's (structs serialize in declaration order), so [pretty_fields]
   takes an ordered association list rather than a map. *)
let rec write_pretty b indent = function
  | Array [] -> Buffer.add_string b "[]"
  | Object [] -> Buffer.add_string b "{}"
  | Array items ->
      Buffer.add_string b "[\n";
      List.iteri
        (fun i v ->
          if i > 0 then Buffer.add_string b ",\n";
          Buffer.add_string b (String.make (indent + 2) ' ');
          write_pretty b (indent + 2) v)
        items;
      Buffer.add_char b '\n';
      Buffer.add_string b (String.make indent ' ');
      Buffer.add_char b ']'
  | Object fields -> write_pretty_fields b indent fields
  | v -> write b v

and write_pretty_fields b indent fields =
  Buffer.add_string b "{\n";
  List.iteri
    (fun i (k, v) ->
      if i > 0 then Buffer.add_string b ",\n";
      Buffer.add_string b (String.make (indent + 2) ' ');
      escape_into b k;
      Buffer.add_string b ": ";
      write_pretty b (indent + 2) v)
    fields;
  Buffer.add_char b '\n';
  Buffer.add_string b (String.make indent ' ');
  Buffer.add_char b '}'

let pretty_fields (fields : (string * t) list) =
  let b = Buffer.create 128 in
  write_pretty_fields b 0 fields;
  Buffer.contents b

(* ---- parsing (serde_json::from_str) ------------------------------------ *)

type reader = { src : string; mutable pos : int }

let position r upto =
  let line = ref 1 and col = ref 0 in
  for i = 0 to min upto (String.length r.src) - 1 do
    if r.src.[i] = '\n' then (incr line; col := 0) else incr col
  done;
  (!line, !col)

(* [error] reports the position after the last consumed byte, [peek_error]
   the position of the byte being looked at, as serde_json does. *)
let fail_at r upto msg =
  let line, col = position r upto in
  raise (Parse_error (Printf.sprintf "%s at line %d column %d" msg line col))

let error r msg = fail_at r r.pos msg
let peek_error r msg = fail_at r (r.pos + 1) msg
let peek r = if r.pos < String.length r.src then Some r.src.[r.pos] else None
let bump r = r.pos <- r.pos + 1

let rec skip_ws r =
  match peek r with
  | Some (' ' | '\t' | '\n' | '\r') -> bump r; skip_ws r
  | _ -> ()

let expect_ident r word value =
  String.iter
    (fun c ->
      match peek r with
      | Some c' when c' = c -> bump r
      | Some _ -> bump r; error r "expected ident"
      | None -> error r "EOF while parsing a value")
    word;
  value

let hex_val c =
  match c with
  | '0' .. '9' -> Some (Char.code c - 48)
  | 'a' .. 'f' -> Some (Char.code c - 87)
  | 'A' .. 'F' -> Some (Char.code c - 55)
  | _ -> None

let read_hex4 r =
  let v = ref 0 in
  for _ = 1 to 4 do
    match peek r with
    | None -> error r "EOF while parsing a string"
    | Some c -> (
        bump r;
        match hex_val c with
        | Some d -> v := (!v lsl 4) lor d
        | None -> error r "invalid escape")
  done;
  !v

let parse_string r =
  (* the opening quote is consumed *)
  let b = Buffer.create 16 in
  let rec loop () =
    match peek r with
    | None -> error r "EOF while parsing a string"
    | Some '"' -> bump r
    | Some '\\' -> (
        bump r;
        match peek r with
        | None -> error r "EOF while parsing a string"
        | Some c ->
            bump r;
            (match c with
            | '"' -> Buffer.add_char b '"'
            | '\\' -> Buffer.add_char b '\\'
            | '/' -> Buffer.add_char b '/'
            | 'b' -> Buffer.add_char b '\b'
            | 'f' -> Buffer.add_char b '\012'
            | 'n' -> Buffer.add_char b '\n'
            | 'r' -> Buffer.add_char b '\r'
            | 't' -> Buffer.add_char b '\t'
            | 'u' ->
                let u = read_hex4 r in
                if u >= 0xDC00 && u <= 0xDFFF then error r "lone leading surrogate in hex escape"
                else if u >= 0xD800 && u <= 0xDBFF then begin
                  if peek r <> Some '\\' then peek_error r "unexpected end of hex escape";
                  bump r;
                  if peek r <> Some 'u' then peek_error r "unexpected end of hex escape";
                  bump r;
                  let lo = read_hex4 r in
                  if lo < 0xDC00 || lo > 0xDFFF then error r "lone leading surrogate in hex escape";
                  Utf8.encode_cp b (0x10000 + ((u - 0xD800) lsl 10) + (lo - 0xDC00))
                end
                else Utf8.encode_cp b u
            | _ -> error r "invalid escape");
            loop ())
    | Some c when Char.code c < 0x20 ->
        bump r;
        error r "control character (\\u0000-\\u001F) found while parsing a string"
    | Some c -> Buffer.add_char b c; bump r; loop ()
  in
  loop ();
  Buffer.contents b

let is_digit = function Some ('0' .. '9') -> true | _ -> false

let parse_number r =
  let start = r.pos in
  if peek r = Some '-' then bump r;
  (match peek r with
  | Some '0' -> bump r; if is_digit (peek r) then peek_error r "invalid number"
  | Some '1' .. '9' -> while is_digit (peek r) do bump r done
  | Some _ -> peek_error r "invalid number"
  | None -> error r "EOF while parsing a value");
  let is_float = ref false in
  if peek r = Some '.' then begin
    is_float := true;
    bump r;
    if not (is_digit (peek r)) then
      (if peek r = None then error r "EOF while parsing a value" else peek_error r "invalid number");
    while is_digit (peek r) do bump r done
  end;
  (match peek r with
  | Some ('e' | 'E') ->
      is_float := true;
      bump r;
      (match peek r with Some ('+' | '-') -> bump r | _ -> ());
      if not (is_digit (peek r)) then
        (if peek r = None then error r "EOF while parsing a value" else peek_error r "invalid number");
      while is_digit (peek r) do bump r done
  | _ -> ());
  let text = String.sub r.src start (r.pos - start) in
  let as_float () =
    match Serde_float.parse text with
    | Ok f -> Number (Float f)
    | Error None -> error r "number out of range"
    | Error (Some consumed) -> r.pos <- start + consumed; error r "number out of range"
  in
  if !is_float then as_float ()
  else begin
    let neg = text.[0] = '-' in
    let digits = if neg then String.sub text 1 (String.length text - 1) else text in
    let fits =
      if neg then
        String.length digits < 19
        || (String.length digits = 19 && String.compare digits "9223372036854775808" <= 0)
      else
        String.length digits < 20
        || (String.length digits = 20 && String.compare digits "18446744073709551615" <= 0)
    in
    if neg && digits = "0" then Number (Float (-0.0))
    else if fits then Number (Int text)
    else as_float ()
  end

let rec parse_value r depth =
  skip_ws r;
  match peek r with
  | None -> error r "EOF while parsing a value"
  | Some 'n' -> expect_ident r "null" Null
  | Some 't' -> expect_ident r "true" (Bool true)
  | Some 'f' -> expect_ident r "false" (Bool false)
  | Some '"' -> bump r; String (parse_string r)
  | Some ('-' | '0' .. '9') -> parse_number r
  | Some '[' ->
      if depth >= 128 then (bump r; error r "recursion limit exceeded");
      bump r;
      skip_ws r;
      if peek r = Some ']' then (bump r; Array [])
      else if peek r = None then error r "EOF while parsing a list"
      else begin
        let items = ref [ parse_value r (depth + 1) ] in
        let rec more () =
          skip_ws r;
          match peek r with
          | Some ',' ->
              bump r;
              skip_ws r;
              if peek r = Some ']' then peek_error r "trailing comma";
              items := parse_value r (depth + 1) :: !items;
              more ()
          | Some ']' -> bump r
          | Some _ -> peek_error r "expected `,` or `]`"
          | None -> error r "EOF while parsing a list"
        in
        more ();
        Array (List.rev !items)
      end
  | Some '{' ->
      if depth >= 128 then (bump r; error r "recursion limit exceeded");
      bump r;
      skip_ws r;
      if peek r = Some '}' then (bump r; Object [])
      else begin
        let fields = ref [] in
        let rec member () =
          skip_ws r;
          (match peek r with
          | Some '"' -> bump r
          | None -> error r "EOF while parsing an object"
          | Some _ -> peek_error r "key must be a string");
          let key = parse_string r in
          skip_ws r;
          (match peek r with
          | Some ':' -> bump r
          | None -> error r "EOF while parsing an object"
          | Some _ -> peek_error r "expected `:`");
          fields := (key, parse_value r (depth + 1)) :: !fields;
          skip_ws r;
          match peek r with
          | Some ',' ->
              bump r;
              skip_ws r;
              if peek r = Some '}' then peek_error r "trailing comma";
              if peek r = None then error r "EOF while parsing a value";
              member ()
          | Some '}' -> bump r
          | Some _ -> peek_error r "expected `,` or `}`"
          | None -> error r "EOF while parsing an object"
        in
        member ();
        obj (List.rev !fields)
      end
  | Some _ -> peek_error r "expected value"

let parse (src : string) : (t, string) result =
  let r = { src; pos = 0 } in
  match
    let v = parse_value r 0 in
    skip_ws r;
    if r.pos < String.length src then peek_error r "trailing characters";
    v
  with
  | v -> Ok v
  | exception Parse_error msg -> Error msg
