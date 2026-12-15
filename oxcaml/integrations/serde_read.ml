(* The byte-level half of serde_json 1.0.157's [Deserializer<SliceRead>]
   (default features: no [float_roundtrip], no [arbitrary_precision]), which
   jsonwebtoken 9.3.1 uses to read JWT headers and claims
   ([serde_json::from_slice]). Ported line for line so that every error a
   malformed token produces carries serde_json's message and position:

   - [error] reports the position of the last consumed byte, [peek_error]
     the position of the byte being looked at;
   - errors made by visitors ([custom]) carry no position until a
     deserialize method fixes it at the current index ([fix_position]);
   - numbers follow serde_json's integer/decimal/exponent state machine and
     its non-correctly-rounded [f64_from_parts];
   - strings are UTF-8 validated when parsed, never when ignored. *)

type error = { msg : string; line : int; column : int }
(* [line = 0]: no position yet (serde_json's [ErrorImpl]). *)

exception Error of error

let to_string e = if e.line = 0 then e.msg else Printf.sprintf "%s at line %d column %d" e.msg e.line e.column

type t = { src : string; mutable index : int; mutable remaining_depth : int }

let create src = { src; index = 0; remaining_depth = 128 }
let len r = String.length r.src

(* ---- positions and errors ---------------------------------------------- *)

let position_of_index r i =
  let start_of_line = match String.rindex_from_opt r.src (i - 1) '\n' with Some p when i > 0 -> p + 1 | _ -> 0 in
  let line = ref 1 in
  for k = 0 to start_of_line - 1 do if r.src.[k] = '\n' then incr line done;
  (!line, i - start_of_line)

let error_at r i msg =
  let line, column = position_of_index r i in
  Error { msg; line; column }

let error r msg = error_at r r.index msg
let peek_error r msg = error_at r (min (len r) (r.index + 1)) msg

(* serde_json [make_error]: a message ending in " at line L column C" is
   split into the message and that position. *)
let make_error (msg : string) : error =
  let is_digit c = c >= '0' && c <= '9' in
  let digits_from s i = let j = ref i in while !j < String.length s && is_digit s.[!j] do incr j done; !j in
  let parsed =
    let marker = " at line " in
    let rec rfind i = if i < 0 then None else if String.sub msg i (String.length marker) = marker then Some i else rfind (i - 1) in
    match rfind (String.length msg - String.length marker) with
    | None -> None
    | Some start ->
        let sl = start + String.length marker in
        let el = digits_from msg sl in
        let col_marker = " column " in
        let ncol = String.length col_marker in
        if el + ncol > String.length msg || String.sub msg el ncol <> col_marker then None
        else
          let sc = el + ncol in
          let ec = digits_from msg sc in
          if ec < String.length msg then None
          else
            match (int_of_string_opt (String.sub msg sl (el - sl)), int_of_string_opt (String.sub msg sc (ec - sc))) with
            | Some l, Some c -> Some (String.sub msg 0 start, l, c)
            | _ -> None
  in
  match parsed with Some (m, line, column) -> { msg = m; line; column } | None -> { msg; line = 0; column = 0 }

let custom msg = Error (make_error msg)

let fix_position r e = if e.line = 0 then (let line, column = position_of_index r r.index in { e with line; column }) else e

(* Run [f]; a position-less error gets the current index. *)
let fixing r f = try f () with Error e -> raise (Error (fix_position r e))

(* ---- bytes -------------------------------------------------------------- *)

let peek r = if r.index < len r then Some r.src.[r.index] else None
let peek_or_null r = match peek r with Some c -> c | None -> '\000'
let eat r = r.index <- r.index + 1
let next r = match peek r with Some c -> eat r; Some c | None -> None
let next_or_null r = match next r with Some c -> c | None -> '\000'
let is_digit c = c >= '0' && c <= '9'

let rec parse_whitespace r =
  match peek r with Some (' ' | '\n' | '\t' | '\r') -> eat r; parse_whitespace r | other -> other

let parse_ident r ident =
  String.iter
    (fun expected ->
      match next r with
      | None -> raise (error r "EOF while parsing a value")
      | Some c -> if c <> expected then raise (error r "expected ident"))
    ident

(* ---- numbers ------------------------------------------------------------ *)

type number = U64 of int64 (* unsigned *) | I64 of int64 | F64 of float

(* Rust [u64 as f64]: round to nearest, ties to even. *)
let u64_to_float x =
  if Int64.compare x 0L >= 0 then Int64.to_float x
  else 2.0 *. Int64.to_float (Int64.logor (Int64.shift_right_logical x 1) (Int64.logand x 1L))

let u64_div10 = 1844674407370955161L
let overflow_u64 sig_ d = let c = Int64.unsigned_compare sig_ u64_div10 in c > 0 || (c = 0 && d > 5)
let overflow_i32 e d = e > 214748364 || (e = 214748364 && d > 7)
let push_digit sig_ d = Int64.add (Int64.mul sig_ 10L) (Int64.of_int d)
let digit c = Char.code c - 48
let pow10 = Array.init 309 (fun i -> float_of_string ("1e" ^ string_of_int i))
let i32_min = -2147483648 and i32_max = 2147483647
let sat x = if x > i32_max then i32_max else if x < i32_min then i32_min else x

let f64_from_parts r positive significand exponent =
  let f = ref (u64_to_float significand) and exponent = ref exponent in
  let rec loop () =
    let a = abs !exponent in
    if !exponent <> i32_min && a < 309 then begin
      if !exponent >= 0 then (f := !f *. pow10.(a); if Float.abs !f = Float.infinity then raise (error r "number out of range"))
      else f := !f /. pow10.(a)
    end
    else if !f = 0.0 then ()
    else if !exponent >= 0 then raise (error r "number out of range")
    else (f := !f /. 1e308; exponent := !exponent + 308; loop ())
  in
  loop ();
  if positive then !f else -. !f

let parse_exponent_overflow r positive zero_significand positive_exp =
  if (not zero_significand) && positive_exp then raise (error r "number out of range");
  while is_digit (peek_or_null r) do eat r done;
  if positive then 0.0 else -0.0

let parse_exponent r positive significand starting_exp =
  eat r;
  let positive_exp = match peek_or_null r with '+' -> eat r; true | '-' -> eat r; false | _ -> true in
  let first = match next r with None -> raise (error r "EOF while parsing a value") | Some c -> c in
  if not (is_digit first) then raise (error r "invalid number");
  let rec loop e =
    let c = peek_or_null r in
    if is_digit c then begin
      eat r;
      let d = digit c in
      if overflow_i32 e d then `Overflow else loop ((e * 10) + d)
    end
    else `Exp e
  in
  match loop (digit first) with
  | `Overflow -> parse_exponent_overflow r positive (significand = 0L) positive_exp
  | `Exp e -> f64_from_parts r positive significand (sat (if positive_exp then starting_exp + e else starting_exp - e))

let parse_decimal_overflow r positive significand exponent =
  while is_digit (peek_or_null r) do eat r done;
  match peek_or_null r with
  | 'e' | 'E' -> parse_exponent r positive significand exponent
  | _ -> f64_from_parts r positive significand exponent

let parse_decimal r positive significand exponent_before =
  eat r;
  let rec loop sig_ after =
    let c = peek_or_null r in
    if is_digit c then
      let d = digit c in
      if overflow_u64 sig_ d then `Overflow (sig_, exponent_before + after)
      else (eat r; loop (push_digit sig_ d) (after - 1))
    else `Done (sig_, after)
  in
  match loop significand 0 with
  | `Overflow (s, e) -> parse_decimal_overflow r positive s e
  | `Done (s, after) ->
      if after = 0 then (match peek r with Some _ -> raise (peek_error r "invalid number") | None -> raise (peek_error r "EOF while parsing a value"));
      let exponent = exponent_before + after in
      (match peek_or_null r with
       | 'e' | 'E' -> parse_exponent r positive s exponent
       | _ -> f64_from_parts r positive s exponent)

let parse_long_integer r positive significand =
  let rec loop exponent =
    match peek_or_null r with
    | '0' .. '9' -> eat r; loop (exponent + 1)
    | '.' -> parse_decimal r positive significand exponent
    | 'e' | 'E' -> parse_exponent r positive significand exponent
    | _ -> f64_from_parts r positive significand exponent
  in
  loop 0

let parse_number r positive significand =
  match peek_or_null r with
  | '.' -> F64 (parse_decimal r positive significand 0)
  | 'e' | 'E' -> F64 (parse_exponent r positive significand 0)
  | _ ->
      if positive then U64 significand
      else
        let neg = Int64.neg significand in
        if Int64.compare neg 0L >= 0 then F64 (-.u64_to_float significand) else I64 neg

(* [parse_integer] (= [parse_any_number] without arbitrary_precision). *)
let parse_integer r positive =
  match next r with
  | None -> raise (error r "EOF while parsing a value")
  | Some '0' -> if is_digit (peek_or_null r) then raise (peek_error r "invalid number") else parse_number r positive 0L
  | Some ('1' .. '9' as c) ->
      let rec loop sig_ =
        let c = peek_or_null r in
        if is_digit c then
          let d = digit c in
          if overflow_u64 sig_ d then F64 (parse_long_integer r positive sig_) else (eat r; loop (push_digit sig_ d))
        else parse_number r positive sig_
      in
      loop (Int64.of_int (digit c))
  | Some _ -> raise (error r "invalid number")

(* ---- strings ------------------------------------------------------------ *)

let control_msg = "control character (\\u0000-\\u001F) found while parsing a string"
let is_escape c = c = '"' || c = '\\' || Char.code c < 0x20

let decode_hex_escape r =
  if len r - r.index < 4 then (r.index <- len r; raise (error r "EOF while parsing a string"));
  let s = String.sub r.src r.index 4 in
  r.index <- r.index + 4;
  match int_of_string_opt ("0x" ^ s) with
  | Some v when String.for_all (function '0' .. '9' | 'a' .. 'f' | 'A' .. 'F' -> true | _ -> false) s -> v
  | _ -> raise (error r "invalid escape")

let next_or_eof r = match next r with Some c -> c | None -> raise (error r "EOF while parsing a string")
let peek_or_eof r = match peek r with Some c -> c | None -> raise (error r "EOF while parsing a string")
let push_cp b n = Buffer.add_utf_8_uchar b (Uchar.unsafe_of_int n)

let parse_unicode_escape r b =
  let n = decode_hex_escape r in
  if n >= 0xDC00 && n <= 0xDFFF then raise (error r "lone leading surrogate in hex escape");
  if n < 0xD800 || n > 0xDBFF then push_cp b n
  else begin
    if peek_or_eof r = '\\' then eat r else (eat r; raise (error r "unexpected end of hex escape"));
    if peek_or_eof r = 'u' then eat r else (eat r; raise (error r "unexpected end of hex escape"));
    let n2 = decode_hex_escape r in
    if n2 < 0xDC00 || n2 > 0xDFFF then raise (error r "lone leading surrogate in hex escape");
    push_cp b ((((n - 0xD800) lsl 10) lor (n2 - 0xDC00)) + 0x10000)
  end

let parse_escape r b =
  match next_or_eof r with
  | '"' -> Buffer.add_char b '"'
  | '\\' -> Buffer.add_char b '\\'
  | '/' -> Buffer.add_char b '/'
  | 'b' -> Buffer.add_char b '\b'
  | 'f' -> Buffer.add_char b '\012'
  | 'n' -> Buffer.add_char b '\n'
  | 'r' -> Buffer.add_char b '\r'
  | 't' -> Buffer.add_char b '\t'
  | 'u' -> parse_unicode_escape r b
  | _ -> raise (error r "invalid escape")

(* Index of the first byte that does not start a valid UTF-8 sequence. *)
let valid_up_to s =
  let n = String.length s in
  let rec go i = if i >= n then n else let d = String.get_utf_8_uchar s i in if Uchar.utf_decode_is_valid d then go (i + Uchar.utf_decode_length d) else i in
  go 0

let skip_to_escape r = while r.index < len r && not (is_escape r.src.[r.index]) do eat r done

(* [parse_str] after the opening quote: the decoded, UTF-8-checked string. *)
let parse_str r =
  let b = Buffer.create 16 in
  let rec loop start =
    skip_to_escape r;
    if r.index = len r then raise (error r "EOF while parsing a string");
    match r.src.[r.index] with
    | '"' -> Buffer.add_substring b r.src start (r.index - start); eat r
    | '\\' -> Buffer.add_substring b r.src start (r.index - start); eat r; parse_escape r b; loop r.index
    | _ -> eat r; raise (error r control_msg)
  in
  loop r.index;
  let s = Buffer.contents b in
  let ok = valid_up_to s in
  if ok < String.length s then begin
    let line, column = position_of_index r r.index in
    raise (Error { msg = "invalid unicode code point"; line; column = max 0 (column - (String.length s - ok)) })
  end;
  s

let ignore_escape r =
  match next_or_eof r with
  | '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' -> ()
  | 'u' -> ignore (decode_hex_escape r)
  | _ -> raise (error r "invalid escape")

let rec ignore_str r =
  skip_to_escape r;
  if r.index = len r then raise (error r "EOF while parsing a string");
  match r.src.[r.index] with
  | '"' -> eat r
  | '\\' -> eat r; ignore_escape r; ignore_str r
  | _ -> raise (error r control_msg)

(* ---- skipping values ---------------------------------------------------- *)

let ignore_exponent r =
  eat r;
  (match peek_or_null r with '+' | '-' -> eat r | _ -> ());
  if not (is_digit (next_or_null r)) then raise (error r "invalid number");
  while is_digit (peek_or_null r) do eat r done

let ignore_decimal r =
  eat r;
  let any = ref false in
  while is_digit (peek_or_null r) do eat r; any := true done;
  if not !any then raise (peek_error r "invalid number");
  match peek_or_null r with 'e' | 'E' -> ignore_exponent r | _ -> ()

let ignore_integer r =
  (match next_or_null r with
   | '0' -> if is_digit (peek_or_null r) then raise (peek_error r "invalid number")
   | '1' .. '9' -> while is_digit (peek_or_null r) do eat r done
   | _ -> raise (error r "invalid number"));
  match peek_or_null r with '.' -> ignore_decimal r | 'e' | 'E' -> ignore_exponent r | _ -> ()

(* [ignore_value]: iterative, no recursion limit (as in serde_json). *)
let ignore_value r =
  let stack = ref [] and enclosing = ref None in
  let result = ref None in
  while !result = None do
    let peek_c = match parse_whitespace r with Some c -> c | None -> raise (peek_error r "EOF while parsing a value") in
    let frame =
      match peek_c with
      | 'n' -> eat r; parse_ident r "ull"; None
      | 't' -> eat r; parse_ident r "rue"; None
      | 'f' -> eat r; parse_ident r "alse"; None
      | '-' -> eat r; ignore_integer r; None
      | '0' .. '9' -> ignore_integer r; None
      | '"' -> eat r; ignore_str r; None
      | ('[' | '{') as f -> (match !enclosing with Some e -> stack := e :: !stack; enclosing := None | None -> ()); eat r; Some f
      | _ -> raise (peek_error r "expected value")
    in
    let state =
      match frame with
      | Some f -> Some (false, f)
      | None -> (match !enclosing with Some f -> enclosing := None; Some (true, f) | None -> None)
    in
    match state with
    | None -> result := Some ()
    | Some (accept_comma, frame) ->
        let accept_comma = ref accept_comma and frame = ref frame and stop = ref false in
        while not !stop do
          match parse_whitespace r with
          | Some ',' when !accept_comma -> eat r; stop := true
          | Some c when (c = ']' && !frame = '[') || (c = '}' && !frame = '{') -> (
              eat r;
              match !stack with
              | f :: rest -> stack := rest; frame := f; accept_comma := true
              | [] -> stop := true; result := Some ())
          | Some _ ->
              if !accept_comma then raise (peek_error r (if !frame = '[' then "expected `,` or `]`" else "expected `,` or `}`"))
              else stop := true
          | None -> raise (peek_error r (if !frame = '[' then "EOF while parsing a list" else "EOF while parsing an object"))
        done;
        if !result = None then begin
          if !frame = '{' then begin
            (match parse_whitespace r with
             | Some '"' -> eat r
             | Some _ -> raise (peek_error r "key must be a string")
             | None -> raise (peek_error r "EOF while parsing an object"));
            ignore_str r;
            match parse_whitespace r with
            | Some ':' -> eat r
            | Some _ -> raise (peek_error r "expected `:`")
            | None -> raise (peek_error r "EOF while parsing an object")
          end;
          enclosing := Some !frame
        end
  done

(* ---- container ends ----------------------------------------------------- *)

let parse_object_colon r =
  match parse_whitespace r with
  | Some ':' -> eat r
  | Some _ -> raise (peek_error r "expected `:`")
  | None -> raise (peek_error r "EOF while parsing an object")

let end_seq r =
  match parse_whitespace r with
  | Some ']' -> eat r
  | Some ',' -> (
      eat r;
      match parse_whitespace r with
      | Some ']' -> raise (peek_error r "trailing comma")
      | _ -> raise (peek_error r "trailing characters"))
  | Some _ -> raise (peek_error r "trailing characters")
  | None -> raise (peek_error r "EOF while parsing a list")

let end_map r =
  match parse_whitespace r with
  | Some '}' -> eat r
  | Some ',' -> raise (peek_error r "trailing comma")
  | Some _ -> raise (peek_error r "trailing characters")
  | None -> raise (peek_error r "EOF while parsing an object")

(* [Deserializer::end]. *)
let end_ r = match parse_whitespace r with Some _ -> raise (peek_error r "trailing characters") | None -> ()
