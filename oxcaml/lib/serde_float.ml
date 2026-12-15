(* serde_json's float parsing and printing, for Json. *)

(* serde_json's default (not `float_roundtrip`) float parser: digits are
   accumulated into a u64 until it would overflow (later digits only move
   the exponent), then one multiply or divide by a power of ten. It is not
   always correctly rounded, and Rust parses with it, so we must too. *)
let pow10 = Array.init 309 (fun i -> float_of_string ("1e" ^ string_of_int i))
let u64_max_div10 = 1844674407370955161L

let u64_to_float x =
  if Int64.compare x 0L >= 0 then Int64.to_float x
  else Int64.to_float (Int64.logor (Int64.shift_right_logical x 1) (Int64.logand x 1L)) *. 2.

(* Would [sig * 10 + d] overflow a u64? (serde's [overflow!]) *)
let overflows_u64 s d =
  let c = Int64.unsigned_compare s u64_max_div10 in
  c > 0 || (c = 0 && d > 5)

exception Out_of_range of int option

let parse_exn text =
  let n = String.length text in
  let i = ref 0 in
  let positive = not (text.[0] = '-') in
  if not positive then incr i;
  let digit k = Char.code text.[k] - 48 in
  let is_d k = k < n && text.[k] >= '0' && text.[k] <= '9' in
  let sig_ = ref 0L and exponent = ref 0 and overflowed = ref false in
  let push k =
    let d = digit k in
    if !overflowed || overflows_u64 !sig_ d then (overflowed := true; false)
    else (sig_ := Int64.add (Int64.mul !sig_ 10L) (Int64.of_int d); true)
  in
  while is_d !i do
    if not (push !i) then incr exponent;
    incr i
  done;
  if !i < n && text.[!i] = '.' then begin
    (* parse_decimal checks again from the kept significand *)
    overflowed := false;
    incr i;
    while is_d !i do
      if push !i then decr exponent;
      incr i
    done
  end;
  let from_parts exp =
    let f = ref (u64_to_float !sig_) and e = ref exp and result = ref None in
    while !result = None do
      let a = abs !e in
      if a <= 308 then begin
        if !e >= 0 then begin
          f := !f *. pow10.(a);
          if Float.abs !f = infinity then result := Some None else result := Some (Some !f)
        end
        else (f := !f /. pow10.(a); result := Some (Some !f))
      end
      else if !f = 0.0 then result := Some (Some !f)
      else if !e >= 0 then result := Some None
      else (f := !f /. 1e308; e := !e + 308)
    done;
    match !result with
    | Some (Some f) -> if positive then f else -.f
    | _ -> raise (Out_of_range None)
  in
  if !i < n && (text.[!i] = 'e' || text.[!i] = 'E') then begin
    incr i;
    let pos_exp = not (text.[!i] = '-') in
    if text.[!i] = '+' || text.[!i] = '-' then incr i;
    (* Rust's i32 exponent arithmetic, in Int64: an int has 31 bits under
       wasm_of_ocaml (wasm/js), too few for i32::MAX. *)
    let i32_max = 2147483647L and i32_min = -2147483648L in
    let exp = ref 0L and big = ref false in
    while is_d !i && not !big do
      let d = Int64.of_int (digit !i) in
      if Int64.compare !exp (Int64.div (Int64.sub i32_max d) 10L) > 0 then begin
        big := true;
        if Int64.compare !sig_ 0L <> 0 && pos_exp then begin
          raise (Out_of_range (Some (!i + 1)))
        end
      end
      else (exp := Int64.add (Int64.mul !exp 10L) d; incr i)
    done;
    if !big then (if positive then 0.0 else -0.0)
    else
      let base = Int64.of_int !exponent in
      let sum = if pos_exp then Int64.add base !exp else Int64.sub base !exp in
      let sat = Int64.max i32_min (Int64.min i32_max sum) in
      (* Past +-330 every result is 0, infinite or out of range already, so
         clamping before [from_parts] changes nothing and keeps it an int. *)
      from_parts (Int64.to_int (Int64.max (-100_000L) (Int64.min 100_000L sat)))
  end
  else from_parts !exponent

(* [Error None]: out of range after the whole number; [Error (Some k)]:
   out of range having consumed [k] characters of [text]. *)
let parse (text : string) : (float, int option) result =
  try Ok (parse_exn text) with Out_of_range p -> Error p

(* ---- printing --------------------------------------------------------- *)

(* [Printf.sprintf "%.*e" p f], rounding an exact tie half to even as C's
   printf does. Under js_of_ocaml / wasm_of_ocaml (wasm/js) printf is JS's
   toExponential, which rounds a tie half up: -250244169369325.625 at 17
   digits must print ...62, as natively and in Rust. A tie is exact, so it
   shows as "5" then zeros when printed 25 digits further (toExponential is
   exact up to 100 digits). *)
let sprintf_e p f =
  let wide = Printf.sprintf "%.*e" (p + 26) f in
  let epos = String.index wide 'e' in
  let mant = String.concat "" (String.split_on_char '.' (String.sub wide 0 epos)) in
  let sign, mant = if mant.[0] = '-' then ("-", String.sub mant 1 (String.length mant - 1)) else ("", mant) in
  let tail = String.sub mant (p + 1) (String.length mant - p - 1) in
  let is_tie = tail.[0] = '5' && String.for_all (fun c -> c = '0') (String.sub tail 1 (String.length tail - 1)) in
  if not is_tie then Printf.sprintf "%.*e" p f
  else begin
    let kept = Bytes.of_string (String.sub mant 0 (p + 1)) in
    let exp = ref (int_of_string (String.sub wide (epos + 1) (String.length wide - epos - 1))) in
    let odd = (Char.code (Bytes.get kept p) - 48) land 1 = 1 in
    let kept =
      if not odd then Bytes.to_string kept
      else begin
        (* round up, carrying; 9.99..95 becomes 1.00..0 one decade up *)
        let i = ref p in
        while !i >= 0 && Bytes.get kept !i = '9' do Bytes.set kept !i '0'; decr i done;
        if !i >= 0 then (Bytes.set kept !i (Char.chr (Char.code (Bytes.get kept !i) + 1)); Bytes.to_string kept)
        else (incr exp; "1" ^ String.sub (Bytes.to_string kept) 0 p)
      end
    in
    let body = if p = 0 then kept else String.sub kept 0 1 ^ "." ^ String.sub kept 1 p in
    Printf.sprintf "%s%se%s%02d" sign body (if !exp < 0 then "-" else "+") (abs !exp)
  end

(* Shortest decimal digits that round-trip, and the decimal exponent of the
   first digit: f = 0.D * 10^kk. *)
let shortest_digits (f : float) : string * int =
  let rec find p =
    let s = sprintf_e p f in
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

let format (f : float) : string =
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
