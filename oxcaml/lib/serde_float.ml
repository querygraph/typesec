(* serde_json's float parsing, for Json. *)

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
    let exp = ref 0 and big = ref false in
    while is_d !i && not !big do
      let d = digit !i in
      if !exp > (Int32.to_int Int32.max_int - d) / 10 then begin
        big := true;
        if Int64.compare !sig_ 0L <> 0 && pos_exp then begin
          raise (Out_of_range (Some (!i + 1)))
        end
      end
      else (exp := (!exp * 10) + d; incr i)
    done;
    if !big then (if positive then 0.0 else -0.0)
    else
      let sat v = max (Int32.to_int Int32.min_int) (min (Int32.to_int Int32.max_int) v) in
      from_parts (sat (if pos_exp then !exponent + !exp else !exponent - !exp))
  end
  else from_parts !exponent

(* [Error None]: out of range after the whole number; [Error (Some k)]:
   out of range having consumed [k] characters of [text]. *)
let parse (text : string) : (float, int option) result =
  try Ok (parse_exn text) with Out_of_range p -> Error p
